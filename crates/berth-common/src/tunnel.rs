use crate::protocol::TunnelProto;
use bytes::{BufMut, Bytes, BytesMut};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Notify;

pub const FRAME_HEADER_LEN: usize = 9;
pub const KIND_OPEN: u8 = 1;
pub const KIND_DATA: u8 = 2;
pub const KIND_WINDOW_UPDATE: u8 = 3;
pub const KIND_FIN: u8 = 4;
pub const KIND_RST: u8 = 5;

pub const INITIAL_WINDOW: usize = 512 * 1024;
pub const MAX_SEND_WINDOW: usize = INITIAL_WINDOW * 4;
pub const MAX_RECV_BUF: usize = INITIAL_WINDOW * 2;
pub const WINDOW_UPDATE_THRESHOLD: u32 = 128 * 1024;
pub const MAX_CHUNK: usize = 16 * 1024;
pub const MAX_CONCURRENT_STREAMS: usize = 1024;
pub const MAX_STREAMS_PER_APP: usize = 256;
pub const MAX_CONTROL_QUEUE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_OUT_QUEUE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_UDP_DATAGRAM: usize = 65_507;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelTarget<'a> {
    pub protocol: TunnelProto,
    pub app_name: &'a str,
    pub port: u16,
}

/// Formats a canonical reverse-tunnel target string (`"tcp:<app>:<port>"` or `"udp:<app>:<port>"`).
pub fn format_tunnel_target(protocol: TunnelProto, app_name: &str, port: u16) -> String {
    let prefix = match protocol {
        TunnelProto::Tcp => "tcp",
        TunnelProto::Udp => "udp",
    };
    format!("{prefix}:{app_name}:{port}")
}

/// Parses a strict reverse-tunnel target string (`"(tcp|udp):<app>:<port>"`).
pub fn parse_tunnel_target(target: &str) -> Option<TunnelTarget<'_>> {
    let (proto_str, rest) = target.split_once(':')?;
    let protocol = match proto_str {
        "tcp" => TunnelProto::Tcp,
        "udp" => TunnelProto::Udp,
        _ => return None,
    };
    let (app_name, port_str) = rest.rsplit_once(':')?;
    if app_name.is_empty() || app_name.contains(':') {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some(TunnelTarget {
        protocol,
        app_name,
        port,
    })
}

/// Write exactly one UDP datagram into a stream tunnel. The u16 length prefix keeps
/// datagram boundaries intact even though the tunnel is a byte stream, and packing header
/// + payload into one contiguous write avoids splitting small packets across two frames.
pub async fn write_datagram<W: AsyncWrite + Unpin>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_UDP_DATAGRAM {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDP datagram exceeds 65507 bytes",
        ));
    }
    let len = payload.len() as u16;
    let total = 2 + payload.len();
    if payload.len() <= 2048 {
        let mut stack = [0u8; 2050];
        stack[..2].copy_from_slice(&len.to_be_bytes());
        stack[2..total].copy_from_slice(payload);
        w.write_all(&stack[..total]).await?;
    } else {
        let mut frame = Vec::with_capacity(total);
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(payload);
        w.write_all(&frame).await?;
    }
    Ok(())
}

/// Read one framed datagram and return `Some(len)`. `None` means the tunnel closed
/// cleanly before the next length prefix, keeping a valid zero-length datagram
/// distinguishable from EOF.
pub async fn read_datagram<R: AsyncRead + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
) -> io::Result<Option<usize>> {
    let mut len = [0u8; 2];
    match reader.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u16::from_be_bytes(len) as usize;
    if len > MAX_UDP_DATAGRAM {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "UDP datagram length exceeds 65507 bytes",
        ));
    }
    out.resize(len, 0);
    if len > 0 {
        reader.read_exact(&mut out[..len]).await?;
    }
    Ok(Some(len))
}

fn encode_frame(kind: u8, stream_id: u32, arg: u32, payload: &[u8]) -> Bytes {
    let mut buf = BytesMut::with_capacity(FRAME_HEADER_LEN + payload.len());
    buf.put_u8(kind);
    buf.put_u32(stream_id);
    buf.put_u32(arg);
    buf.put_slice(payload);
    buf.freeze()
}

struct RecvState {
    buf: BytesMut,
    eof: bool,
    reset: bool,
    unacked: u32,
    waker: Option<Waker>,
}

struct SendState {
    window: usize,
    closed: bool,
    fin_sent: bool,
    waker: Option<Waker>,
}

struct StreamShared {
    app_key: String,
    recv: Mutex<RecvState>,
    send: Mutex<SendState>,
}

impl StreamShared {
    fn new(app_key: String) -> Self {
        Self {
            app_key,
            recv: Mutex::new(RecvState {
                buf: BytesMut::new(),
                eof: false,
                reset: false,
                unacked: 0,
                waker: None,
            }),
            send: Mutex::new(SendState {
                window: INITIAL_WINDOW,
                closed: false,
                fin_sent: false,
                waker: None,
            }),
        }
    }

    fn mark_reset(&self) {
        {
            let mut r = self.recv.lock().unwrap();
            r.reset = true;
            if let Some(w) = r.waker.take() {
                w.wake();
            }
        }
        {
            let mut s = self.send.lock().unwrap();
            s.closed = true;
            if let Some(w) = s.waker.take() {
                w.wake();
            }
        }
    }
}

struct OutQueueInner {
    control: VecDeque<Bytes>,
    control_bytes: usize,
    data: VecDeque<Bytes>,
    data_bytes: usize,
    closed: bool,
    space_wakers: Vec<Waker>,
}

struct OutQueue {
    inner: Mutex<OutQueueInner>,
    has_data: Notify,
}

impl OutQueue {
    fn new() -> Self {
        Self {
            inner: Mutex::new(OutQueueInner {
                control: VecDeque::new(),
                control_bytes: 0,
                data: VecDeque::new(),
                data_bytes: 0,
                closed: false,
                space_wakers: Vec::new(),
            }),
            has_data: Notify::new(),
        }
    }

    /// Control frames (`OPEN`, `WINDOW_UPDATE`, `RST`) enqueue into a dedicated priority queue
    /// drained strictly ahead of `DATA` so flow-control progress, new stream opens, and aborts
    /// cannot stall behind 16 MiB of bulk data, while bounded by `MAX_CONTROL_QUEUE_BYTES`.
    fn push_control(&self, frame: Bytes) -> bool {
        let mut q = self.inner.lock().unwrap();
        if q.closed || q.control_bytes.saturating_add(frame.len()) > MAX_CONTROL_QUEUE_BYTES {
            return false;
        }
        q.control_bytes = q.control_bytes.saturating_add(frame.len());
        q.control.push_back(frame);
        drop(q);
        self.has_data.notify_one();
        true
    }

    /// `KIND_FIN` is an ordered end-of-data marker: it MUST stay behind any queued `KIND_DATA`
    /// frames in `q.data` so it never overtakes payload bytes on the same stream, while bypassing
    /// the soft `MAX_OUT_QUEUE_BYTES` data cap so `poll_shutdown` always succeeds cleanly.
    fn push_fin(&self, frame: Bytes) -> bool {
        let mut q = self.inner.lock().unwrap();
        let hard_cap = MAX_OUT_QUEUE_BYTES.saturating_add(MAX_CONTROL_QUEUE_BYTES);
        if q.closed || q.data_bytes.saturating_add(frame.len()) > hard_cap {
            return false;
        }
        q.data_bytes = q.data_bytes.saturating_add(frame.len());
        q.data.push_back(frame);
        drop(q);
        self.has_data.notify_one();
        true
    }

    /// Reserves the upper half of `MAX_CONTROL_QUEUE_BYTES` so rogue unknown-stream `RST` replies
    /// cannot starve legitimate `OPEN`/`WINDOW_UPDATE`/`FIN` frames.
    fn is_control_backpressured(&self) -> bool {
        let q = self.inner.lock().unwrap();
        q.closed || q.control_bytes >= MAX_CONTROL_QUEUE_BYTES / 2
    }

    /// Fast-path backpressure check before allocating/encoding a `DATA` frame.
    fn poll_ready_for_data(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut q = self.inner.lock().unwrap();
        if q.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tunnel session disconnected",
            )));
        }
        if q.data_bytes >= MAX_OUT_QUEUE_BYTES {
            if !q.space_wakers.iter().any(|w| w.will_wake(cx.waker())) {
                q.space_wakers.push(cx.waker().clone());
            }
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }

    /// Data frames enqueue strictly into the data queue and apply async backpressure at `MAX_OUT_QUEUE_BYTES`.
    fn push_data(&self, frame: Bytes, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut q = self.inner.lock().unwrap();
        if q.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tunnel session disconnected",
            )));
        }
        if q.data_bytes >= MAX_OUT_QUEUE_BYTES {
            if !q.space_wakers.iter().any(|w| w.will_wake(cx.waker())) {
                q.space_wakers.push(cx.waker().clone());
            }
            return Poll::Pending;
        }
        q.data_bytes = q.data_bytes.saturating_add(frame.len());
        q.data.push_back(frame);
        drop(q);
        self.has_data.notify_one();
        Poll::Ready(Ok(()))
    }

    fn close(&self) {
        let wakers = {
            let mut q = self.inner.lock().unwrap();
            q.closed = true;
            q.control.clear();
            q.control_bytes = 0;
            q.data.clear();
            q.data_bytes = 0;
            std::mem::take(&mut q.space_wakers)
        };
        for w in wakers {
            w.wake();
        }
        self.has_data.notify_waiters();
    }

    async fn pop(&self) -> Option<Bytes> {
        loop {
            // Register the waiter BEFORE locking `self.inner` so a concurrent `close()` calling
            // `notify_waiters()` between unlock and `.await` can never lose the wakeup.
            let notified = self.has_data.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let (maybe_frame, closed, wakers) = {
                let mut q = self.inner.lock().unwrap();
                if let Some(frame) = q.control.pop_front() {
                    q.control_bytes = q.control_bytes.saturating_sub(frame.len());
                    (Some(frame), false, Vec::new())
                } else if let Some(frame) = q.data.pop_front() {
                    q.data_bytes = q.data_bytes.saturating_sub(frame.len());
                    let wakers = if q.data_bytes < MAX_OUT_QUEUE_BYTES {
                        std::mem::take(&mut q.space_wakers)
                    } else {
                        Vec::new()
                    };
                    (Some(frame), false, wakers)
                } else {
                    (None, q.closed, Vec::new())
                }
            };
            for w in wakers {
                w.wake();
            }
            if let Some(frame) = maybe_frame {
                return Some(frame);
            }
            if closed {
                return None;
            }
            notified.await;
        }
    }
}

pub struct TunnelOutReceiver {
    queue: Arc<OutQueue>,
}

impl TunnelOutReceiver {
    pub async fn recv(&mut self) -> Option<Bytes> {
        self.queue.pop().await
    }
}

impl Drop for TunnelOutReceiver {
    fn drop(&mut self) {
        self.queue.close();
    }
}

struct StreamRegistry {
    by_id: HashMap<u32, Arc<StreamShared>>,
    per_app: HashMap<String, usize>,
}

impl StreamRegistry {
    fn new() -> Self {
        Self {
            by_id: HashMap::new(),
            per_app: HashMap::new(),
        }
    }

    fn insert(&mut self, stream_id: u32, shared: Arc<StreamShared>) -> Result<(), &'static str> {
        if self.by_id.len() >= MAX_CONCURRENT_STREAMS {
            return Err("too many concurrent tunnel streams on node");
        }
        let app_count = self.per_app.get(&shared.app_key).copied().unwrap_or(0);
        if app_count >= MAX_STREAMS_PER_APP {
            return Err("too many concurrent tunnel streams for app");
        }
        if self.by_id.contains_key(&stream_id) {
            return Err("tunnel stream id collision");
        }
        *self.per_app.entry(shared.app_key.clone()).or_insert(0) += 1;
        self.by_id.insert(stream_id, shared);
        Ok(())
    }

    fn remove(&mut self, stream_id: u32) -> Option<Arc<StreamShared>> {
        let removed = self.by_id.remove(&stream_id)?;
        if let Some(cnt) = self.per_app.get_mut(&removed.app_key) {
            if *cnt <= 1 {
                self.per_app.remove(&removed.app_key);
            } else {
                *cnt -= 1;
            }
        }
        Some(removed)
    }

    fn drain_all(&mut self) -> Vec<Arc<StreamShared>> {
        self.per_app.clear();
        self.by_id.drain().map(|(_, v)| v).collect()
    }
}

/// Lightweight multiplexed reverse-tunnel session running over a single binary WebSocket
/// with per-stream flow control, per-app stream isolation, and bounded outgoing backpressure.
pub struct TunnelMux {
    is_initiator: bool,
    next_id: AtomicU32,
    out: Arc<OutQueue>,
    streams: Mutex<StreamRegistry>,
    closed: AtomicBool,
    closed_notify: Notify,
}

impl TunnelMux {
    /// Creates a new tunnel multiplexer and the receiver of outgoing binary WebSocket frames.
    /// `initiator` uses odd stream IDs (1, 3, ...), responder uses even IDs (2, 4, ...).
    pub fn new(initiator: bool) -> (Arc<Self>, TunnelOutReceiver) {
        let out = Arc::new(OutQueue::new());
        let mux = Arc::new(Self {
            is_initiator: initiator,
            next_id: AtomicU32::new(if initiator { 1 } else { 2 }),
            out: Arc::clone(&out),
            streams: Mutex::new(StreamRegistry::new()),
            closed: AtomicBool::new(false),
            closed_notify: Notify::new(),
        });
        (mux, TunnelOutReceiver { queue: out })
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Resolves as soon as `close_all()` is called so socket read loops terminate immediately.
    pub async fn closed(&self) {
        loop {
            let notified = self.closed_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_closed() {
                return;
            }
            notified.await;
        }
    }

    /// Optimistically (0-RTT) opens a new stream toward `target` (`"(tcp|udp):<app>:<port>"`).
    pub fn open_stream(self: &Arc<Self>, target: &str) -> io::Result<TunnelStream> {
        if self.is_closed() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "tunnel session is closed",
            ));
        }
        let Some(parsed) = parse_tunnel_target(target) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid tunnel target format",
            ));
        };
        let stream_id = self.next_id.fetch_add(2, Ordering::Relaxed);
        let app_key = parsed.app_name.to_string();
        let shared = Arc::new(StreamShared::new(app_key));
        {
            let mut guard = self.streams.lock().unwrap();
            if self.is_closed() {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "tunnel session is closed",
                ));
            }
            if let Err(msg) = guard.insert(stream_id, shared.clone()) {
                return Err(io::Error::new(io::ErrorKind::WouldBlock, msg));
            }
        }
        let frame = encode_frame(KIND_OPEN, stream_id, 0, target.as_bytes());
        if !self.out.push_control(frame) {
            self.streams.lock().unwrap().remove(stream_id);
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tunnel writer disconnected",
            ));
        }
        Ok(TunnelStream {
            stream_id,
            mux: Arc::clone(self),
            shared,
        })
    }

    /// Dispatches one incoming binary WebSocket frame.
    /// Returns `Some((target, stream))` when the peer opened a new stream.
    pub fn handle_frame(self: &Arc<Self>, raw: &[u8]) -> Option<(String, TunnelStream)> {
        if raw.len() < FRAME_HEADER_LEN || self.is_closed() {
            return None;
        }
        let kind = raw[0];
        let stream_id = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]);
        let arg = u32::from_be_bytes([raw[5], raw[6], raw[7], raw[8]]);
        let payload = &raw[FRAME_HEADER_LEN..];

        match kind {
            KIND_OPEN => {
                if self.is_initiator || stream_id.is_multiple_of(2) {
                    let _ = self
                        .out
                        .push_control(encode_frame(KIND_RST, stream_id, 0, &[]));
                    return None;
                }
                let target = match std::str::from_utf8(payload) {
                    Ok(s) if !s.is_empty() && s.len() <= 256 => s.to_string(),
                    _ => {
                        let _ = self
                            .out
                            .push_control(encode_frame(KIND_RST, stream_id, 0, &[]));
                        return None;
                    }
                };
                let Some(parsed) = parse_tunnel_target(&target) else {
                    let _ = self
                        .out
                        .push_control(encode_frame(KIND_RST, stream_id, 0, &[]));
                    return None;
                };
                let app_key = parsed.app_name.to_string();
                let shared = Arc::new(StreamShared::new(app_key));
                {
                    let mut guard = self.streams.lock().unwrap();
                    if self.is_closed() {
                        return None;
                    }
                    if guard.insert(stream_id, shared.clone()).is_err() {
                        let _ = self
                            .out
                            .push_control(encode_frame(KIND_RST, stream_id, 0, &[]));
                        return None;
                    }
                }
                let stream = TunnelStream {
                    stream_id,
                    mux: Arc::clone(self),
                    shared,
                };
                Some((target, stream))
            }
            KIND_DATA => {
                let maybe = self.streams.lock().unwrap().by_id.get(&stream_id).cloned();
                if let Some(shared) = maybe {
                    let overflow = {
                        let mut r = shared.recv.lock().unwrap();
                        if r.reset || r.eof || r.buf.len() + payload.len() > MAX_RECV_BUF {
                            true
                        } else {
                            r.buf.extend_from_slice(payload);
                            if let Some(w) = r.waker.take() {
                                w.wake();
                            }
                            false
                        }
                    };
                    if overflow {
                        self.streams.lock().unwrap().remove(stream_id);
                        shared.mark_reset();
                        let _ = self
                            .out
                            .push_control(encode_frame(KIND_RST, stream_id, 0, &[]));
                    }
                } else if !self.out.is_control_backpressured() {
                    let _ = self
                        .out
                        .push_control(encode_frame(KIND_RST, stream_id, 0, &[]));
                }
                None
            }
            KIND_WINDOW_UPDATE => {
                let maybe = self.streams.lock().unwrap().by_id.get(&stream_id).cloned();
                if let Some(shared) = maybe {
                    let mut s = shared.send.lock().unwrap();
                    if !s.closed {
                        let next = s.window.saturating_add(arg as usize);
                        if next > MAX_SEND_WINDOW {
                            s.closed = true;
                            if let Some(w) = s.waker.take() {
                                w.wake();
                            }
                            drop(s);
                            self.streams.lock().unwrap().remove(stream_id);
                            shared.mark_reset();
                            let _ =
                                self.out
                                    .push_control(encode_frame(KIND_RST, stream_id, 0, &[]));
                            return None;
                        }
                        s.window = next;
                        if let Some(w) = s.waker.take() {
                            w.wake();
                        }
                    }
                }
                None
            }
            KIND_FIN => {
                let maybe = self.streams.lock().unwrap().by_id.get(&stream_id).cloned();
                if let Some(shared) = maybe {
                    let mut r = shared.recv.lock().unwrap();
                    r.eof = true;
                    if let Some(w) = r.waker.take() {
                        w.wake();
                    }
                }
                None
            }
            KIND_RST => {
                let maybe = self.streams.lock().unwrap().remove(stream_id);
                if let Some(shared) = maybe {
                    shared.mark_reset();
                }
                None
            }
            _ => None,
        }
    }

    /// Terminates the session, closes the outgoing queue, and wakes all active streams & waiters.
    pub fn close_all(&self) {
        self.closed.store(true, Ordering::Release);
        self.out.close();
        let drained = self.streams.lock().unwrap().drain_all();
        for shared in drained {
            shared.mark_reset();
        }
        self.closed_notify.notify_waiters();
    }
}

pub struct TunnelStream {
    stream_id: u32,
    mux: Arc<TunnelMux>,
    shared: Arc<StreamShared>,
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let credit_to_send = {
            let mut r = self.shared.recv.lock().unwrap();
            if !r.buf.is_empty() {
                let n = r.buf.len().min(buf.remaining());
                let chunk = r.buf.split_to(n);
                buf.put_slice(&chunk);
                r.unacked = r.unacked.saturating_add(n as u32);
                if r.unacked >= WINDOW_UPDATE_THRESHOLD && !r.eof && !r.reset {
                    Some(std::mem::take(&mut r.unacked))
                } else {
                    None
                }
            } else if r.eof {
                return Poll::Ready(Ok(()));
            } else if r.reset {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "tunnel stream reset",
                )));
            } else {
                r.waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
        };
        if let Some(credit) = credit_to_send {
            let _ = self.mux.out.push_control(encode_frame(
                KIND_WINDOW_UPDATE,
                self.stream_id,
                credit,
                &[],
            ));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.mux.out.poll_ready_for_data(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        let n = {
            let mut s = self.shared.send.lock().unwrap();
            if s.closed || s.fin_sent {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "tunnel stream closed",
                )));
            }
            if s.window == 0 {
                s.waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            data.len().min(s.window).min(MAX_CHUNK)
        };
        let frame = encode_frame(KIND_DATA, self.stream_id, 0, &data[..n]);
        match self.mux.out.push_data(frame, cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                let mut s = self.shared.send.lock().unwrap();
                s.window = s.window.saturating_sub(n);
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let should_send = {
            let mut s = self.shared.send.lock().unwrap();
            if s.closed || s.fin_sent {
                false
            } else {
                s.fin_sent = true;
                true
            }
        };
        if should_send {
            let _ = self
                .mux
                .out
                .push_fin(encode_frame(KIND_FIN, self.stream_id, 0, &[]));
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for TunnelStream {
    fn drop(&mut self) {
        self.mux.streams.lock().unwrap().remove(self.stream_id);
        let clean = {
            let s = self.shared.send.lock().unwrap();
            let r = self.shared.recv.lock().unwrap();
            (s.fin_sent && r.eof) || s.closed || r.reset
        };
        if !clean && !self.mux.is_closed() {
            let _ = self
                .mux
                .out
                .push_control(encode_frame(KIND_RST, self.stream_id, 0, &[]));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn tunnel_mux_bidirectional_large_payload_and_concurrent_streams() {
        let (hub, mut hub_out) = TunnelMux::new(true);
        let (node, mut node_out) = TunnelMux::new(false);

        let node_for_pump = Arc::clone(&node);
        let pump_hub_to_node = tokio::spawn(async move {
            while let Some(frame) = hub_out.recv().await {
                if let Some((target, mut stream)) = node_for_pump.handle_frame(&frame) {
                    tokio::spawn(async move {
                        let mut data = Vec::new();
                        let _ = stream.read_to_end(&mut data).await;
                        let mut reply = format!("{target}:").into_bytes();
                        reply.extend_from_slice(&data);
                        let _ = stream.write_all(&reply).await;
                        let _ = stream.shutdown().await;
                    });
                }
            }
        });

        let hub_for_pump = Arc::clone(&hub);
        let pump_node_to_hub = tokio::spawn(async move {
            while let Some(frame) = node_out.recv().await {
                let _ = hub_for_pump.handle_frame(&frame);
            }
        });

        let payload = vec![b'x'; 2 * 1024 * 1024];
        let mut s1 = hub.open_stream("tcp:big-app:8080").unwrap();
        let mut s2 = hub.open_stream("tcp:small-app:8080").unwrap();

        let p1 = payload.clone();
        let t1 = tokio::spawn(async move {
            s1.write_all(&p1).await.unwrap();
            s1.shutdown().await.unwrap();
            let mut out = Vec::new();
            s1.read_to_end(&mut out).await.unwrap();
            out
        });

        let t2 = tokio::spawn(async move {
            s2.write_all(b"hello").await.unwrap();
            s2.shutdown().await.unwrap();
            let mut out = Vec::new();
            s2.read_to_end(&mut out).await.unwrap();
            out
        });

        let out2 = t2.await.unwrap();
        assert_eq!(out2, b"tcp:small-app:8080:hello");
        let out1 = t1.await.unwrap();
        assert_eq!(out1.len(), "tcp:big-app:8080:".len() + payload.len());
        assert!(out1.starts_with(b"tcp:big-app:8080:"));
        assert!(out1["tcp:big-app:8080:".len()..].iter().all(|&b| b == b'x'));

        hub.close_all();
        node.close_all();
        pump_hub_to_node.abort();
        pump_node_to_hub.abort();
    }

    #[tokio::test]
    async fn tunnel_mux_enforces_per_app_stream_cap_without_starving_neighbors() {
        let (hub, _hub_out) = TunnelMux::new(true);
        let mut noisy = Vec::new();
        for _ in 0..MAX_STREAMS_PER_APP {
            noisy.push(hub.open_stream("tcp:noisy-app:8080").unwrap());
        }
        // Exceeding per-app limit must fail for the noisy app...
        assert!(hub.open_stream("tcp:noisy-app:8080").is_err());
        // ...while a neighbor app on the same node stays unaffected!
        let _neighbor = hub.open_stream("tcp:neighbor-app:8080").unwrap();
        drop(noisy);
        // After dropping noisy streams, quota is immediately reclaimed.
        let _reclaimed = hub.open_stream("tcp:noisy-app:8080").unwrap();
    }

    #[tokio::test]
    async fn tunnel_close_all_wakes_closed_waiter_and_receiver() {
        let (hub, mut hub_out) = TunnelMux::new(true);
        let hub_clone = Arc::clone(&hub);
        let waiter = tokio::spawn(async move {
            hub_clone.closed().await;
        });
        let reader = tokio::spawn(async move { hub_out.recv().await });
        hub.close_all();
        waiter.await.unwrap();
        assert!(reader.await.unwrap().is_none());
    }

    #[tokio::test]
    async fn tunnel_datagram_boundaries_are_preserved() {
        let (hub, mut hub_out) = TunnelMux::new(true);
        let (node, mut node_out) = TunnelMux::new(false);

        let node_for_pump = Arc::clone(&node);
        let pump_hub_to_node = tokio::spawn(async move {
            while let Some(frame) = hub_out.recv().await {
                if let Some((target, mut stream)) = node_for_pump.handle_frame(&frame) {
                    assert_eq!(target, "udp:echo:5353");
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        while let Ok(Some(n)) = read_datagram(&mut stream, &mut buf).await {
                            if write_datagram(&mut stream, &buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            }
        });

        let hub_for_pump = Arc::clone(&hub);
        let pump_node_to_hub = tokio::spawn(async move {
            while let Some(frame) = node_out.recv().await {
                let _ = hub_for_pump.handle_frame(&frame);
            }
        });

        let mut stream = hub.open_stream("udp:echo:5353").unwrap();
        let packets = vec![
            Vec::new(),
            vec![7u8],
            vec![0xAB; 40_000],
            vec![1, 2, 3, 4, 5],
        ];
        for packet in &packets {
            write_datagram(&mut stream, packet).await.unwrap();
        }

        let mut buf = Vec::new();
        for expected in &packets {
            let n = read_datagram(&mut stream, &mut buf).await.unwrap().unwrap();
            assert_eq!(&buf[..n], expected.as_slice());
        }

        hub.close_all();
        node.close_all();
        pump_hub_to_node.abort();
        pump_node_to_hub.abort();
    }

    #[tokio::test]
    async fn read_datagram_distinguishes_empty_packet_from_eof() {
        let (mut writer, mut reader) = tokio::io::duplex(1024);
        write_datagram(&mut writer, &[]).await.unwrap();
        drop(writer);
        let mut buf = Vec::new();
        assert_eq!(read_datagram(&mut reader, &mut buf).await.unwrap(), Some(0));
        assert!(buf.is_empty());
        assert_eq!(read_datagram(&mut reader, &mut buf).await.unwrap(), None);
    }

    #[tokio::test]
    async fn write_datagram_packs_small_packet_into_single_frame_and_rejects_oversized() {
        let (hub, mut hub_out) = TunnelMux::new(true);
        let mut stream = hub.open_stream("udp:dns:53").unwrap();
        let open_frame = hub_out.recv().await.unwrap();
        assert_eq!(open_frame[0], KIND_OPEN);

        write_datagram(&mut stream, b"hello-udp").await.unwrap();
        let data_frame = hub_out.recv().await.unwrap();
        assert_eq!(data_frame[0], KIND_DATA);
        assert_eq!(data_frame.len(), FRAME_HEADER_LEN + 2 + b"hello-udp".len());

        let (mut writer, mut reader) = tokio::io::duplex(1024);
        writer.write_all(&u16::MAX.to_be_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let err = read_datagram(&mut reader, &mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn responder_rejects_even_stream_id_open_and_legacy_targets() {
        let (node, mut node_out) = TunnelMux::new(false);
        let bad_open = encode_frame(KIND_OPEN, 2, 0, b"tcp:demo:8080");
        assert!(node.handle_frame(&bad_open).is_none());
        let rst = node_out.recv().await.unwrap();
        assert_eq!(rst[0], KIND_RST);

        // Portless / legacy targets must be rejected at the mux boundary.
        for legacy in [
            "demo",
            "udp:demo",
            "demo:8080",
            "http:demo:80",
            "tcp:demo:0",
        ] {
            assert!(parse_tunnel_target(legacy).is_none());
            let bad = encode_frame(KIND_OPEN, 3, 0, legacy.as_bytes());
            assert!(node.handle_frame(&bad).is_none());
            let rst = node_out.recv().await.unwrap();
            assert_eq!(rst[0], KIND_RST);
        }
        assert_eq!(
            parse_tunnel_target("tcp:demo:8080"),
            Some(TunnelTarget {
                protocol: TunnelProto::Tcp,
                app_name: "demo",
                port: 8080,
            })
        );
        assert_eq!(
            format_tunnel_target(TunnelProto::Udp, "dns", 53),
            "udp:dns:53"
        );
    }

    #[tokio::test]
    async fn out_queue_prioritizes_control_over_saturated_data_and_deduplicates_wakers() {
        let q = OutQueue::new();
        let waker = futures_util_noop_waker();
        let mut cx = Context::from_waker(&waker);

        // Fill data queue to MAX_OUT_QUEUE_BYTES.
        let data_frame = encode_frame(KIND_DATA, 1, 0, &vec![0xAA; MAX_OUT_QUEUE_BYTES]);
        assert!(matches!(
            q.push_data(data_frame, &mut cx),
            Poll::Ready(Ok(()))
        ));

        // Further data writes must backpressure and deduplicate space_wakers.
        let extra_data = encode_frame(KIND_DATA, 1, 0, b"more");
        assert!(matches!(q.poll_ready_for_data(&mut cx), Poll::Pending));
        assert!(matches!(q.push_data(extra_data, &mut cx), Poll::Pending));
        assert_eq!(q.inner.lock().unwrap().space_wakers.len(), 1);

        // Control frames MUST still enqueue despite saturated data queue, and drain FIRST.
        let win_update = encode_frame(KIND_WINDOW_UPDATE, 3, 128 * 1024, &[]);
        assert!(q.push_control(win_update.clone()));
        // FIN MUST enqueue even when data queue is full, but remain strictly AFTER queued DATA.
        let fin_frame = encode_frame(KIND_FIN, 1, 0, &[]);
        assert!(q.push_fin(fin_frame.clone()));

        let first = q.pop().await.unwrap();
        assert_eq!(first, win_update);

        // Next pop drains the queued data frame, THEN the ordered FIN, and releases backpressure.
        let second = q.pop().await.unwrap();
        assert_eq!(second[0], KIND_DATA);
        let third = q.pop().await.unwrap();
        assert_eq!(third, fin_frame);
        assert!(matches!(
            q.poll_ready_for_data(&mut cx),
            Poll::Ready(Ok(()))
        ));

        // Control queue is independently bounded by MAX_CONTROL_QUEUE_BYTES.
        let big_ctrl = Bytes::from(vec![KIND_OPEN; MAX_CONTROL_QUEUE_BYTES]);
        assert!(q.push_control(big_ctrl));
        assert!(q.is_control_backpressured());
        assert!(!q.push_control(Bytes::from_static(&[KIND_RST])));
    }

    fn futures_util_noop_waker() -> Waker {
        use std::task::{RawWaker, RawWakerVTable};
        unsafe fn clone(_: *const ()) -> RawWaker {
            RawWaker::new(std::ptr::null(), &VTABLE)
        }
        unsafe fn noop(_: *const ()) {}
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
    }
}
