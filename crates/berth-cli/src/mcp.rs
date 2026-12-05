use crate::push::{self, PushOptions, PushSummary};
use crate::CliConfig;
use anyhow::Result;
use berth_common::{is_berth_image_ref, validate_app_name};
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use std::future::Future;
use std::sync::Arc;
use tokio::io::{self, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;

const MAX_INFLIGHT_RPC: usize = 16;

fn tool_error_response(id: Value, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{
                "type": "text",
                "text": format!("Error: {}", message.into())
            }],
            "isError": true
        }
    })
}

fn inject_local_push_available(resp: &mut Value) {
    if resp.pointer("/result/isError").and_then(Value::as_bool) == Some(true) {
        return;
    }
    let Some(text_val) = resp.pointer_mut("/result/content/0/text") else {
        return;
    };
    let Some(raw) = text_val.as_str() else {
        return;
    };
    let Ok(mut parsed) = serde_json::from_str::<Value>(raw) else {
        return;
    };
    if let Some(obj) = parsed.as_object_mut() {
        obj.insert("local_push_available".to_string(), Value::Bool(true));
        if let Ok(pretty) = serde_json::to_string_pretty(&parsed) {
            *text_val = Value::String(pretty);
        }
    }
}

fn prepend_push_logs(resp: &mut Value, push_logs: &[String]) {
    if push_logs.is_empty() {
        return;
    }
    if resp.pointer("/result/isError").and_then(Value::as_bool) == Some(true) {
        return;
    }
    let Some(text_val) = resp.pointer_mut("/result/content/0/text") else {
        return;
    };
    let Some(raw) = text_val.as_str() else {
        return;
    };
    let Ok(mut parsed) = serde_json::from_str::<Value>(raw) else {
        return;
    };
    if let Some(obj) = parsed.as_object_mut() {
        let mut combined: Vec<Value> = push_logs.iter().map(|l| Value::String(l.clone())).collect();
        if let Some(Value::Array(existing)) = obj.get("logs") {
            combined.extend(existing.iter().cloned());
        }
        obj.insert("logs".to_string(), Value::Array(combined));
        if let Ok(pretty) = serde_json::to_string_pretty(&parsed) {
            *text_val = Value::String(pretty);
        }
    }
}

async fn post_to_hub_mcp(
    http: &Client,
    cfg: &CliConfig,
    payload: String,
    id: Option<Value>,
) -> Option<Value> {
    let endpoint = format!("{}/mcp", cfg.url.trim_end_matches('/'));
    let resp = match http
        .post(&endpoint)
        .bearer_auth(&cfg.token)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(payload)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return id.map(|id| {
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32000, "message": format!("Failed to reach {endpoint}: {e}") }
                })
            });
        }
    };

    let status = resp.status();
    if status == StatusCode::ACCEPTED || id.is_none() {
        return None;
    }

    let body = resp.text().await.unwrap_or_default();
    if let Ok(parsed) = serde_json::from_str::<Value>(&body) {
        if parsed.get("jsonrpc").and_then(Value::as_str) == Some("2.0") {
            return Some(parsed);
        }
        if !status.is_success() {
            let msg = parsed.get("error").and_then(Value::as_str).unwrap_or(&body);
            return id.map(|id| {
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32000, "message": format!("HTTP {}: {msg}", status.as_u16()) }
                })
            });
        }
        return Some(parsed);
    }

    id.map(|id| {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32000,
                "message": format!("HTTP {}: {}", status.as_u16(), body.trim())
            }
        })
    })
}

/// Forwards one JSON-RPC line from stdio to `berth-hub`'s canonical `POST /mcp`, transparently
/// enabling local Docker image pushes (`berth_deploy` with `local: true`) and advertising
/// `local_push_available: true` on `berth_status`.
async fn forward_rpc_line_with<F, Fut>(
    http: &Client,
    cfg: &CliConfig,
    line: &str,
    pusher: F,
) -> Option<Value>
where
    F: FnOnce(PushOptions) -> Fut,
    Fut: Future<Output = Result<PushSummary>>,
{
    let mut req: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": format!("Parse error: {e}") }
            }));
        }
    };
    if !req.is_object() {
        return Some(json!({
            "jsonrpc": "2.0",
            "id": Value::Null,
            "error": { "code": -32600, "message": "Invalid Request: expected JSON object" }
        }));
    }

    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let is_notification = method.starts_with("notifications/");
    let id = if is_notification {
        None
    } else {
        req.get("id").filter(|v| !v.is_null()).cloned()
    };

    let tool_name = if method == "tools/call" {
        req.pointer("/params/name")
            .and_then(Value::as_str)
            .map(ToString::to_string)
    } else {
        None
    };

    let mut push_logs: Vec<String> = Vec::new();
    let payload = if tool_name.as_deref() == Some("berth_deploy")
        && req
            .pointer("/params/arguments/local")
            .and_then(Value::as_bool)
            == Some(true)
    {
        let image = req
            .pointer("/params/arguments/image")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let Some(local_image) = image else {
            return id.map(|id| {
                tool_error_response(
                    id,
                    "'image' is required (local Docker image tag when local=true)",
                )
            });
        };

        let raw_app = req
            .pointer("/params/arguments/app")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let Some(raw_app) = raw_app else {
            return id.map(|id| tool_error_response(id, "'app' is required"));
        };
        let app_name = match validate_app_name(raw_app) {
            Ok(clean) => Some(clean),
            Err(e) => {
                return id.map(|id| tool_error_response(id, e.to_string()));
            }
        };
        let target_node = req
            .pointer("/params/arguments/node")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let canonical_ref = if is_berth_image_ref(&local_image) {
            local_image
        } else {
            let push_opts = PushOptions {
                local_image,
                name_override: None,
                target_node,
                app_name,
                emit_stderr: false,
            };
            match pusher(push_opts).await {
                Ok(summary) => {
                    push_logs = summary.logs;
                    summary.image_ref
                }
                Err(e) => {
                    return id.map(|id| tool_error_response(id, format!("{e:#}")));
                }
            }
        };

        if let Some(args) = req
            .pointer_mut("/params/arguments")
            .and_then(Value::as_object_mut)
        {
            args.insert("image".to_string(), Value::String(canonical_ref));
            args.insert("local".to_string(), Value::Bool(false));
        }

        match serde_json::to_string(&req) {
            Ok(s) => s,
            Err(e) => {
                return id.map(|id| tool_error_response(id, format!("Serialization failed: {e}")));
            }
        }
    } else {
        line.to_string()
    };

    let mut resp = post_to_hub_mcp(http, cfg, payload, id).await?;

    if tool_name.as_deref() == Some("berth_status") {
        inject_local_push_available(&mut resp);
    } else if tool_name.as_deref() == Some("berth_deploy") && !push_logs.is_empty() {
        prepend_push_logs(&mut resp, &push_logs);
    }

    Some(resp)
}

async fn forward_rpc_line(http: &Client, cfg: &CliConfig, line: &str) -> Option<Value> {
    let http_c = http.clone();
    let cfg_c = CliConfig {
        url: cfg.url.clone(),
        token: cfg.token.clone(),
    };
    forward_rpc_line_with(http, cfg, line, move |opts| async move {
        push::push_local_image(&http_c, &cfg_c, opts).await
    })
    .await
}

async fn run_mcp_io<R, W>(http: Client, cfg: CliConfig, reader: R, mut writer: W) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let cfg = Arc::new(cfg);
    let sem = Arc::new(Semaphore::new(MAX_INFLIGHT_RPC));
    let (out_tx, mut out_rx) = mpsc::channel::<String>(64);

    let writer_task = tokio::spawn(async move {
        while let Some(line) = out_rx.recv().await {
            writer.write_all(line.as_bytes()).await?;
            writer.write_all(b"\n").await?;
            writer.flush().await?;
        }
        Ok::<(), anyhow::Error>(())
    });

    let mut lines = BufReader::new(reader).lines();
    let mut inflight = JoinSet::new();

    while let Some(line) = lines.next_line().await? {
        while inflight.try_join_next().is_some() {}

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let permit = match sem.clone().acquire_owned().await {
            Ok(p) => p,
            Err(_) => break,
        };
        let http = http.clone();
        let cfg = Arc::clone(&cfg);
        let out_tx = out_tx.clone();
        let payload = trimmed.to_string();

        inflight.spawn(async move {
            let _permit = permit;
            if let Some(resp) = forward_rpc_line(&http, &cfg, &payload).await {
                if let Ok(out) = serde_json::to_string(&resp) {
                    let _ = out_tx.send(out).await;
                }
            }
        });
    }

    // Drain all in-flight RPC calls cleanly before closing stdout.
    while inflight.join_next().await.is_some() {}
    drop(out_tx);
    writer_task.await??;
    Ok(())
}

pub async fn run_mcp_stdio(http: Client, cfg: CliConfig) -> Result<()> {
    run_mcp_io(http, cfg, io::stdin(), io::stdout()).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::anyhow;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Notify;

    #[tokio::test]
    async fn stdio_bridge_forwards_requests_and_suppresses_notifications() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for idx in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req_str = String::from_utf8_lossy(&buf[..n]);
                assert!(req_str.contains("POST /mcp HTTP/1.1"));
                assert!(req_str.contains("authorization: Bearer bt_test"));
                if idx == 0 {
                    let body =
                        r#"{"jsonrpc":"2.0","id":1,"result":{"serverInfo":{"name":"berth-hub"}}}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    sock.write_all(resp.as_bytes()).await.unwrap();
                } else {
                    sock.write_all(
                        b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                }
            }
        });

        let http = Client::new();
        let cfg = CliConfig {
            url: format!("http://{addr}"),
            token: "bt_test".into(),
        };

        // Invalid JSON produces local -32700 without crashing.
        let bad = forward_rpc_line(&http, &cfg, "{not-json").await.unwrap();
        assert_eq!(bad["error"]["code"], -32700);

        // Regular JSON-RPC call forwards to POST /mcp and returns canonical response.
        let init = forward_rpc_line(
            &http,
            &cfg,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        )
        .await
        .unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "berth-hub");

        // Notification (202 Accepted / no id) produces no stdout output.
        let notif = forward_rpc_line(
            &http,
            &cfg,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        )
        .await;
        assert!(notif.is_none());

        server.await.unwrap();
    }

    #[tokio::test]
    async fn stdio_bridge_injects_local_push_available_on_berth_status() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await.unwrap();
            let inner = json!({
                "identity": { "name": "dev" },
                "nodes": [],
                "apps": []
            });
            let body = serde_json::to_string(&json!({
                "jsonrpc": "2.0",
                "id": 7,
                "result": {
                    "content": [{ "type": "text", "text": inner.to_string() }],
                    "isError": false
                }
            }))
            .unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let http = Client::new();
        let cfg = CliConfig {
            url: format!("http://{addr}"),
            token: "bt_test".into(),
        };

        let resp = forward_rpc_line(
            &http,
            &cfg,
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"berth_status","arguments":{}}}"#,
        )
        .await
        .unwrap();

        server.await.unwrap();
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        let data: Value = serde_json::from_str(text).unwrap();
        assert_eq!(data["local_push_available"], true);
        assert_eq!(data["identity"]["name"], "dev");
    }

    #[tokio::test]
    async fn stdio_bridge_intercepts_berth_deploy_local_and_prepends_push_logs() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_ref = format!("berth://my-app@sha256:{}", "b".repeat(64));
        let expected_ref_server = expected_ref.clone();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap();
            let raw = String::from_utf8_lossy(&buf[..n]);
            let body_str = raw.split("\r\n\r\n").nth(1).unwrap_or("");
            let forwarded: Value = serde_json::from_str(body_str).unwrap();
            assert_eq!(
                forwarded["params"]["arguments"]["image"].as_str(),
                Some(expected_ref_server.as_str())
            );
            assert_eq!(
                forwarded["params"]["arguments"]["local"].as_bool(),
                Some(false)
            );

            let inner = json!({
                "status": "deployed",
                "release_id": "rel-1",
                "logs": ["==> Importing Berth image...", "==> Healthy"]
            });
            let body = serde_json::to_string(&json!({
                "jsonrpc": "2.0",
                "id": 9,
                "result": {
                    "content": [{ "type": "text", "text": inner.to_string() }],
                    "isError": false
                }
            }))
            .unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let http = Client::new();
        let cfg = CliConfig {
            url: format!("http://{addr}"),
            token: "bt_test".into(),
        };

        let ref_for_push = expected_ref.clone();
        let resp = forward_rpc_line_with(
            &http,
            &cfg,
            r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"berth_deploy","arguments":{"app":"my-app","image":"my-app:dev","local":true,"node":"prod-1"}}}"#,
            move |opts| async move {
                assert_eq!(opts.local_image, "my-app:dev");
                assert_eq!(opts.app_name.as_deref(), Some("my-app"));
                assert_eq!(opts.target_node.as_deref(), Some("prod-1"));
                Ok(PushSummary {
                    image_ref: ref_for_push.clone(),
                    logs: vec![
                        "==> Layer cache: 2/3 layers already on Hub; uploading 1 new layer(s) (1.0 KiB)...".into(),
                        format!("==> Pushed {ref_for_push}"),
                    ],
                })
            },
        )
        .await
        .unwrap();

        server.await.unwrap();
        assert_eq!(resp["result"]["isError"], false);
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        let data: Value = serde_json::from_str(text).unwrap();
        let logs = data["logs"].as_array().unwrap();
        assert_eq!(logs.len(), 4);
        assert!(logs[0].as_str().unwrap().contains("Layer cache: 2/3"));
        assert!(logs[2].as_str().unwrap().contains("Importing Berth image"));

        // Push failure returns an MCP tool error without hitting the Hub.
        let err_resp = forward_rpc_line_with(
            &http,
            &cfg,
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"berth_deploy","arguments":{"app":"my-app","image":"my-app:dev","local":true}}}"#,
            |_opts| async { Err(anyhow!("Local image 'my-app:dev' is linux/arm64, but server 'prod-1' is linux/amd64.")) },
        )
        .await
        .unwrap();
        assert_eq!(err_resp["result"]["isError"], true);
        assert!(err_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("linux/arm64"));

        // Invalid app name fails fast with isError=true before invoking local push or hitting Hub.
        let bad_app_resp = forward_rpc_line_with(
            &http,
            &cfg,
            r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"berth_deploy","arguments":{"app":"../etc","image":"my-app:dev","local":true}}}"#,
            |_opts| async { panic!("pusher must not be invoked for invalid app name") },
        )
        .await
        .unwrap();
        assert_eq!(bad_app_resp["result"]["isError"], true);
        assert!(bad_app_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("App name"));
    }

    #[tokio::test]
    async fn stdio_bridge_processes_ping_concurrently_during_slow_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let release_slow = Arc::new(Notify::new());
        let release_for_server = Arc::clone(&release_slow);

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let gate = Arc::clone(&release_for_server);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap();
                    let req_str = String::from_utf8_lossy(&buf[..n]);
                    if req_str.contains("\"id\":1") {
                        // Block slow call until fast ping arrives and releases it.
                        gate.notified().await;
                        let body = r#"{"jsonrpc":"2.0","id":1,"result":{"status":"deployed"}}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        sock.write_all(resp.as_bytes()).await.unwrap();
                    } else {
                        let body = r#"{"jsonrpc":"2.0","id":2,"result":{}}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        sock.write_all(resp.as_bytes()).await.unwrap();
                        // Release the slow request only after ping has already been answered.
                        gate.notify_one();
                    }
                });
            }
        });

        let (mut client_in, server_in) = tokio::io::duplex(4096);
        let (server_out, client_out) = tokio::io::duplex(4096);

        let http = Client::new();
        let cfg = CliConfig {
            url: format!("http://{addr}"),
            token: "bt_test".into(),
        };

        let bridge =
            tokio::spawn(async move { run_mcp_io(http, cfg, server_in, server_out).await });

        // Send slow deploy first, then immediate ping without waiting.
        client_in
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"berth_deploy\"}}\n",
            )
            .await
            .unwrap();
        client_in
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n")
            .await
            .unwrap();
        drop(client_in);

        let mut out_lines = BufReader::new(client_out).lines();
        let first: Value =
            serde_json::from_str(&out_lines.next_line().await.unwrap().unwrap()).unwrap();
        let second: Value =
            serde_json::from_str(&out_lines.next_line().await.unwrap().unwrap()).unwrap();

        // Ping (id=2) MUST complete before slow deploy (id=1) can even be released.
        assert_eq!(first["id"], 2);
        assert_eq!(second["id"], 1);

        bridge.await.unwrap().unwrap();
        server.await.unwrap();
    }
}
