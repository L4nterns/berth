"""Exercise the CLI, Node installer and Hub with a disposable Linux home and terminal."""

import argparse
import io
import json
import os
from pathlib import Path
import pty
import re
import secrets
import select
import socket
import subprocess
import tarfile
import tempfile
import termios
import time
import urllib.request

DEFAULT_BIN = Path(os.getenv("CARGO_TARGET_DIR", "target")) / "debug"
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor())


def terminal_input(env, command, prompt, reply, *, hidden_at_prompt=False):
    pid, fd = pty.fork()
    if pid == 0:
        os.execve(command[0], command, env)
    transcript = bytearray()
    sent = False
    try:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if not sent and prompt in transcript:
                echo = termios.tcgetattr(fd)[3] & termios.ECHO
                if hidden_at_prompt:
                    assert not echo, "Prompt shown before echo was disabled"
                if not echo:
                    os.write(fd, reply)
                    sent = True
            if select.select([fd], [], [], 0.02)[0]:
                try:
                    data = os.read(fd, 4096)
                except OSError:  # Linux signals EIO when the terminal closes.
                    break
                if not data:
                    break
                transcript.extend(data)
        else:
            raise TimeoutError("Terminal command did not finish")
        assert termios.tcgetattr(fd)[3] & termios.ECHO, "Terminal echo was not restored"
    except BaseException:
        os.kill(pid, 9)
        raise
    finally:
        os.close(fd)
        _, status = os.waitpid(pid, 0)
    assert sent and reply.rstrip(b"\n") not in transcript
    return os.waitstatus_to_exitcode(status), transcript


def connect(env, url, name, key_id, token, expect_success=True):
    command = [BIN / "berth", "--harness", name, "connect", "--url", url, "--key-id", key_id]
    code, _ = terminal_input(env, command, b"Paste Berth key", token.encode() + b"\n")
    assert (code == 0) == expect_success


def test_enrollment(env, url, join):
    # Exercise the installer up to enrollment without writing system files or starting services.
    installer = Path(__file__).resolve().parents[1] / "install.sh"
    script = Path(env["HOME"]) / "enroll.sh"
    script.write_text(installer.read_text().split("\nmain() {")[0] + """
read_join_token ""
enroll_node_with_hub "$1" "$2" "$READ_JOIN_TOKEN"
case "$ENROLLED_NODE_TOKEN" in bns_*) exit 0 ;; *) exit 1 ;; esac
""")
    command = ["/bin/sh", script, BIN / "berth-node", url]
    for reply, expected in [(b"\x03", 130), (b"\x04", 1), (join.encode() + b"\n", 0)]:
        code, output = terminal_input(env, command, b"Paste join token", reply, hidden_at_prompt=True)
        assert code == expected
        assert (b"Enrolling node" in output) == (expected == 0)
        assert b"bns_" not in output

    # Only the successful attempt may consume the key.
    result = subprocess.run(
        [BIN / "berth-node", "enroll", "--hub-url", url, "--join-token-stdin"],
        env=env, input=join, text=True, capture_output=True, timeout=10,
    )
    assert result.returncode != 0
    assert join not in result.stdout + result.stderr and "bns_" not in result.stdout


def test_push(env, url):
    # Import one random file locally. No base image, build, container or registry required.
    tag = "berth-test-" + secrets.token_hex(12) + ":local"
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as layer:
        file = tarfile.TarInfo("fixture")
        file.size = 256
        layer.addfile(file, io.BytesIO(secrets.token_bytes(file.size)))
    subprocess.run(
        ["docker", "import", "-", tag], input=archive.getvalue(), env=env,
        check=True, timeout=60, stdout=subprocess.DEVNULL,
    )
    try:
        def push():
            return subprocess.run(
                [BIN / "berth", "--harness", "codex", "push", tag, "--name", "fixture"],
                check=True, env=env, capture_output=True, text=True, timeout=60,
            )

        first = push()
        assert first.stdout.startswith("berth://fixture@sha256:")
        second = push()
        assert first.stdout == second.stdout
        assert "0 B uploaded" in second.stderr, second.stderr
        # A cache hit returns the previous reference without committing a new manifest.
        with HTTP.open(url + "/api/v1/activity", timeout=10) as response:
            events = json.load(response)["items"]
        assert sum(e["action"] == "image.push" and e["target"] == "fixture" for e in events) == 1
    finally:
        subprocess.run(["docker", "image", "rm", tag], env=env, check=True, timeout=30)


def exercise(env, url, docker):
    def post(route, body):
        request = urllib.request.Request(
            url + "/api/v1/" + route,
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json", "X-Berth-Csrf": "1", "Origin": url},
        )
        with HTTP.open(request, timeout=10) as response:
            return json.load(response)

    def cli(name, *command, success=True):
        result = subprocess.run(
            [BIN / "berth", "--harness", name, *command],
            env=env, timeout=10, capture_output=True, text=True,
        )
        assert (result.returncode == 0) == success, (name, command, result.returncode)
        return result.stdout if success else result.stderr

    with HTTP.open(url, timeout=10) as response:
        entry = response.read().decode()
    versioned = re.search(r'/assets/v/([a-f0-9]+)/app\.js', entry)
    assert versioned
    assets = url + "/assets/v/" + versioned.group(1) + "/"
    for name in ("app.js", "core.js", "app.css", "theme-init.js"):
        with HTTP.open(assets + name, timeout=10) as response:
            assert "immutable" in response.headers["Cache-Control"]
            assert response.read()
    with HTTP.open(url + "/api/v1/skill/SKILL.md", timeout=10) as response:
        skill = response.read()
        assert all(flag in skill for flag in (b"--harness", b"nodes --json", b"--node"))

    post("setup", {"username": "admin", "password": secrets.token_hex(16), "hub_public_url": url})
    join = post("nodes", {"name": "local-node"})["join_token"]
    test_enrollment(env, url, join)
    post("nodes", {"name": "other-node"})

    a = post("agents", {"name": "开发", "access": "full", "allowed_nodes": ["local-node"]})
    b = post("agents", {"name": "只读", "access": "read"})
    aid, bid = a["agent"]["id"], b["agent"]["id"]
    root = Path(env["HOME"]) / ".config/berth/harnesses"
    connect(env, url, "codex", aid, b["plaintext"], False)
    assert not (root / "codex.toml").exists()
    connect(env, url, "codex", aid, a["plaintext"])
    connect(env, url, "cursor", aid, a["plaintext"], False)
    assert not (root / "cursor.toml").exists()
    connect(env, url, "cursor", bid, b["plaintext"])
    connect(env, url, "codex", bid, b["plaintext"], False)
    assert root.stat().st_mode & 0o777 == 0o700
    assert (root / "codex.toml").stat().st_mode & 0o777 == 0o600
    cursor = (root / "cursor.toml").read_bytes()
    assert "开发 (agent, access=full)" in cli("codex", "whoami")
    nodes = json.loads(cli("codex", "nodes", "--json"))
    assert [node["name"] for node in nodes] == ["local-node"]
    assert {"arch", "region", "cpu_cores", "used_cpu_percent", "total_memory_mb", "used_memory_mb",
            "runtime_enforced_sandbox", "allowed_images", "tunnel_connected", "accepting_deploys"} <= nodes[0].keys()
    assert not any("token" in field for field in nodes[0])
    assert len(json.loads(cli("cursor", "nodes", "--json"))) == 2
    deploy = ("deploy", "placement-test", "ghcr.io/org/app:v1")
    assert "--node" in cli("codex", *deploy, success=False)
    assert "--node" in cli("codex", *deploy, "--local", success=False)
    assert "offline" in cli("codex", *deploy, "--node", "local-node", success=False)
    assert "403" in cli("codex", *deploy, "--node", "other-node", success=False)
    if docker:
        test_push(env, url)
    token = post(f"agents/{aid}/rotate", {})["token"]
    cli("codex", "whoami", success=False)
    connect(env, url, "third", aid, token, False)
    assert not (root / "third.toml").exists()
    connect(env, url, "codex", aid, token)
    assert "开发 (agent, access=full)" in cli("codex", "whoami")
    cli("codex", "disconnect")
    cli("codex", "whoami", success=False)
    assert not (root / "codex.toml").exists()
    assert (root / "cursor.toml").read_bytes() == cursor
    assert "只读 (agent, access=read)" in cli("cursor", "whoami")
    connect(env, url, "third", aid, token)
    assert "开发 (agent, access=full)" in cli("third", "whoami")


def test_store_guards(env, home):
    hub_data = home / "hub"
    assert hub_data.stat().st_mode & 0o777 == 0o700
    for file in ("berth.db", "master.key"):
        assert (hub_data / file).stat().st_mode & 0o777 == 0o600

    db = hub_data / "berth.db"
    key = hub_data / "master.key"
    key.rename(home / "saved-key")
    init = subprocess.run(
        [BIN / "berth-hub", "init", "--data-dir", hub_data, "--hub-public-url", "https://hub.example.com"],
        env={**env, "BERTH_PASSWORD": secrets.token_hex(16)}, capture_output=True, timeout=10,
    )
    assert init.returncode != 0 and b"master.key" in init.stderr and not key.exists()
    (home / "saved-key").rename(key)
    db.rename(home / "saved-db")
    reset = subprocess.run(
        [BIN / "berth-hub", "reset-password", "--data-dir", hub_data],
        env={**env, "BERTH_PASSWORD": secrets.token_hex(16)}, capture_output=True, timeout=10,
    )
    assert reset.returncode != 0 and not db.exists()


def main(home, docker):
    env = {"HOME": home, "PATH": os.environ["PATH"]}
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{sock.getsockname()[1]}"
    url = "http://" + address
    with subprocess.Popen([
        BIN / "berth-hub", "serve", "--data-dir", Path(home) / "hub",
        "--listen", address, "--gateway-listen", "127.0.0.1:0", "--public-scheme", "http",
    ], env=env) as hub:
        try:
            for _ in range(100):
                if hub.poll() is not None:
                    raise RuntimeError("Hub exited before startup")
                try:
                    HTTP.open(url + "/api/v1/health", timeout=1).close()
                    break
                except urllib.error.URLError:
                    time.sleep(0.05)
            else:
                raise TimeoutError("Hub did not start")
            exercise(env, url, docker)
        finally:
            hub.terminate()
            hub.wait(timeout=10)
    test_store_guards(env, Path(home))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin-dir", type=Path, default=DEFAULT_BIN, help="Directory with all three Berth binaries")
    parser.add_argument("--docker", action="store_true", help="Also test local push and cache hits")
    args = parser.parse_args()
    BIN = args.bin_dir.resolve()
    with tempfile.TemporaryDirectory() as home:
        main(home, args.docker)
    print("Node enrollment, Harness isolation, rotation and disconnect passed")
