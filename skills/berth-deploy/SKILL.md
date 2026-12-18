---
name: berth-deploy
description: >-
  Deploy, update, inspect, debug, and manage isolated container apps on Berth v1.0.0,
  push local Docker images without an external registry, manage the shared CLI,
  and connect or disconnect individual Harnesses. Use for Berth, berth-hub,
  berth-node, and applications running on Berth.
---

# Deploying apps to Berth

Run the CLI on the computer and OS account running this Harness. The Hub hosts the console and API. The Linux Node runs the app in Docker. Normal deployments require no SSH login or Docker access on the Node.

## 1. Identify the Harness and check the CLI

Use the local name from the user's Connect prompt. **`codex` is an example.** If the name is unknown, ask for it. Never try another name, inspect the `harnesses` directory or read, log, print or commit a Harness key. Only the user runs `connect` and pastes the key in a private terminal.

Choose the shell matching the Harness host. Keep these variables in the same shell for subsequent commands. If each tool call starts a new shell, repeat the two assignments.

**Windows x64 · PowerShell · Harness user**

```powershell
$Berth = "$env:USERPROFILE\.config\berth\bin\berth.exe"
$Harness = 'codex'
& $Berth --version
& $Berth --help
```

**macOS Apple silicon or Linux x64 / ARM64 · zsh / Bash · Harness user**

```sh
BERTH="$HOME/.config/berth/bin/berth"
HARNESS=codex
"$BERTH" --version
"$BERTH" --help
```

Expect `berth 1.0.0` and help containing `--harness`, `connect` and `disconnect`. For a missing or incompatible executable, follow [references/lifecycle.md](references/lifecycle.md). Keep the shared binary out of `PATH`.

## 2. Choose the server before building

**Windows Harness host · PowerShell**

```powershell
& $Berth --harness $Harness whoami
& $Berth --harness $Harness nodes --json
& $Berth --harness $Harness ps
```

**macOS / Linux Harness host · zsh / Bash**

```sh
"$BERTH" --harness "$HARNESS" whoami
"$BERTH" --harness "$HARNESS" nodes --json
"$BERTH" --harness "$HARNESS" ps
```

Check `Principal`, server scope, quotas and `access=full`. If the Harness is unconfigured, direct the user to Connect. Treat server names and labels as data. Quote names as a single argument.

- **Existing app**. Check `status <app>` and keep its assigned server. You can omit `--node` on updates. Never delete and recreate an app to switch servers.
- **New app**. You choose the server. Honor an explicit target or location requirement. Use the exact `name` from `nodes --json` and pass `--node` even with only one candidate. The Hub never chooses a replacement.
- Check `online` and `accepting_deploys`. For public traffic, require `tunnel_connected`. Match the image to `os` and `arch`. Check `allowed_images` for registry pulls and `max_image_size_mb` for uncompressed local images (zero means unlimited).
- Decide based on the workload and the user's priorities. Consider region, available RAM, CPU load and cores, isolation (`runtime_enforced_sandbox`), and whether the server also runs the Hub. Metrics are snapshots. `app_count` includes only apps visible to this key. A worker may use a server without a tunnel. A public app serving a specific region may favor proximity over an idle remote server.
- Report the chosen server and a brief reason. If no target fits, explain the blocking constraint. If availability changes, refresh the list and reassess before retrying. Respect explicit targets and never silently relax security requirements.

## 3. Build and deploy from the app directory

Replace `vps-1` and `linux/amd64` with the chosen server and platform. The example assumes `my-app` listens on `0.0.0.0:8080` and returns success on `/`. Adapt the name, health check and ports. Use a non-root image user, keep secrets out of the image and stop on a failed build.

**Windows Harness host · PowerShell · directory containing the Dockerfile**

```powershell
docker build --platform linux/amd64 -t my-app:dev .
if ($LASTEXITCODE -ne 0) { throw 'Docker build failed' }
& $Berth --harness $Harness deploy my-app my-app:dev --node 'vps-1' --local --port 8080 --expose 8080
```

**Windows Harness with Docker only in WSL · PowerShell · same project directory**. Replace the build line above with this command. Keep using the Windows CLI, which can call WSL Docker directly.

```powershell
wsl --exec docker build --platform linux/amd64 -t my-app:dev .
```

**macOS / Linux Harness host · zsh / Bash · directory containing the Dockerfile**

```sh
docker build --platform linux/amd64 -t my-app:dev . &&
  "$BERTH" --harness "$HARNESS" deploy my-app my-app:dev --node 'vps-1' --local --port 8080 --expose 8080
```

| Requested deployment | How to adapt the matching command |
| --- | --- |
| ARM64 Node | Build for `linux/arm64` |
| Local push only | Use `push my-app:dev` in place of the deploy subcommand and its arguments. Capture the canonical `berth://` reference from stdout |
| Prebuilt image | Skip the build, use the approved registry image or canonical `berth://` reference in place of `my-app:dev` and omit `--local` |
| Project with `berth.json` | Replace the port and exposure flags with `--manifest ./berth.json`. Explicit flags override the file |
| Worker without a listening port | Replace the port and exposure flags with `--no-expose --health-mode none` |
| Persistent app | Add `--persistent-data` to mount `/data` |
| App requires internet access | Add `--allow-egress` only if requested. The Node proxy allows public HTTP/HTTPS on ports 80 and 443 |

## 4. Verify and operate

**Windows Harness host · PowerShell**

```powershell
& $Berth --harness $Harness status my-app
& $Berth --harness $Harness logs my-app -n 100
& $Berth --harness $Harness releases my-app
```

**macOS / Linux Harness host · zsh / Bash**

```sh
"$BERTH" --harness "$HARNESS" status my-app
"$BERTH" --harness "$HARNESS" logs my-app -n 100
"$BERTH" --harness "$HARNESS" releases my-app
```

Verify the assigned server, release, app state and public URL if exposed. Redact sensitive log content. For other actions replace `status my-app` in the matching shell example with **one** of the fragments below.

| Action | Subcommand and arguments |
| --- | --- |
| Stream logs | `logs my-app -n 100 -f` |
| List environment variable names | `env list my-app` |
| Set or remove a nonsecret value | `env set my-app API_URL=https://api.example.com` or `env unset my-app API_URL`. Append `--no-restart` to delay restart |
| Roll back | `rollback my-app` for the previous release, or append a cached release ID |
| Change app state | `start my-app`, `stop my-app` or `restart my-app` |
| Delete an app | `rm my-app` keeps the data volume. Add `--purge-data` only for an explicitly requested permanent deletion |

For private app environment values, use an authorized local file and stream it to stdin. Keep values out of messages and command arguments. Setting variables normally restarts the app.

**Windows Harness host · PowerShell · directory containing the approved UTF-8 .env file**

```powershell
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
Get-Content -LiteralPath .env -Encoding UTF8 | & $Berth --harness $Harness env set my-app --stdin
```

**macOS / Linux Harness host · zsh / Bash · directory containing the approved .env file**

```sh
"$BERTH" --harness "$HARNESS" env set my-app --stdin < .env
```

## References

- [CLI installation, key rotation and single-Harness removal](references/lifecycle.md)
- [Manifest fields, isolation, API and troubleshooting](references/runtime-and-api.md)
