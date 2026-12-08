# Berth CLI & Skill Lifecycle

Load this reference when `~/.config/berth/bin/berth` (`%USERPROFILE%\.config\berth\bin\berth.exe` on Windows) is missing, does not match `berth 1.0.0`, lacks `~/.config/berth/config.toml`, or when the user asks to uninstall Berth locally.

## 1. Install or Upgrade Private `berth` CLI (`v1.0.0`)

Always install on the **Harness host OS** (never inside WSL2 when running on Windows, and never into `PATH`). Every download must verify `SHA256SUMS.txt` before moving the binary into place:

- **Windows `amd64` (PowerShell 5.1+)**:
  ```powershell
  $ErrorActionPreference = 'Stop'
  $ver = 'v1.0.0'; $asset = 'berth-cli-windows-amd64.zip'
  $base = "https://github.com/L4nterns/berth/releases/download/$ver"
  $binDir = Join-Path $env:USERPROFILE '.config\berth\bin'
  $tmp = Join-Path ([IO.Path]::GetTempPath()) ('berth-cli-' + [Guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Force $tmp, $binDir | Out-Null
  try {
    Invoke-WebRequest "$base/$asset" -OutFile "$tmp\$asset" -UseBasicParsing
    Invoke-WebRequest "$base/SHA256SUMS.txt" -OutFile "$tmp\SHA256SUMS.txt" -UseBasicParsing
    $line = (Get-Content "$tmp\SHA256SUMS.txt") | Where-Object { $_ -match "\s\*?$([Regex]::Escape($asset))$" } | Select-Object -First 1
    $exp = if ($line) { ($line.Trim() -split '\s+')[0].ToLowerInvariant() } else { '' }
    $act = (Get-FileHash "$tmp\$asset" -Algorithm SHA256).Hash.ToLowerInvariant()
    if (-not $exp -or $act -ne $exp) { throw "SHA-256 mismatch for $asset" }
    Expand-Archive "$tmp\$asset" -DestinationPath $tmp -Force
    Move-Item "$tmp\berth.exe" (Join-Path $binDir 'berth.exe') -Force
  } finally { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue }
  & (Join-Path $binDir 'berth.exe') --version
  ```

- **macOS `arm64` & Linux `amd64` / `arm64`**:
  ```sh
  set -eu
  ver="v1.0.0"
  case "$(uname -s)/$(uname -m)" in
    Darwin/arm64) asset="berth-cli-darwin-arm64.tar.gz" ;;
    Linux/x86_64|Linux/amd64) asset="berth-cli-linux-amd64.tar.gz" ;;
    Linux/aarch64|Linux/arm64) asset="berth-cli-linux-arm64.tar.gz" ;;
    *) echo "Unsupported platform: $(uname -s)/$(uname -m)" >&2; exit 1 ;;
  esac
  base="https://github.com/L4nterns/berth/releases/download/$ver"
  bindir="$HOME/.config/berth/bin"
  tmp="$(umask 077 && mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  mkdir -p "$HOME/.config/berth" "$bindir" && chmod 700 "$HOME/.config/berth"
  curl -fsSL "$base/$asset" -o "$tmp/$asset"
  curl -fsSL "$base/SHA256SUMS.txt" -o "$tmp/SHA256SUMS.txt"
  exp="$(tr -d '\r' < "$tmp/SHA256SUMS.txt" | awk -v f="$asset" '$2 == f || $2 == ("*" f) { print tolower($1); exit }')"
  if command -v sha256sum >/dev/null 2>&1; then act="$(sha256sum "$tmp/$asset" | awk '{print tolower($1)}')"; else act="$(shasum -a 256 "$tmp/$asset" | awk '{print tolower($1)}')"; fi
  [ -n "$exp" ] && [ "$act" = "$exp" ] || { echo "SHA-256 mismatch for $asset" >&2; exit 1; }
  tar -xzf "$tmp/$asset" -C "$tmp"
  install -m 0755 "$tmp/berth" "$bindir/berth"
  "$bindir/berth" --version
  ```

Confirm the final line prints `berth 1.0.0`.

## 2. Credentials Setup & Recovery

- Credentials live in `~/.config/berth/config.toml` (`0600` on Unix; BOM-free UTF-8 on Windows).
- If `berth` reports `Missing Berth credentials`, tell the user to open **Hub Web Console → Harness → Connect**, run Step 2's no-echo terminal command on their host machine, and paste their Harness key there. Never ask the user to paste a `bt_...` key into chat, and never read `config.toml`.

## 3. Complete Local Uninstall

When the user asks to uninstall Berth from this machine:

1. Without reading `config.toml`, delete `~/.config/berth/config.toml` and `~/.config/berth/bin` (remove `~/.config/berth` only if empty so any colocated macOS `hub.env` is preserved):
   - **Windows PowerShell**:
     ```powershell
     Remove-Item -LiteralPath "$env:USERPROFILE\.config\berth\config.toml", "$env:USERPROFILE\.config\berth\bin" -Recurse -Force -ErrorAction SilentlyContinue
     try { [IO.Directory]::Delete("$env:USERPROFILE\.config\berth", $false) } catch {}
     ```
   - **macOS / Linux**:
     ```sh
     rm -rf "$HOME/.config/berth/config.toml" "$HOME/.config/berth/bin"
     rmdir "$HOME/.config/berth" 2>/dev/null || true
     ```
2. Remove the installed `berth-deploy` skill directory from your Harness skills folder (or run `npx -y skills remove berth-deploy -g` if installed via `skills`).
3. Remind the user they can also delete the corresponding Harness key in **Hub Web Console → Harness** to revoke server-side access immediately.
