# CLI installation and Harness credentials

All commands on this page run **on the Harness host, as its OS user**. A Windows Harness uses the Windows CLI even when Docker runs in WSL. Each Harness has a separate local name and key. All Harnesses under that user share the same executable.

## Install the shared CLI

Choose one block for the host OS. The scripts download the `v1.0.0` release, verify the selected archive against `SHA256SUMS.txt` and install into the user's private bin directory. Leave `PATH` unchanged.

### Windows x64 · PowerShell 5.1 or later · Harness user

```powershell
& {
  $ErrorActionPreference = 'Stop'
  $ver = 'v1.0.0'
  $asset = 'berth-cli-windows-amd64.zip'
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
    Move-Item -LiteralPath "$tmp\berth.exe" -Destination (Join-Path $binDir 'berth.exe') -Force
  } finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
  & (Join-Path $binDir 'berth.exe') --version
  & (Join-Path $binDir 'berth.exe') --help
}
```

### macOS Apple silicon or Linux x64 / ARM64 · zsh / Bash · Harness user

```sh
(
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
  mkdir -p "$bindir"
  chmod 700 "$HOME/.config/berth"
  curl -fsSL "$base/$asset" -o "$tmp/$asset"
  curl -fsSL "$base/SHA256SUMS.txt" -o "$tmp/SHA256SUMS.txt"
  exp="$(tr -d '\r' < "$tmp/SHA256SUMS.txt" | awk -v f="$asset" '$2 == f || $2 == ("*" f) { print tolower($1); exit }')"
  if command -v sha256sum >/dev/null 2>&1; then
    act="$(sha256sum "$tmp/$asset" | awk '{print tolower($1)}')"
  else
    act="$(shasum -a 256 "$tmp/$asset" | awk '{print tolower($1)}')"
  fi
  [ -n "$exp" ] && [ "$act" = "$exp" ] || { echo "SHA-256 mismatch for $asset" >&2; exit 1; }
  tar -xzf "$tmp/$asset" -C "$tmp"
  install -m 0755 "$tmp/berth" "$bindir/berth"
  "$bindir/berth" --version
  "$bindir/berth" --help
)
```

The executable must print `berth 1.0.0` and list `--harness`, `connect` and `disconnect` in help. If verification fails, stop and report the failed check.

## Connect, rotate or change a binding

1. **Browser · Hub console** — The user opens **Harness → Connect** for the intended key and enters a unique local name. The examples use `codex`. Replace it with the name in the Connect prompt. Ask for the name if needed. Never request a secret in chat.
2. **Harness chat** — The user sends only the first prompt. If the Skill is missing, run `npx -y skills add L4nterns/berth -g` as the Harness user in Windows PowerShell or macOS / Linux zsh or Bash. Verify the shared executable on this host. The Skill is also available at the Hub path `/api/v1/skill/SKILL.md` with its relative references.
3. **Private terminal · user only** — The user selects the Harness OS in the console and runs the generated `connect` command, including its exact Hub URL and key ID. Use PowerShell on Windows or zsh / Bash on macOS and Linux. Paste the key only at the hidden prompt. The CLI checks the key ID before saving it.
4. **Harness host** — Verify the selected name using the matching command below. Never open or enumerate credential files.

| Host OS | Credential written by the CLI |
| --- | --- |
| Windows | `%USERPROFILE%\.config\berth\harnesses\<name>.toml` |
| macOS / Linux | `~/.config/berth/harnesses/<name>.toml` |

**Windows · PowerShell · Harness user**

```powershell
& "$env:USERPROFILE\.config\berth\bin\berth.exe" --harness codex whoami
```

**macOS / Linux · zsh / Bash · Harness user**

```sh
"$HOME/.config/berth/bin/berth" --harness codex whoami
```

Check the reported principal and scope. Each key can bind to one local name per OS account. Use a separate key for each Harness. After key rotation, repeat Connect with the same name. To rename a binding, have the user disconnect the original name first.

## Disconnect one Harness locally

Use only the name requested by the user. The operation works offline and removes exactly that local credential. Keep the other names, shared CLI, Skill and any Hub settings intact.

**Windows · PowerShell · Harness user**

```powershell
& "$env:USERPROFILE\.config\berth\bin\berth.exe" --harness codex disconnect
```

**macOS / Linux · zsh / Bash · Harness user**

```sh
"$HOME/.config/berth/bin/berth" --harness codex disconnect
```

Check the exit status. To revoke access on every device using this key, the owner deletes the key separately in the Hub console.
