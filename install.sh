#!/bin/sh
# Berth server installer (hub / node)
# Run sh install.sh --help for Linux Hub, macOS Hub and Linux Node examples.
# On Windows, run the extracted Hub executable in PowerShell.
set -eu

BERTH_REPO="${BERTH_REPO:-L4nterns/berth}"
BERTH_VERSION="${BERTH_VERSION:-latest}"
BERTH_DOWNLOAD_BASE="${BERTH_DOWNLOAD_BASE:-}"
OPT_BIN_DIR="/opt/berth/bin"
ETC_DIR="/etc/berth"
SYSTEMD_DIR="/etc/systemd/system"
HUB_DATA_DIR="/var/lib/berth-hub"

TMP_DIR=""
TTY_ECHO_RESTORE=""
DOWNLOADED_ARCHIVE=""
PROMPTED_HUB_URL=""
READ_JOIN_TOKEN=""
ENROLLED_NODE_TOKEN=""

log() {
    printf '[berth] %s\n' "$*" >&2
}

warn() {
    printf '[berth] WARN: %s\n' "$*" >&2
}

die() {
    printf '[berth] ERROR: %s\n' "$*" >&2
    exit 1
}

require_terminal() {
    # A piped sudo may put /dev/tty in a different job from the installer.
    [ -t 0 ] && [ -t 2 ] || die "Interactive enrollment requires a terminal. Download install.sh first and run sh install.sh node as root, or pass --hub-url and --join-token-file."
}

restore_tty() {
    if [ -n "$TTY_ECHO_RESTORE" ]; then
        stty "$TTY_ECHO_RESTORE" 2>/dev/null || warn "Could not restore the terminal. Run stty sane in this terminal."
        TTY_ECHO_RESTORE=""
    fi
}

cleanup() {
    restore_tty
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
        TMP_DIR=""
    fi
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

usage() {
    cat <<'EOF'
Berth Server Installer — install berth-hub or berth-node.

Usage:
  install.sh hub [options]
  install.sh node [options]

Common options:
  -h, --help                  Show this help
  --version <vX.Y.Z|latest>   Release version to install (env: BERTH_VERSION, default: latest)
  --repo <owner/repo>         GitHub repository (env: BERTH_REPO, default: L4nterns/berth)

Hub options (Linux amd64/arm64 with systemd, or macOS arm64 with LaunchAgent):
  --listen <addr>             Console/API listen address (default: 127.0.0.1:8081)
  --gateway-listen <addr>     Wildcard app gateway listen address (default: 127.0.0.1:8082)
  --public-scheme <https|http> Public URL scheme (default: https; use http for local dev)
  --gateway-timeout-secs <n>  Gateway upstream timeout in seconds (10-3600, default: 120)
  --image-cache-mb <n>        Local image push cache limit in MiB (0 disables, default: 4096)
  --trusted-proxies <cidrs>   Comma-separated trusted proxy IPs/CIDRs
  --install-dir <dir>         Target binary directory on macOS (default: ~/.local/bin)
  --no-start                  Install binary and service unit without starting the service

Node options (Linux amd64/arm64 + Docker):
  --hub-url <url>             Berth Hub URL (env: BERTH_HUB_URL, e.g. https://console.example.com)
  --join-token-file <path>    Read single-use join token from a file (else BERTH_JOIN_TOKEN or TTY prompt; exchanged once for a persistent BERTH_NODE_TOKEN)
  --allowed-images <csv>      Remote OCI allowlist (default: docker.io,ghcr.io,quay.io,gcr.io,mcr.microsoft.com,public.ecr.aws; "" or "none" = local berth:// push only)
  --max-image-size-mb <n>     Max uncompressed image size in MiB (default: 2048; 0 = unlimited)
  --require-gvisor            Fail if gVisor (runsc) is not configured in Docker
  --drain                     Force host-level drain mode (BERTH_NODE_DRAIN=true)
  --foreground                Install binary and run berth-node in foreground (no systemd)
  --no-start                  Install binary, config, and unit without starting the service

Linux Hub host (systemd, shell with sudo) — local setup:
  curl -fsSL https://github.com/L4nterns/berth/releases/latest/download/install.sh | sudo sh -s -- hub --public-scheme http

macOS Hub host (Apple silicon, Terminal as the signed-in user) — local setup:
  curl -fsSL https://github.com/L4nterns/berth/releases/latest/download/install.sh | sh -s -- hub --public-scheme http

Linux Node host (Docker and systemd, root or sudo):
  Run the entire command from Hub Console > Servers > Add server in a terminal.
  Paste the one-time key at the hidden prompt and press Enter.

Uninstall (offline, built into the installed binaries):
  Linux Hub  : sudo berth-hub uninstall
  macOS Hub  : "$HOME/.local/bin/berth-hub" uninstall
  Linux Node : sudo berth-node uninstall
EOF
}

require_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "Required command '$1' not found."
}

require_root() {
    if [ "$(id -u)" -ne 0 ]; then
        die "This command must be run as root (re-run with sudo)."
    fi
}

has_systemd() {
    command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]
}

has_runsc_binary() {
    runsc_bin="$(command -v runsc 2>/dev/null || true)"
    if [ -n "$runsc_bin" ] && [ -x "$runsc_bin" ]; then
        return 0
    fi
    for cand in /usr/bin/runsc /usr/local/bin/runsc /sbin/runsc; do
        if [ -x "$cand" ]; then
            return 0
        fi
    done
    return 1
}

detect_os() {
    os="$(uname -s | tr '[:upper:]' '[:lower:]')"
    case "$os" in
        linux) printf 'linux' ;;
        darwin) printf 'darwin' ;;
        *) die "Unsupported operating system: $os" ;;
    esac
}

detect_arch() {
    arch="$(uname -m)"
    case "$arch" in
        x86_64|amd64) printf 'amd64' ;;
        aarch64|arm64) printf 'arm64' ;;
        *) die "Unsupported CPU architecture: $arch (supported: amd64, arm64)" ;;
    esac
}

validate_os_arch() {
    _os="$1"
    _arch="$2"
    if [ "$_os" = "darwin" ] && [ "$_arch" != "arm64" ]; then
        die "macOS $_arch is not supported; prebuilt macOS releases target arm64 (Apple Silicon)."
    fi
}

validate_repo() {
    case "$1" in
        ''|*/*/*|*[![:alnum:]._/-]*)
            die "Invalid repository '$1' (expected owner/repo)."
            ;;
        */*)
            ;;
        *)
            die "Invalid repository '$1' (expected owner/repo)."
            ;;
    esac
}

normalize_version() {
    v="$1"
    if [ -z "$v" ] || [ "$v" = "latest" ]; then
        printf 'latest'
        return
    fi
    case "$v" in
        *[![:alnum:]._+-]*)
            die "Invalid version '$v'."
            ;;
        [0-9]*)
            printf 'v%s' "$v"
            ;;
        *)
            printf '%s' "$v"
            ;;
    esac
}

validate_env_value() {
    label="$1"
    val="$2"
    case "$val" in
        *'
'*|*'	'*|*' '*|*\"*|*\'*|*\\*)
            die "$label contains whitespace, quotes, backslashes, or control characters."
            ;;
    esac
    if printf '%s' "$val" | LC_ALL=C grep -q '[[:cntrl:]]'; then
        die "$label contains invalid control characters."
    fi
}

validate_number() {
    case "$2" in
        ''|*[!0-9]*) die "$1 must be an integer." ;;
    esac
    [ "$2" -ge "$3" ] && [ "$2" -le "$4" ] || die "$1 must be between $3 and $4."
}

validate_path_arg() {
    label="$1"
    val="$2"
    case "$val" in
        *'
'*)
            die "$label contains invalid control characters."
            ;;
    esac
    if printf '%s' "$val" | LC_ALL=C grep -q '[[:cntrl:]]'; then
        die "$label contains invalid control characters."
    fi
}

validate_hub_url() {
    url="$1"
    [ -n "$url" ] || die "Hub URL cannot be empty."
    validate_env_value "Hub URL" "$url"
    case "$url" in
        http://*|https://*) ;;
        *) die "Hub URL must start with http:// or https:// (got '$url')." ;;
    esac
}

download_file() {
    url="$1"
    dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --retry 3 --retry-delay 1 -o "$dest" "$url" \
            || die "Failed to download $url"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$dest" "$url" \
            || die "Failed to download $url"
    else
        die "Neither 'curl' nor 'wget' is installed."
    fi
}

sha256_file() {
    file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" | awk '{print tolower($1)}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file" | awk '{print tolower($1)}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$file" | awk '{print tolower($NF)}'
    else
        die "Cannot verify SHA-256: install sha256sum, shasum, or openssl."
    fi
}

release_base_url() {
    if [ -n "$BERTH_DOWNLOAD_BASE" ]; then
        printf '%s' "${BERTH_DOWNLOAD_BASE%/}"
        return
    fi
    validate_repo "$BERTH_REPO"
    ver="$(normalize_version "$BERTH_VERSION")"
    if [ "$ver" = "latest" ]; then
        printf 'https://github.com/%s/releases/latest/download' "$BERTH_REPO"
    else
        printf 'https://github.com/%s/releases/download/%s' "$BERTH_REPO" "$ver"
    fi
}

make_tmp_dir() {
    if [ -z "$TMP_DIR" ]; then
        TMP_DIR="$(umask 077 && mktemp -d)" || die "Failed to create temporary directory."
    fi
}

download_and_verify() {
    asset="$1"
    make_tmp_dir
    base="$(release_base_url)"
    archive="$TMP_DIR/$asset"
    sums="$TMP_DIR/SHA256SUMS.txt"

    log "Downloading $asset from $base ..."
    download_file "$base/$asset" "$archive"
    download_file "$base/SHA256SUMS.txt" "$sums"

    expected="$(tr -d '\r' < "$sums" | awk -v f="$asset" '$2 == f || $2 == ("*" f) { print tolower($1); exit }')"
    [ -n "$expected" ] || die "SHA256SUMS.txt does not contain an entry for '$asset'."
    actual="$(sha256_file "$archive")"
    if [ "$actual" != "$expected" ]; then
        die "SHA-256 mismatch for $asset (expected $expected, got $actual)."
    fi
    log "Verified SHA-256 checksum for $asset."
    DOWNLOADED_ARCHIVE="$archive"
}

atomic_install_bin() {
    src="$1"
    dst="$2"
    dir="$(dirname "$dst")"
    mkdir -p "$dir"
    tmp="$(mktemp "${dst}.tmp.XXXXXX")"
    cp "$src" "$tmp"
    chmod 0755 "$tmp"
    mv -f "$tmp" "$dst"
}

link_to_usr_local() {
    target="$1"
    name="$(basename "$target")"
    mkdir -p /usr/local/bin
    ln -sfn "$target" "/usr/local/bin/$name"
}

ensure_berth_user() {
    if id -u berth >/dev/null 2>&1; then
        return 0
    fi
    nologin="/bin/false"
    for cand in /usr/sbin/nologin /sbin/nologin /bin/false; do
        if [ -x "$cand" ]; then
            nologin="$cand"
            break
        fi
    done
    if command -v useradd >/dev/null 2>&1; then
        useradd --system --no-create-home --shell "$nologin" --user-group berth \
            || die "Failed to create system user 'berth'."
    elif command -v adduser >/dev/null 2>&1; then
        adduser -S -D -H -s "$nologin" berth \
            || die "Failed to create system user 'berth'."
    else
        die "Neither 'useradd' nor 'adduser' is available to create user 'berth'."
    fi
    mkdir -p "$ETC_DIR"
    chmod 0700 "$ETC_DIR"
    (umask 077; id -u berth > "$ETC_DIR/hub.uid")
    log "Created system user 'berth'."
}

upsert_env_key() {
    file="$1"
    key="$2"
    val="$3"
    make_tmp_dir
    out="$TMP_DIR/env.tmp.$$"
    (
        umask 077
        if [ -f "$file" ]; then
            awk -v k="$key" -v v="$val" '
                BEGIN { done = 0 }
                $0 ~ ("^" k "=") { print k "=" v; done = 1; next }
                { print }
                END { if (!done) print k "=" v }
            ' "$file" > "$out"
        else
            printf '%s=%s\n' "$key" "$val" > "$out"
        fi
    )
    chmod 0600 "$out"
    chown root:root "$out" 2>/dev/null || true
    mv -f "$out" "$file"
}

write_hub_unit() {
    make_tmp_dir
    unit_tmp="$TMP_DIR/berth-hub.service"
    cat > "$unit_tmp" <<'EOF'
[Unit]
Description=Berth Hub — Web Console, Public Gateway & Node Orchestrator
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=berth
Group=berth
StateDirectory=berth-hub
StateDirectoryMode=0700
Environment=BERTH_DATA_DIR=/var/lib/berth-hub
Environment=BERTH_LISTEN=127.0.0.1:8081
Environment=BERTH_GATEWAY_LISTEN=127.0.0.1:8082
Environment=BERTH_PUBLIC_SCHEME=https
EnvironmentFile=-/etc/berth/hub.env
ExecStart=/opt/berth/bin/berth-hub serve
Restart=always
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/berth-hub
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
UMask=0077
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
    chmod 0644 "$unit_tmp"
    mv -f "$unit_tmp" "$SYSTEMD_DIR/berth-hub.service"
}

write_node_unit() {
    docker_group="$1"
    has_docker_unit="$2"
    make_tmp_dir
    unit_tmp="$TMP_DIR/berth-node.service"

    after_line="After=network-online.target"
    requires_line=""
    if [ "$has_docker_unit" = "1" ]; then
        after_line="After=network-online.target docker.service"
        requires_line="Requires=docker.service"
    fi

    supp_line=""
    if [ -n "$docker_group" ]; then
        supp_line="SupplementaryGroups=$docker_group"
    fi

    {
        printf '[Unit]\n'
        printf 'Description=Berth Node — Isolated Container Compute Node (gVisor / Docker)\n'
        printf '%s\n' "$after_line"
        if [ -n "$requires_line" ]; then
            printf '%s\n' "$requires_line"
        fi
        printf '\n[Service]\n'
        printf 'Type=simple\n'
        printf 'DynamicUser=true\n'
        printf 'User=berth-node\n'
        if [ -n "$supp_line" ]; then
            printf '%s\n' "$supp_line"
        fi
        cat <<'EOF'
EnvironmentFile=/etc/berth/node.env
ExecStart=/opt/berth/bin/berth-node
Restart=always
RestartSec=3
TimeoutStopSec=30
NoNewPrivileges=true
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
UMask=0077
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
    } > "$unit_tmp"
    chmod 0644 "$unit_tmp"
    mv -f "$unit_tmp" "$SYSTEMD_DIR/berth-node.service"
}

prompt_hub_url() {
    require_terminal
    printf 'Enter Berth Hub URL (e.g. https://console.example.com): ' >&2
    IFS= read -r input_url || die "Hub URL input cancelled."
    input_url="$(printf '%s' "$input_url" | tr -d '\r')"
    validate_hub_url "$input_url"
    PROMPTED_HUB_URL="$input_url"
}

read_join_token() {
    token_file="$1"
    raw=""
    if [ -n "$token_file" ]; then
        [ -r "$token_file" ] || die "Cannot read join token file '$token_file'."
        raw="$(cat "$token_file")"
    elif [ -n "${BERTH_JOIN_TOKEN:-}" ]; then
        raw="$BERTH_JOIN_TOKEN"
    else
        require_terminal
        TTY_ECHO_RESTORE="$(stty -g)" || die "Cannot read terminal settings."
        stty -echo || die "Cannot hide join token input."
        printf 'Paste join token (hidden), then press Enter: ' >&2
        IFS= read -r raw || die "Join token input cancelled."
        restore_tty
        printf '\n' >&2
    fi

    token="${raw%"$(printf '\r')"}"
    [ -n "$token" ] || die "Join token cannot be empty."
    validate_env_value "Join token" "$token"
    READ_JOIN_TOKEN="$token"
}

enroll_node_with_hub() {
    nb="$1"
    url="$2"
    jt="$3"
    make_tmp_dir
    tokfile="$TMP_DIR/join.token"
    ( umask 077; printf '%s\n' "$jt" > "$tokfile" )
    unset BERTH_JOIN_TOKEN BERTH_JOIN_TOKEN_FILE BERTH_NODE_TOKEN BERTH_NODE_TOKEN_FILE

    exec 3<"$tokfile"
    rm -f "$tokfile"
    log "Enrolling node with $url (single-use join token)..."
    set +e
    enrolled_tok="$("$nb" enroll --hub-url "$url" --join-token-stdin <&3)"
    enroll_rc=$?
    set -e
    exec 3<&-
    if [ "$enroll_rc" -ne 0 ]; then
        die "Node enrollment failed. Verify the Hub URL and ensure the single-use join token has not already been used."
    fi
    [ -n "$enrolled_tok" ] || die "berth-hub returned an empty node credential."
    validate_env_value "Node credential" "$enrolled_tok"
    ENROLLED_NODE_TOKEN="$enrolled_tok"
    unset enrolled_tok
}

write_node_env_file() {
    dst_env="$1"
    url="$2"
    ntok="$3"
    arunc="$4"
    aimages_set="$5"
    aimages="$6"
    max_mb="$7"
    drn="$8"
    make_tmp_dir
    env_tmp="$TMP_DIR/node.env.$$"
    (
        umask 077
        {
            printf '# Berth Node configuration (chmod 600, managed by install.sh)\n'
            printf 'BERTH_HUB_URL=%s\n' "$url"
            printf 'BERTH_NODE_TOKEN=%s\n' "$ntok"
            if [ "$arunc" -eq 1 ]; then
                printf 'BERTH_ALLOW_RUNC=true\n'
            fi
            if [ "$aimages_set" -eq 1 ]; then
                printf 'BERTH_ALLOWED_IMAGES=%s\n' "$aimages"
            fi
            if [ -n "$max_mb" ]; then
                printf 'BERTH_MAX_IMAGE_SIZE_MB=%s\n' "$max_mb"
            fi
            if [ "$drn" -eq 1 ]; then
                printf 'BERTH_NODE_DRAIN=true\n'
            fi
        } > "$env_tmp"
    )
    chmod 0600 "$env_tmp"
    if [ "$(id -u)" -eq 0 ]; then
        chown root:root "$env_tmp" 2>/dev/null || true
    fi
    mv -f "$env_tmp" "$dst_env"
    log "Wrote $dst_env (mode 0600)."
}

read_env_key() {
    file="$1"
    key="$2"
    if [ -f "$file" ]; then
        awk -F= -v k="$key" '$1 == k { sub("^" k "=", ""); print; exit }' "$file" 2>/dev/null || true
    fi
}

xml_escape() {
    printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'
}

write_macos_hub_plist() {
    plist_path="$1"
    hub_bin="$2"
    hub_data="$3"
    hub_env="$4"
    log_path="$5"

    eff_listen="$(read_env_key "$hub_env" "BERTH_LISTEN")"
    eff_gw="$(read_env_key "$hub_env" "BERTH_GATEWAY_LISTEN")"
    eff_scheme="$(read_env_key "$hub_env" "BERTH_PUBLIC_SCHEME")"
    eff_timeout="$(read_env_key "$hub_env" "BERTH_GATEWAY_TIMEOUT_SECS")"
    eff_cache="$(read_env_key "$hub_env" "BERTH_IMAGE_CACHE_MB")"
    eff_proxies="$(read_env_key "$hub_env" "BERTH_TRUSTED_PROXIES")"

    hub_bin_xml="$(xml_escape "$hub_bin")"
    hub_data_xml="$(xml_escape "$hub_data")"
    listen_xml="$(xml_escape "${eff_listen:-127.0.0.1:8081}")"
    gw_xml="$(xml_escape "${eff_gw:-127.0.0.1:8082}")"
    scheme_xml="$(xml_escape "${eff_scheme:-https}")"
    log_xml="$(xml_escape "$log_path")"

    mkdir -p "$(dirname "$plist_path")" "$(dirname "$log_path")"
    make_tmp_dir
    plist_tmp="$TMP_DIR/io.berth.hub.plist"
    {
        cat <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>io.berth.hub</string>
  <key>ProgramArguments</key>
  <array>
    <string>${hub_bin_xml}</string>
    <string>serve</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>BERTH_DATA_DIR</key>
    <string>${hub_data_xml}</string>
    <key>BERTH_LISTEN</key>
    <string>${listen_xml}</string>
    <key>BERTH_GATEWAY_LISTEN</key>
    <string>${gw_xml}</string>
    <key>BERTH_PUBLIC_SCHEME</key>
    <string>${scheme_xml}</string>
EOF
        if [ -n "$eff_timeout" ]; then
            printf '    <key>BERTH_GATEWAY_TIMEOUT_SECS</key>\n    <string>%s</string>\n' "$(xml_escape "$eff_timeout")"
        fi
        if [ -n "$eff_cache" ]; then
            printf '    <key>BERTH_IMAGE_CACHE_MB</key>\n    <string>%s</string>\n' "$(xml_escape "$eff_cache")"
        fi
        if [ -n "$eff_proxies" ]; then
            printf '    <key>BERTH_TRUSTED_PROXIES</key>\n    <string>%s</string>\n' "$(xml_escape "$eff_proxies")"
        fi
        cat <<EOF
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${log_xml}</string>
  <key>StandardErrorPath</key>
  <string>${log_xml}</string>
</dict>
</plist>
EOF
    } > "$plist_tmp"
    chmod 0644 "$plist_tmp"
    mv -f "$plist_tmp" "$plist_path"
}

local_dial_addr() {
    v6_any='[::]:'
    v6_zero='[::0]:'
    case "$1" in
        0.0.0.0:*)   printf '127.0.0.1:%s' "${1#0.0.0.0:}" ;;
        "${v6_any}"*)  printf '[::1]:%s' "${1#"$v6_any"}" ;;
        "${v6_zero}"*) printf '[::1]:%s' "${1#"$v6_zero"}" ;;
        *)           printf '%s' "$1" ;;
    esac
}

print_hub_guide() {
    printf '\nQuick Start  https://github.com/%s#quick-start\n' "$BERTH_REPO"
    printf 'Create the first owner before allowing public access. Follow the setup steps on Overview in the console.\n'
}

install_hub() {
    listen=""
    gateway_listen=""
    public_scheme=""
    gateway_timeout_secs=""
    image_cache_mb=""
    trusted_proxies=""
    install_dir=""
    no_start=0

    while [ "$#" -gt 0 ]; do
        case "$1" in
            --version) [ "$#" -ge 2 ] || die "--version requires a value"; BERTH_VERSION="$2"; shift 2 ;;
            --repo) [ "$#" -ge 2 ] || die "--repo requires a value"; BERTH_REPO="$2"; shift 2 ;;
            --listen) [ "$#" -ge 2 ] || die "--listen requires a value"; listen="$2"; shift 2 ;;
            --gateway-listen) [ "$#" -ge 2 ] || die "--gateway-listen requires a value"; gateway_listen="$2"; shift 2 ;;
            --public-scheme) [ "$#" -ge 2 ] || die "--public-scheme requires a value"; public_scheme="$2"; shift 2 ;;
            --gateway-timeout-secs) [ "$#" -ge 2 ] || die "--gateway-timeout-secs requires a value"; gateway_timeout_secs="$2"; shift 2 ;;
            --image-cache-mb) [ "$#" -ge 2 ] || die "--image-cache-mb requires a value"; image_cache_mb="$2"; shift 2 ;;
            --trusted-proxies) [ "$#" -ge 2 ] || die "--trusted-proxies requires a value"; trusted_proxies="$2"; shift 2 ;;
            --install-dir) [ "$#" -ge 2 ] || die "--install-dir requires a value"; install_dir="$2"; shift 2 ;;
            --no-start) no_start=1; shift ;;
            -h|--help) usage; exit 0 ;;
            *) die "Unknown hub option: $1" ;;
        esac
    done

    os="$(detect_os)"
    arch="$(detect_arch)"
    validate_os_arch "$os" "$arch"
    require_cmd tar

    if [ -n "$listen" ]; then validate_env_value "--listen" "$listen"; fi
    if [ -n "$gateway_listen" ]; then validate_env_value "--gateway-listen" "$gateway_listen"; fi
    if [ -n "$public_scheme" ]; then
        case "$public_scheme" in
            http|https) ;;
            *) die "--public-scheme must be 'http' or 'https'." ;;
        esac
    fi
    if [ -n "$gateway_timeout_secs" ]; then validate_number "--gateway-timeout-secs" "$gateway_timeout_secs" 10 3600; fi
    if [ -n "$image_cache_mb" ]; then validate_number "--image-cache-mb" "$image_cache_mb" 0 17592186044415; fi
    if [ -n "$trusted_proxies" ]; then validate_env_value "--trusted-proxies" "$trusted_proxies"; fi
    if [ -n "$install_dir" ]; then validate_path_arg "--install-dir" "$install_dir"; fi

    if [ "$os" = "linux" ]; then
        require_root
    fi

    download_and_verify "berth-hub-${os}-${arch}.tar.gz"
    archive="$DOWNLOADED_ARCHIVE"
    extract_dir="$TMP_DIR/extract"
    mkdir -p "$extract_dir"
    tar -xzf "$archive" -C "$extract_dir"
    [ -f "$extract_dir/berth-hub" ] || die "Archive is missing berth-hub binary."

    if [ "$os" = "darwin" ]; then
        if [ -z "$install_dir" ]; then
            if [ "$(id -u)" -eq 0 ]; then
                install_dir="/usr/local/bin"
            else
                install_dir="${HOME}/.local/bin"
            fi
        fi
        hub_bin="${install_dir}/berth-hub"
        atomic_install_bin "$extract_dir/berth-hub" "$hub_bin"
        log "Installed berth-hub to $hub_bin."

        hub_data="${HOME}/.local/share/berth-hub"
        mkdir -p "$hub_data"
        chmod 0700 "$hub_data"

        cfg_dir="${HOME}/.config/berth"
        mkdir -p "$cfg_dir"
        chmod 0700 "$cfg_dir"
        hub_env="${cfg_dir}/hub.env"
        if [ ! -f "$hub_env" ]; then
            (
                umask 077
                cat > "$hub_env" <<'EOF'
# Berth Hub configuration (managed by install.sh, chmod 600)
# BERTH_LISTEN=127.0.0.1:8081
# BERTH_GATEWAY_LISTEN=127.0.0.1:8082
# BERTH_PUBLIC_SCHEME=https
# BERTH_GATEWAY_TIMEOUT_SECS=120
# BERTH_IMAGE_CACHE_MB=4096
# BERTH_TRUSTED_PROXIES=
EOF
            )
            chmod 0600 "$hub_env"
        fi
        [ -n "$listen" ] && upsert_env_key "$hub_env" "BERTH_LISTEN" "$listen"
        [ -n "$gateway_listen" ] && upsert_env_key "$hub_env" "BERTH_GATEWAY_LISTEN" "$gateway_listen"
        [ -n "$public_scheme" ] && upsert_env_key "$hub_env" "BERTH_PUBLIC_SCHEME" "$public_scheme"
        [ -n "$gateway_timeout_secs" ] && upsert_env_key "$hub_env" "BERTH_GATEWAY_TIMEOUT_SECS" "$gateway_timeout_secs"
        [ -n "$image_cache_mb" ] && upsert_env_key "$hub_env" "BERTH_IMAGE_CACHE_MB" "$image_cache_mb"
        [ -n "$trusted_proxies" ] && upsert_env_key "$hub_env" "BERTH_TRUSTED_PROXIES" "$trusted_proxies"

        plist="${HOME}/Library/LaunchAgents/io.berth.hub.plist"
        log_file="${HOME}/Library/Logs/berth-hub.log"
        write_macos_hub_plist "$plist" "$hub_bin" "$hub_data" "$hub_env" "$log_file"
        if [ "$no_start" -eq 1 ]; then
            log "Installed LaunchAgent $plist (--no-start specified)."
        elif command -v launchctl >/dev/null 2>&1; then
            uid="$(id -u)"
            if launchctl bootout "gui/${uid}" "$plist" 2>/dev/null; then
                sleep 1
            fi
            if launchctl bootstrap "gui/${uid}" "$plist" 2>/dev/null \
                || { sleep 1 && launchctl bootstrap "gui/${uid}" "$plist" 2>/dev/null; }; then
                log "LaunchAgent io.berth.hub loaded and running."
            else
                warn "Could not load LaunchAgent automatically (no GUI login session?)."
                log "Start manually with: $hub_bin serve --data-dir '$hub_data'"
            fi
        fi

        eff_listen="$(read_env_key "$hub_env" "BERTH_LISTEN")"
        eff_gw="$(read_env_key "$hub_env" "BERTH_GATEWAY_LISTEN")"
        eff_listen="${eff_listen:-${listen:-127.0.0.1:8081}}"
        eff_gw="${eff_gw:-${gateway_listen:-127.0.0.1:8082}}"
        dial_listen="$(local_dial_addr "$eff_listen")"
        dial_gw="$(local_dial_addr "$eff_gw")"
        ver_out="$("$hub_bin" --version 2>/dev/null || true)"
        printf '\n'
        log "Berth Hub installed successfully${ver_out:+ ($ver_out)}."
        printf '  Console & API : http://%s\n' "$dial_listen"
        printf '  App Gateway   : http://%s\n' "$dial_gw"
        printf '  Config file   : %s\n' "$hub_env"
        printf '  Data dir      : %s\n' "$hub_data"
        printf '  Logs          : %s\n' "$log_file"
        printf '  Uninstall     : "%s" uninstall\n' "$hub_bin"
        case ":${PATH}:" in
            *":${install_dir}:"*) ;;
            *)
                printf '\nAdd %s to your PATH:\n' "$install_dir"
                printf '  export PATH="%s:$PATH"\n' "$install_dir"
                ;;
        esac
        print_hub_guide
        return 0
    fi

    atomic_install_bin "$extract_dir/berth-hub" "$OPT_BIN_DIR/berth-hub"
    link_to_usr_local "$OPT_BIN_DIR/berth-hub"
    log "Installed berth-hub to $OPT_BIN_DIR/berth-hub (linked into /usr/local/bin/berth-hub)."

    ensure_berth_user
    mkdir -p "$HUB_DATA_DIR"
    chown berth:berth "$HUB_DATA_DIR"
    chmod 0700 "$HUB_DATA_DIR"

    mkdir -p "$ETC_DIR"
    chmod 0700 "$ETC_DIR"
    chown root:root "$ETC_DIR" 2>/dev/null || true

    hub_env="$ETC_DIR/hub.env"
    if [ ! -f "$hub_env" ]; then
        (
            umask 077
            cat > "$hub_env" <<'EOF'
# Berth Hub configuration (managed by install.sh, chmod 600)
# Uncomment or edit values below and run: sudo systemctl restart berth-hub
# BERTH_LISTEN=127.0.0.1:8081
# BERTH_GATEWAY_LISTEN=127.0.0.1:8082
# BERTH_PUBLIC_SCHEME=https
# BERTH_GATEWAY_TIMEOUT_SECS=120
# BERTH_IMAGE_CACHE_MB=4096
# BERTH_TRUSTED_PROXIES=
EOF
        )
        chmod 0600 "$hub_env"
        chown root:root "$hub_env" 2>/dev/null || true
    fi

    [ -n "$listen" ] && upsert_env_key "$hub_env" "BERTH_LISTEN" "$listen"
    [ -n "$gateway_listen" ] && upsert_env_key "$hub_env" "BERTH_GATEWAY_LISTEN" "$gateway_listen"
    [ -n "$public_scheme" ] && upsert_env_key "$hub_env" "BERTH_PUBLIC_SCHEME" "$public_scheme"
    [ -n "$gateway_timeout_secs" ] && upsert_env_key "$hub_env" "BERTH_GATEWAY_TIMEOUT_SECS" "$gateway_timeout_secs"
    [ -n "$image_cache_mb" ] && upsert_env_key "$hub_env" "BERTH_IMAGE_CACHE_MB" "$image_cache_mb"
    [ -n "$trusted_proxies" ] && upsert_env_key "$hub_env" "BERTH_TRUSTED_PROXIES" "$trusted_proxies"

    if has_systemd; then
        write_hub_unit
        systemctl daemon-reload
        if [ "$no_start" -eq 1 ]; then
            log "Installed berth-hub.service (--no-start specified)."
        else
            if systemctl is-active --quiet berth-hub 2>/dev/null; then
                systemctl restart berth-hub
            else
                systemctl enable --now berth-hub
            fi
            sleep 1
            if ! systemctl is-active --quiet berth-hub 2>/dev/null; then
                warn "berth-hub failed to stay active. Recent logs:"
                journalctl -u berth-hub -n 30 --no-pager >&2 || true
                exit 1
            fi
            log "berth-hub.service is active and enabled."
        fi
    else
        warn "systemd is not active on this host; skipping service installation."
        log "Start manually with: sudo -u berth berth-hub serve --data-dir $HUB_DATA_DIR"
    fi

    eff_listen="$(read_env_key "$hub_env" "BERTH_LISTEN")"
    eff_gw="$(read_env_key "$hub_env" "BERTH_GATEWAY_LISTEN")"
    eff_listen="${eff_listen:-${listen:-127.0.0.1:8081}}"
    eff_gw="${eff_gw:-${gateway_listen:-127.0.0.1:8082}}"
    dial_listen="$(local_dial_addr "$eff_listen")"
    dial_gw="$(local_dial_addr "$eff_gw")"
    ver_out="$("$OPT_BIN_DIR/berth-hub" --version 2>/dev/null || true)"
    printf '\n'
    log "Berth Hub installed successfully${ver_out:+ ($ver_out)}."
    printf '  Console & API : http://%s\n' "$dial_listen"
    printf '  App Gateway   : http://%s\n' "$dial_gw"
    printf '  Config file   : %s\n' "$hub_env"
    printf '  Data dir      : %s\n' "$HUB_DATA_DIR"
    printf '  Logs          : sudo journalctl -u berth-hub -f\n'
    printf '  Uninstall     : sudo berth-hub uninstall\n'
    print_hub_guide
}

install_node() {
    hub_url="${BERTH_HUB_URL:-}"
    hub_url_explicit=0
    join_token_file=""
    allowed_images=""
    allowed_images_set=0
    max_image_size_mb=""
    require_gvisor=0
    drain=0
    foreground=0
    no_start=0

    while [ "$#" -gt 0 ]; do
        case "$1" in
            --version) [ "$#" -ge 2 ] || die "--version requires a value"; BERTH_VERSION="$2"; shift 2 ;;
            --repo) [ "$#" -ge 2 ] || die "--repo requires a value"; BERTH_REPO="$2"; shift 2 ;;
            --hub-url) [ "$#" -ge 2 ] || die "--hub-url requires a value"; hub_url="$2"; hub_url_explicit=1; shift 2 ;;
            --join-token-file) [ "$#" -ge 2 ] || die "--join-token-file requires a value"; join_token_file="$2"; shift 2 ;;
            --allowed-images) [ "$#" -ge 2 ] || die "--allowed-images requires a value"; allowed_images="$2"; allowed_images_set=1; shift 2 ;;
            --max-image-size-mb) [ "$#" -ge 2 ] || die "--max-image-size-mb requires a value"; max_image_size_mb="$2"; shift 2 ;;
            --require-gvisor) require_gvisor=1; shift ;;
            --drain) drain=1; shift ;;
            --foreground) foreground=1; shift ;;
            --no-start) no_start=1; shift ;;
            -h|--help) usage; exit 0 ;;
            *) die "Unknown node option: $1" ;;
        esac
    done

    os="$(detect_os)"
    [ "$os" = "linux" ] || die "berth-node supports Linux only (detected: $os)."
    arch="$(detect_arch)"
    require_cmd tar

    if ! command -v docker >/dev/null 2>&1; then
        die "Docker is required for berth-node. Install Docker first (e.g. curl -fsSL https://get.docker.com | sh)."
    fi

    if [ "$foreground" -eq 0 ]; then
        require_root
        node_env="$ETC_DIR/node.env"
        need_configure=0
        if [ ! -f "$node_env" ] || [ "$hub_url_explicit" -eq 1 ] || [ -n "$join_token_file" ] || [ -n "${BERTH_JOIN_TOKEN:-}" ]; then
            need_configure=1
            if [ -z "$join_token_file" ] && [ -z "${BERTH_JOIN_TOKEN:-}" ]; then
                require_terminal
            fi
        fi
    elif [ "$no_start" -eq 1 ]; then
        die "--foreground and --no-start are mutually exclusive."
    fi

    if [ -n "$hub_url" ]; then
        validate_hub_url "$hub_url"
    fi
    if [ "$allowed_images_set" -eq 1 ]; then
        if [ -z "$allowed_images" ]; then
            allowed_images="none"
        fi
        validate_env_value "--allowed-images" "$allowed_images"
    fi
    if [ -n "$max_image_size_mb" ]; then
        validate_number "--max-image-size-mb" "$max_image_size_mb" 0 1048576
    fi

    allow_runc=0
    if ! runtimes="$(docker info --format '{{.Runtimes}}' 2>/dev/null)"; then
        if [ "$no_start" -ne 1 ] || [ "$require_gvisor" -eq 1 ]; then
            die "Cannot inspect local Docker runtimes. Check Docker access before installing."
        fi
        warn "Docker is unavailable. Leaving the runtime policy unchanged."
    elif printf '%s' "$runtimes" | grep -qw runsc && has_runsc_binary; then
        log "Detected gVisor (runsc) runtime in Docker."
    elif [ "$require_gvisor" -eq 1 ]; then
        die "gVisor (runsc) is required but not configured in Docker."
    else
        allow_runc=1
        log "gVisor unavailable. New nodes will use hardened runc."
    fi

    download_and_verify "berth-node-linux-${arch}.tar.gz"
    archive="$DOWNLOADED_ARCHIVE"
    extract_dir="$TMP_DIR/extract"
    mkdir -p "$extract_dir"
    tar -xzf "$archive" -C "$extract_dir"
    [ -f "$extract_dir/berth-node" ] || die "Archive is missing berth-node binary."

    if [ "$(id -u)" -eq 0 ]; then
        node_bin="$OPT_BIN_DIR/berth-node"
        atomic_install_bin "$extract_dir/berth-node" "$node_bin"
        link_to_usr_local "$node_bin"
        log "Installed berth-node to $node_bin (linked into /usr/local/bin/berth-node)."
    else
        node_bin="${HOME}/.local/bin/berth-node"
        atomic_install_bin "$extract_dir/berth-node" "$node_bin"
        log "Installed berth-node to $node_bin."
    fi

    if [ "$foreground" -eq 1 ]; then
        if [ "$(id -u)" -eq 0 ]; then
            mkdir -p "$ETC_DIR"
            chmod 0700 "$ETC_DIR"
            chown root:root "$ETC_DIR" 2>/dev/null || true
            fg_env="$ETC_DIR/node.env"
        else
            fg_cfg_dir="${XDG_CONFIG_HOME:-${HOME}/.config}/berth"
            mkdir -p "$fg_cfg_dir"
            chmod 0700 "$fg_cfg_dir"
            fg_env="$fg_cfg_dir/node.env"
        fi

        existing_node_token="$(read_env_key "$fg_env" "BERTH_NODE_TOKEN")"
        existing_hub_url="$(read_env_key "$fg_env" "BERTH_HUB_URL")"
        if [ -n "$existing_node_token" ] && [ -z "$join_token_file" ] && [ -z "${BERTH_JOIN_TOKEN:-}" ] && { [ -z "$hub_url" ] || [ "$hub_url" = "$existing_hub_url" ]; }; then
            node_token="$existing_node_token"
            unset existing_node_token
            if [ -z "$hub_url" ]; then
                hub_url="$existing_hub_url"
            fi
            if [ -z "$hub_url" ]; then
                prompt_hub_url
                hub_url="$PROMPTED_HUB_URL"
                upsert_env_key "$fg_env" "BERTH_HUB_URL" "$hub_url"
            fi
            if [ "$require_gvisor" -eq 1 ]; then
                upsert_env_key "$fg_env" "BERTH_ALLOW_RUNC" "false"
            elif [ "$(read_env_key "$fg_env" "BERTH_ALLOW_RUNC")" != "true" ]; then
                allow_runc=0
            fi
            if [ "$allowed_images_set" -eq 1 ]; then
                upsert_env_key "$fg_env" "BERTH_ALLOWED_IMAGES" "$allowed_images"
            else
                saved_ai="$(read_env_key "$fg_env" "BERTH_ALLOWED_IMAGES")"
                if [ -n "$saved_ai" ]; then
                    allowed_images="$saved_ai"
                    allowed_images_set=1
                fi
            fi
            if [ -n "$max_image_size_mb" ]; then
                upsert_env_key "$fg_env" "BERTH_MAX_IMAGE_SIZE_MB" "$max_image_size_mb"
            else
                max_image_size_mb="$(read_env_key "$fg_env" "BERTH_MAX_IMAGE_SIZE_MB")"
            fi
            if [ "$drain" -eq 1 ]; then
                upsert_env_key "$fg_env" "BERTH_NODE_DRAIN" "true"
            elif [ "$(read_env_key "$fg_env" "BERTH_NODE_DRAIN")" = "true" ]; then
                drain=1
            fi
            log "Reusing enrolled node credential from $fg_env."
        else
            unset existing_node_token
            if [ -z "$hub_url" ] && [ -n "$existing_hub_url" ]; then
                hub_url="$existing_hub_url"
            fi
            if [ -z "$hub_url" ]; then
                prompt_hub_url
                hub_url="$PROMPTED_HUB_URL"
            fi
            read_join_token "$join_token_file"
            join_token="$READ_JOIN_TOKEN"
            unset READ_JOIN_TOKEN

            enroll_node_with_hub "$node_bin" "$hub_url" "$join_token"
            unset join_token
            node_token="$ENROLLED_NODE_TOKEN"
            unset ENROLLED_NODE_TOKEN

            write_node_env_file "$fg_env" "$hub_url" "$node_token" "$allow_runc" "$allowed_images_set" "$allowed_images" "$max_image_size_mb" "$drain"
        fi

        tokfile="$TMP_DIR/node.token"
        ( umask 077; printf '%s\n' "$node_token" > "$tokfile" )
        unset node_token
        unset BERTH_JOIN_TOKEN BERTH_JOIN_TOKEN_FILE BERTH_NODE_TOKEN BERTH_NODE_TOKEN_FILE
        unset BERTH_ALLOW_RUNC BERTH_ALLOWED_IMAGES BERTH_MAX_IMAGE_SIZE_MB BERTH_NODE_DRAIN

        exec 3<"$tokfile"
        rm -f "$tokfile"
        cleanup

        set -- --hub-url "$hub_url" --node-token-stdin
        if [ "$allow_runc" -eq 1 ]; then
            set -- "$@" --allow-runc
        fi
        if [ "$allowed_images_set" -eq 1 ]; then
            set -- "$@" --allowed-images "$allowed_images"
        fi
        if [ -n "$max_image_size_mb" ]; then
            set -- "$@" --max-image-size-mb "$max_image_size_mb"
        fi
        if [ "$drain" -eq 1 ]; then
            set -- "$@" --drain
        fi

        log "Starting berth-node in foreground (Ctrl+C to stop)..."
        exec "$node_bin" "$@" <&3 3<&-
    fi

    docker_sock="/var/run/docker.sock"
    [ -S "$docker_sock" ] || docker_sock="/run/docker.sock"
    docker_group="docker"
    if [ -S "$docker_sock" ]; then
        detected_grp="$(stat -c '%G' "$docker_sock" 2>/dev/null || true)"
        if [ -n "$detected_grp" ] && [ "$detected_grp" != "UNKNOWN" ]; then
            docker_group="$detected_grp"
        fi
    fi

    # Only the Node unit receives the Docker socket group, never the Hub account.
    if has_systemd; then
        [ "$docker_group" != "root" ] || die "Docker socket group is root. Configure a dedicated group or use --foreground."
        getent group "$docker_group" >/dev/null 2>&1 || die "Docker socket group '$docker_group' does not exist."
    fi

    mkdir -p "$ETC_DIR"
    chmod 0700 "$ETC_DIR"
    chown root:root "$ETC_DIR" 2>/dev/null || true

    if [ "$need_configure" -eq 1 ]; then
        if [ -z "$hub_url" ]; then
            if [ -f "$node_env" ]; then
                existing_url="$(awk -F= '/^BERTH_HUB_URL=/{sub(/^BERTH_HUB_URL=/,""); print; exit}' "$node_env" || true)"
                if [ -n "$existing_url" ]; then
                    hub_url="$existing_url"
                fi
            fi
        fi
        if [ -z "$hub_url" ]; then
            prompt_hub_url
            hub_url="$PROMPTED_HUB_URL"
        fi
        read_join_token "$join_token_file"
        join_token="$READ_JOIN_TOKEN"
        unset READ_JOIN_TOKEN

        enroll_node_with_hub "$node_bin" "$hub_url" "$join_token"
        unset join_token
        node_token="$ENROLLED_NODE_TOKEN"
        unset ENROLLED_NODE_TOKEN

        write_node_env_file "$node_env" "$hub_url" "$node_token" "$allow_runc" "$allowed_images_set" "$allowed_images" "$max_image_size_mb" "$drain"
        unset node_token
    else
        log "Using the node enrollment in $node_env."
        if [ "$require_gvisor" -eq 1 ]; then
            upsert_env_key "$node_env" "BERTH_ALLOW_RUNC" "false"
        fi
        if [ "$allowed_images_set" -eq 1 ]; then
            upsert_env_key "$node_env" "BERTH_ALLOWED_IMAGES" "$allowed_images"
        fi
        if [ -n "$max_image_size_mb" ]; then
            upsert_env_key "$node_env" "BERTH_MAX_IMAGE_SIZE_MB" "$max_image_size_mb"
        fi
        if [ "$drain" -eq 1 ]; then
            upsert_env_key "$node_env" "BERTH_NODE_DRAIN" "true"
        fi
    fi

    if has_systemd; then
        has_docker_unit=0
        if systemctl cat docker.service >/dev/null 2>&1; then
            has_docker_unit=1
        fi
        write_node_unit "$docker_group" "$has_docker_unit"
        systemctl daemon-reload
        if [ "$no_start" -eq 1 ]; then
            log "Installed berth-node.service (--no-start specified)."
        else
            if systemctl is-active --quiet berth-node 2>/dev/null; then
                systemctl restart berth-node
            else
                systemctl enable --now berth-node
            fi
            sleep 2
            if ! systemctl is-active --quiet berth-node 2>/dev/null; then
                warn "berth-node failed to stay active. Recent logs:"
                journalctl -u berth-node -n 30 --no-pager >&2 || true
                exit 1
            fi
            log "berth-node.service is active and enabled."
        fi
    else
        warn "systemd is not active on this host; skipping service installation."
        log "Start berth-node in foreground using the enrolled config ($node_env):"
        log "  Re-run this installer with node --foreground to use the saved configuration."
    fi

    ver_out="$("$node_bin" --version 2>/dev/null || true)"
    printf '\n'
    log "Berth Node installed successfully${ver_out:+ ($ver_out)}."
    printf '  Config file : %s\n' "$node_env"
    printf '  Status      : sudo berth-node status\n'
    printf '  Logs        : sudo journalctl -u berth-node -f\n'
    printf '  Uninstall   : sudo berth-node uninstall\n'
}

main() {
    if [ "$#" -lt 1 ]; then
        usage
        exit 1
    fi
    cmd="$1"
    shift
    case "$cmd" in
        hub) install_hub "$@" ;;
        node) install_node "$@" ;;
        -h|--help|help) usage ;;
        *) die "Unknown command '$cmd'. Expected: hub or node." ;;
    esac
}

main "$@"
