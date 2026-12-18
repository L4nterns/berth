#!/bin/sh
# Exercise the installer generators without installation, network, Docker, or service changes.
set -eu
sandbox="$(mktemp -d)"
sed '/^main() {$/,$d' install.sh > "$sandbox/functions.sh"
# shellcheck disable=SC1090
. "$sandbox/functions.sh"
# The installer's EXIT handler cleans this directory.
TMP_DIR="$sandbox"
SYSTEMD_DIR="$TMP_DIR/units"
mkdir "$SYSTEMD_DIR"

# Never open the controlling terminal to prompt when stdin belongs to a pipe.
unset BERTH_JOIN_TOKEN
if (read_join_token "") </dev/null 2>"$sandbox/error"; then exit 1; fi
grep -q 'requires a terminal' "$sandbox/error"
if grep -q 'Paste join token' "$sandbox/error"; then exit 1; fi
printf 'fixture-key\r\n' > "$sandbox/key"
read_join_token /dev/stdin < "$sandbox/key"
test "$READ_JOIN_TOKEN" = fixture-key
BERTH_JOIN_TOKEN=env-key read_join_token "" </dev/null
test "$READ_JOIN_TOKEN" = env-key

write_hub_unit
write_node_unit docker 1
for unit in berth-hub berth-node; do
    sed -n '/^\[Unit\]/,$p' "deploy/$unit.service" | diff -u - "$SYSTEMD_DIR/$unit.service"
done
write_node_unit localdocker 0
grep -Fxq 'SupplementaryGroups=localdocker' "$SYSTEMD_DIR/berth-node.service"
if grep -q 'docker\.service' "$SYSTEMD_DIR/berth-node.service"; then exit 1; fi

config="$sandbox/config.env"
write_node_env_file "$config" https://hub.example.com test-credential 1 1 none 1024 1
upsert_env_key "$config" BERTH_ALLOW_RUNC false
test "$(stat -c %a "$config")" = 600
test "$(read_env_key "$config" BERTH_NODE_TOKEN)" = test-credential
test "$(read_env_key "$config" BERTH_ALLOWED_IMAGES)" = none
test "$(read_env_key "$config" BERTH_NODE_DRAIN)" = true
test "$(read_env_key "$config" BERTH_ALLOW_RUNC)" = false
test "$(grep -c '^BERTH_ALLOW_RUNC=' "$config")" = 1
test "$(local_dial_addr '[::]:8081')" = '[::1]:8081'
validate_number timeout 120 10 3600
if (validate_number timeout -1 10 3600) 2>/dev/null; then exit 1; fi

hub_config="$sandbox/hub.env"
upsert_env_key "$hub_config" BERTH_PUBLIC_SCHEME http
upsert_env_key "$hub_config" BERTH_IMAGE_CACHE_MB 1024
write_macos_hub_plist "$sandbox/hub.plist" "/tmp/Hub & Co/berth-hub" /tmp/data "$hub_config" "$sandbox/hub.log"
python3 - "$sandbox/hub.plist" <<'PY'
import plistlib
import sys
with open(sys.argv[1], "rb") as plist:
    unit = plistlib.load(plist)
assert unit["ProgramArguments"] == ["/tmp/Hub & Co/berth-hub", "serve"]
assert unit["EnvironmentVariables"]["BERTH_PUBLIC_SCHEME"] == "http"
assert unit["EnvironmentVariables"]["BERTH_IMAGE_CACHE_MB"] == "1024"
PY
echo 'Installer generation tests passed'
