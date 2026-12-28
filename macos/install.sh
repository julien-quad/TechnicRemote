#!/bin/bash
set -eu
cd "$(dirname "$0")"

# Baked-in enrollment defaults (generated at build time by build.sh when the
# TECHNICREMOTE_ENROLL_SERVER / TECHNICREMOTE_ENROLL_KEY env vars were set).
# Explicit env vars still take precedence.
baked_server=""; baked_key=""
if [[ -z "${ENROLL_SERVER:-}" || -z "${ENROLL_KEY:-}" ]] && [[ -f Packaging/enroll.env ]]; then
    # shellcheck disable=SC1091
    . ./Packaging/enroll.env
    baked_server="${ENROLL_SERVER:-}"; baked_key="${ENROLL_KEY:-}"
fi
: "${ENROLL_SERVER:=$baked_server}"
: "${ENROLL_KEY:=$baked_key}"

./build.sh
app="$HOME/Applications/TailRemote.app"
mkdir -p "$HOME/Applications"
if [[ -e "$app" ]] && [[ "$(defaults read "$app/Contents/Info" CFBundleIdentifier)" != com.reddawn.tailremote ]]; then
    echo "Another app occupies $app." >&2
    exit 1
fi
rsync -a --delete .build/TailRemote.app/ "$app/"
codesign --verify --deep --strict "$app"

cli_target="$app/Contents/MacOS/TailRemote"
if [[ -d /opt/homebrew/bin && -w /opt/homebrew/bin ]]; then
    ln -sf "$cli_target" /opt/homebrew/bin/tailremote
    printf 'Installed %s (CLI: /opt/homebrew/bin/tailremote)\n' "$app"
else
    mkdir -p "$HOME/.local/bin"
    ln -sf "$cli_target" "$HOME/.local/bin/tailremote"
    printf 'Installed %s (CLI: %s/.local/bin/tailremote)\n' "$app" "$HOME"
fi

# Enrollment: with ENROLL_SERVER and ENROLL_KEY set, join the managed tailnet
# right after installation and install the heartbeat LaunchDaemon.
install_heartbeat_daemon() {
    local binary="$1"
    local template="Packaging/com.technicremote.heartbeat.plist"
    local plist="/Library/LaunchDaemons/com.technicremote.heartbeat.plist"
    if [[ ! -f "$template" ]]; then
        echo "Heartbeat daemon template missing: $template" >&2
        return 1
    fi
    local rendered
    rendered=$(mktemp)
    sed -e "s|__TAILREMOTE_BINARY__|$binary|g" \
        -e "s|__TAILREMOTE_SETTINGS_PATH__|$HOME/Library/Application Support/TailRemote/settings.json|g" \
        "$template" > "$rendered"
    local sudo_args=()
    if [[ $EUID -ne 0 ]]; then sudo_args=(sudo); fi
    "${sudo_args[@]}" install -m 0644 "$rendered" "$plist"
    rm -f "$rendered"
    "${sudo_args[@]}" launchctl bootout system "$plist" 2>/dev/null || true
    "${sudo_args[@]}" launchctl bootstrap system "$plist"
    printf 'Installed heartbeat daemon: %s\n' "$plist"
}

if [[ -n "${ENROLL_SERVER:-}" && -n "${ENROLL_KEY:-}" ]]; then
    printf 'Enrolling into tailnet managed by %s ...\n' "$ENROLL_SERVER"
    if "$cli_target" enroll --server "$ENROLL_SERVER" --key "$ENROLL_KEY"; then
        install_heartbeat_daemon "$cli_target"
    else
        echo 'Enrollment failed; heartbeat daemon not installed.' >&2
    fi
fi
