#!/bin/bash
# Uninstall TailRemote and undo the enrollment flow installed by install.sh:
# stop the heartbeat LaunchDaemon, tell the enrollment server this Mac is
# leaving (which removes the Tailscale entry), and remove the app.
set -eu
cd "$(dirname "$0")"

app="${TAILREMOTE_APP:-$HOME/Applications/TailRemote.app}"
cli_target="$app/Contents/MacOS/TailRemote"
daemon_plist="/Library/LaunchDaemons/com.technicremote.heartbeat.plist"

sudo_args=()
if [[ $EUID -ne 0 ]]; then sudo_args=(sudo); fi

# Stop and remove the heartbeat LaunchDaemon (best effort).
if [[ -f "$daemon_plist" ]]; then
    "${sudo_args[@]}" launchctl bootout system "$daemon_plist" 2>/dev/null || true
    "${sudo_args[@]}" rm -f "$daemon_plist"
    printf 'Removed heartbeat daemon: %s\n' "$daemon_plist"
fi

# Leave the managed tailnet and purge the enrollment state (best effort).
if [[ -x "$cli_target" ]]; then
    "$cli_target" leave || true
fi

# Remove the CLI symlinks installed by install.sh.
if [[ -L /opt/homebrew/bin/tailremote && "$(readlink /opt/homebrew/bin/tailremote)" == "$cli_target" ]]; then
    rm -f /opt/homebrew/bin/tailremote
fi
if [[ -L "$HOME/.local/bin/tailremote" && "$(readlink "$HOME/.local/bin/tailremote")" == "$cli_target" ]]; then
    rm -f "$HOME/.local/bin/tailremote"
fi

# Remove the app bundle unless asked to keep it.
if [[ "${KEEP_APP:-0}" == "1" ]]; then
    printf 'Kept %s (KEEP_APP=1)\n' "$app"
elif [[ -d "$app" ]]; then
    rm -rf "$app"
    printf 'Removed %s\n' "$app"
fi
