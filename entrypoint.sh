#!/usr/bin/env bash
# =============================================================================
# SOC Box container entrypoint
# =============================================================================
# Brings up a *fixed* virtual display, exports it over noVNC, then launches the
# app. The fixed display (vs. the previous `xvfb-run --auto-servernum`) lets
# x11vnc attach deterministically so the transparent CAPTCHA-solve takeover can
# stream the headed detonation browser into an analyst's tab.
#
# SECURITY: the noVNC gateway is a live, controllable browser on malicious
# pages. x11vnc binds to localhost and always wants a password: VNC_PASSWORD, or
# a random one at every start. The app puts it into the viewer link. Keep port
# 6080 on this computer or behind a VPN.
#
# Only the first block runs as root. Everything that touches a scanned page runs
# as the normal user "socbox", and Chrome's sandbox has to work.
# =============================================================================
set -euo pipefail

if [ "$(id -u)" = 0 ]; then
    # On the host, these folders belong to root (Docker or an older SOC Box made them).
    for folder in /app/screenshots /app/livetest-results; do
        find "$folder" ! -user socbox -exec chown -h socbox:socbox {} + 2>/dev/null || true
        as-user test -w "$folder" ||
            echo "SOC Box can't write to $folder. Let user $(id -u socbox) write to it on the host." >&2
    done
    # A config folder that only its owner on the host may read: use a copy.
    rm -rf /run/socbox/config
    if ! as-user sh -c 'cat /app/config/*.yaml' >/dev/null 2>&1; then
        cp -r /app/config /run/socbox/config
        chown -R socbox:socbox /run/socbox/config
    fi
    exec as-user bash "$0"
fi

# --- Chrome's sandbox: no scan without it ------------------------------------
if [ "${SOCBOX_CHROME_SANDBOX:-1}" = 0 ]; then
    echo "WARNING: SOCBOX_CHROME_SANDBOX=0, Chrome opens hostile pages without its sandbox." >&2
elif ! unshare --user --map-root-user --pid --net --fork chroot / true 2>/dev/null; then
    cat >&2 <<'EOF'
SOC Box did not start: Chrome's sandbox can't run in this container.
Docker's default settings block it. Use "docker compose up", or download
https://raw.githubusercontent.com/fredzirbel/socbox/main/docker/seccomp.json
and add this to "docker run":  --security-opt seccomp=seccomp.json
If that doesn't help, the host forbids user namespaces. SOCBOX_CHROME_SANDBOX=0
starts SOC Box without the sandbox. Do that only on a machine you can throw away.
EOF
    exit 1
fi

DISPLAY_NUM="${DISPLAY_NUM:-:99}"
XVFB_GEOMETRY="${XVFB_GEOMETRY:-1920x1080x24}"
NOVNC_PORT="${NOVNC_PORT:-6080}"
VNC_PORT=5900

export DISPLAY="${DISPLAY_NUM}"

# Clear stale X locks/sockets left by a previous run. On `docker restart` (and
# the restart:unless-stopped recovery path) the container filesystem persists,
# so a leftover /tmp/.X99-lock would make Xvfb fail and crash-loop the entrypoint.
disp_n="${DISPLAY_NUM#:}"
rm -f "/tmp/.X${disp_n}-lock" "/tmp/.X11-unix/X${disp_n}" 2>/dev/null || true

# --- Virtual display: headed Chrome (CAPTCHA takeover) renders here ----------
Xvfb "${DISPLAY_NUM}" -screen 0 "${XVFB_GEOMETRY}" -nolisten tcp &
# Wait for the X socket so x11vnc/Chrome don't race the display coming up.
for _ in $(seq 1 50); do
    [ -S "/tmp/.X11-unix/X${DISPLAY_NUM#:}" ] && break
    sleep 0.1
done

# --- VNC server: export the display, localhost-only --------------------------
# VNC only looks at the first 8 characters of a password.
export VNC_PASSWORD="${VNC_PASSWORD:-$(python -c 'import secrets; print(secrets.token_hex(4))')}"
x11vnc -storepasswd "${VNC_PASSWORD}" /run/socbox/vncpass >/dev/null 2>&1
vnc_args=(-display "${DISPLAY_NUM}" -forever -shared -localhost -bg -quiet -noxdamage
    -rfbauth /run/socbox/vncpass)
x11vnc "${vnc_args[@]}"

# --- noVNC web gateway: ws bridge :6080 <-> VNC :5900, serving the client -----
websockify --web=/usr/share/novnc "${NOVNC_PORT}" "localhost:${VNC_PORT}" &

# --- The app -----------------------------------------------------------------
exec python -m socbox.web.app --no-reload
