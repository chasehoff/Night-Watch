#!/usr/bin/env bash
# Install or update the Night Watch dashboard next to the site monitor. install.sh runs this.
#
#   sudo bash install-dashboard.sh SOURCE_DIR TIMEZONE NODE_BIN [DASHBOARD_URL]
#
#   DASHBOARD_URL  e.g. https://nightwatch.example.com (saved as DASH_ORIGIN; kept from before if left out)
#
# Safe to re-run: code and units are replaced; the password, passkeys, sessions and collected data are kept.
set -euo pipefail

SRC="${1:?source folder}"
TZ_NAME="${2:?timezone}"
NODE_BIN="${3:?node path}"
URL="${4:-}"
APP=/opt/sitewatch
DATA=/var/lib/nightwatch-dash
ETC=/etc/nightwatch-dash
WEB_USER=nwdash
PROXY_CONTAINER=nginx-proxy-manager
PROXY_NETWORK=coolify
UNITS=(nightwatch-collect.service nightwatch-collect.timer nightwatch-web.service nightwatch-watch.service)

die() { echo "install-dashboard.sh: $*" >&2; exit 1; }
warn() { echo "  ! $*" >&2; }
env_get() { sed -n "s/^$1=//p" "$ETC/env" | tail -n1; }
# Values are checked before they get here, so they never hold | or newlines.
env_set() {
  if grep -qE "^#? ?$1=" "$ETC/env"; then
    sed -i -E "0,/^#? ?$1=/s|^#? ?$1=.*|$1=$2|" "$ETC/env"
  else
    printf '%s=%s\n' "$1" "$2" >>"$ETC/env"
  fi
}
is_ipv4() { [[ $1 =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; }

[[ $EUID -eq 0 ]] || die "run as root (sudo)."
[[ -d "$SRC/dashboard/server" && -d "$SRC/dashboard/collector" ]] || die "no dashboard in $SRC"
[[ -x "$NODE_BIN" ]] || die "no node at $NODE_BIN"
if [[ -n "$URL" ]]; then
  URL="${URL%/}"
  [[ $URL =~ ^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$ ]] || die "the dashboard address must look like https://nightwatch.example.com (got: $URL)"
fi

echo "== Night Watch dashboard =="

id "$WEB_USER" &>/dev/null || useradd --system --no-create-home --home-dir "$DATA/web" --shell /usr/sbin/nologin "$WEB_USER"

# Data. The collector (root) writes the top folder and the web server only reads it; the setgid bit gives
# new files the nwdash group. The web server writes web/, which nobody else needs.
install -d -m 2750 -o root -g "$WEB_USER" "$DATA"
install -d -m 700 -o "$WEB_USER" -g "$WEB_USER" "$DATA/web"
# live/ holds what the Live page streams: the collector's and the watcher's event logs.
install -d -m 2750 -o root -g "$WEB_USER" "$DATA/live"
find "$DATA" -maxdepth 1 -type f -exec chgrp "$WEB_USER" {} + -exec chmod g+r,o-rwx {} +

# Code: replace it wholesale so deleted files do not linger. It sits next to src/, which it imports.
rm -rf "$APP/dashboard"
cp -r "$SRC/dashboard" "$APP/dashboard"
rm -rf "$APP/dashboard/mockups" "$APP/dashboard/tools"
chown -R root:root "$APP/dashboard"
chmod -R u=rwX,go=rX "$APP/dashboard"

# Settings
install -d -m 755 "$ETC"
if [[ ! -f "$ETC/env" ]]; then
  install -m 600 -o root -g root "$SRC/deploy/dashboard.env.example" "$ETC/env"
  echo "Created $ETC/env from the template."
fi
chown root:root "$ETC/env"
chmod 600 "$ETC/env"
if [[ -n "$URL" ]]; then env_set DASH_ORIGIN "$URL"; fi

# Listen on the gateway of the Docker network Nginx Proxy Manager shares with the host.
GW=""
SUBNET=""
if command -v docker >/dev/null; then
  read -r GW SUBNET < <(docker network inspect "$PROXY_NETWORK" -f '{{range .IPAM.Config}}{{.Gateway}} {{.Subnet}}{{"\n"}}{{end}}' 2>/dev/null | awk '$1 ~ /^[0-9]+(\.[0-9]+){3}$/ { print; exit }') || true
fi
BIND="$(env_get DASH_BIND)"
if [[ -z "$BIND" ]]; then
  is_ipv4 "$GW" || die "could not find the $PROXY_NETWORK Docker network's gateway. Set DASH_BIND in $ETC/env and run this again."
  BIND="$GW"
  env_set DASH_BIND "$BIND"
fi
PORT="$(env_get DASH_PORT)"
PORT="${PORT:-8787}"
[[ $PORT =~ ^[0-9]{1,5}$ ]] || die "DASH_PORT in $ETC/env is not a port number: $PORT"

# Trust the proxy's X-Real-IP so sign-in limits and the activity log see real client addresses.
if [[ -z "$(env_get DASH_TRUST_PROXY)" ]] && command -v docker >/dev/null; then
  proxy_ip="$(docker inspect -f "{{with index .NetworkSettings.Networks \"$PROXY_NETWORK\"}}{{.IPAddress}}{{end}}" "$PROXY_CONTAINER" 2>/dev/null || true)"
  if is_ipv4 "$proxy_ip"; then
    env_set DASH_TRUST_PROXY "$proxy_ip"
  else
    warn "$PROXY_CONTAINER is not on the $PROXY_NETWORK network; set DASH_TRUST_PROXY in $ETC/env to its address."
  fi
fi

# ufw drops traffic from containers to the host by default; let the proxy's network reach the dashboard port.
if [[ -n "$SUBNET" && $BIND == "$GW" ]] && command -v ufw >/dev/null && ufw status | grep -q '^Status: active'; then
  ufw allow proto tcp from "$SUBNET" to "$BIND" port "$PORT" comment 'Night Watch dashboard via Nginx Proxy Manager' >/dev/null
  echo "Firewall: $SUBNET may reach $BIND:$PORT."
fi

for unit in "${UNITS[@]}"; do
  sed -e "s|@NODE@|$NODE_BIN|g" -e "s|@TZ@|$TZ_NAME|g" "$SRC/deploy/$unit" >"/etc/systemd/system/$unit"
done
systemctl daemon-reload
systemctl enable --now nightwatch-collect.timer >/dev/null
systemctl enable nightwatch-web.service >/dev/null 2>&1
# The watcher follows sshd, Docker, fail2ban and the site checks for the Live page.
systemctl enable nightwatch-watch.service >/dev/null 2>&1
systemctl restart nightwatch-watch.service
sleep 2
if systemctl is-active --quiet nightwatch-watch.service; then
  journalctl -u nightwatch-watch.service --since=-1min -o cat --no-pager | grep -o 'watching .*' | tail -n1 | sed 's/^/  /' || true
else
  warn "the watcher did not start; see: journalctl -u nightwatch-watch -n 30 --no-pager"
fi

echo "Collecting once now (the first run reads a week of SSH logs, so it can take a minute)..."
if systemctl start nightwatch-collect.service; then
  journalctl -u nightwatch-collect.service --since=-5min -o cat --no-pager | grep '^partial:' | tail -n1 | sed 's/^/  /' || true
  echo "Snapshot written to $DATA/snapshot.json."
else
  warn "the collector failed; see: journalctl -u nightwatch-collect -n 30 --no-pager"
fi

ORIGIN="$(env_get DASH_ORIGIN)"
if [[ -z "$ORIGIN" || $ORIGIN == *example.com* ]]; then
  systemctl stop nightwatch-web.service 2>/dev/null || true
  echo
  echo "The web server is not started yet: set DASH_ORIGIN in $ETC/env (or deploy with -DashboardUrl),"
  echo "then run: sudo systemctl restart nightwatch-web"
else
  systemctl restart nightwatch-web.service
  up=""
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    if curl -fsS --max-time 2 "http://$BIND:$PORT/healthz" >/dev/null 2>&1; then up=1; break; fi
    sleep 1
  done
  if [[ -n "$up" ]]; then
    echo "Web server is up on http://$BIND:$PORT for $ORIGIN."
  else
    warn "the web server did not answer on $BIND:$PORT. Recent log:"
    journalctl -u nightwatch-web.service -n 15 --no-pager -o cat >&2 || true
  fi
fi

systemctl list-timers 'nightwatch*' --no-pager

echo
echo "Next steps for the dashboard:"
echo "  - In Nginx Proxy Manager, add a proxy host for ${ORIGIN#https://} that forwards to http://$BIND:$PORT"
echo "    (request a Let's Encrypt certificate, and turn on Force SSL and HTTP/2. Leave HSTS off there:"
echo "    the dashboard sends its own Strict-Transport-Security header)."
if ! grep -qE '"hash": "[^"]+"' "$DATA/web/auth.json" 2>/dev/null; then
  echo "  - Set your sign-in. This asks for the password; nobody else sees it:"
  echo "      sudo -u $WEB_USER $NODE_BIN $APP/dashboard/set-password.mjs --user YOUR_NAME"
  echo "      sudo systemctl restart nightwatch-web"
fi
echo "  - Sign in, then add a passkey and make a probe token under Settings."
