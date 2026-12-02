#!/usr/bin/env bash
# Install or update Night Watch on a Debian/Ubuntu server with systemd.
#
#   sudo bash install.sh [SOURCE_DIR] [DIGEST_TIMEZONE] [DASHBOARD_URL]
#
#   SOURCE_DIR       the unpacked project (default: the folder above this script)
#   DIGEST_TIMEZONE  e.g. America/Chicago (default: the server's own timezone)
#   DASHBOARD_URL    e.g. https://nightwatch.example.com (only needed the first time; see install-dashboard.sh)
#
# Safe to re-run: code and units are replaced, secrets and data are kept.
set -euo pipefail

SRC="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
TZ_NAME="${2:-$(timedatectl show -p Timezone --value 2>/dev/null || echo UTC)}"
APP=/opt/sitewatch
DATA=/var/lib/sitewatch
ETC=/etc/sitewatch
NODE_HOME=/opt/sitewatch-node   # private Node.js, used only when the system has none that fits
NODE_MAJOR=24
MIN_NODE=20.12.0

die() { echo "install.sh: $*" >&2; exit 1; }
version_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" = "$2" ]; }
# A usable node: new enough, with npm next to it (Debian packages npm separately).
node_ok() { [[ -x "$1" && -x "$(dirname "$1")/npm" ]] && version_ge "$("$1" -v | sed 's/^v//')" "$MIN_NODE"; }

[[ $EUID -eq 0 ]] || die "run as root (sudo)."
command -v systemctl >/dev/null || die "systemd is required."
[[ -f "$SRC/package.json" && -d "$SRC/src" ]] || die "no Night Watch project at $SRC"
[[ -e "/usr/share/zoneinfo/$TZ_NAME" ]] || die "unknown timezone: $TZ_NAME"

if ! command -v curl >/dev/null || ! command -v xz >/dev/null; then
  apt-get update -qq
  apt-get install -y -qq curl xz-utils ca-certificates
fi

install_node() {
  local arch tmp file base
  case "$(uname -m)" in
    x86_64) arch=x64 ;;
    aarch64 | arm64) arch=arm64 ;;
    *) die "unsupported CPU: $(uname -m)" ;;
  esac
  base="https://nodejs.org/dist/latest-v${NODE_MAJOR}.x"
  tmp="$(mktemp -d)"
  curl -fsSL "$base/SHASUMS256.txt" -o "$tmp/SHASUMS256.txt"
  file="$(grep -oE "node-v[0-9.]+-linux-${arch}\.tar\.xz" "$tmp/SHASUMS256.txt" | head -n1)"
  [[ -n "$file" ]] || die "could not find a Node.js $NODE_MAJOR build for $arch"
  echo "Downloading $file from nodejs.org..."
  curl -fsSL "$base/$file" -o "$tmp/$file"
  (cd "$tmp" && grep " $file\$" SHASUMS256.txt | sha256sum -c --quiet -) || die "Node.js download failed its checksum"
  rm -rf "$NODE_HOME"
  mkdir -p "$NODE_HOME"
  tar -xJf "$tmp/$file" -C "$NODE_HOME" --strip-components=1 --no-same-owner
  rm -rf "$tmp"
}

NODE_BIN=""
for candidate in "$(command -v node || true)" "$NODE_HOME/bin/node"; do
  if [[ -n "$candidate" ]] && node_ok "$candidate"; then NODE_BIN="$candidate"; break; fi
done
if [[ -z "$NODE_BIN" ]]; then
  echo "Installing Node.js $NODE_MAJOR into $NODE_HOME (used only by Night Watch)..."
  install_node
  NODE_BIN="$NODE_HOME/bin/node"
fi
NODE_DIR="$(dirname "$NODE_BIN")"
echo "Using $NODE_BIN ($("$NODE_BIN" -v))"

id sitewatch &>/dev/null || useradd --system --home-dir "$DATA" --shell /usr/sbin/nologin sitewatch
install -d -m 755 "$APP" "$ETC"
install -d -m 750 -o sitewatch -g sitewatch "$DATA"

# Code: replace src wholesale so deleted files do not linger.
rm -rf "$APP/src"
cp -r "$SRC/src" "$APP/src"
cp "$SRC/package.json" "$SRC/package-lock.json" "$SRC/sites.json" "$APP/"
(cd "$APP" && PATH="$NODE_DIR:$PATH" "$NODE_DIR/npm" ci --omit=dev --no-audit --no-fund --no-update-notifier --no-progress --loglevel=error)

"$NODE_BIN" --input-type=module -e "
  import { normalizeConfig } from '$APP/src/context.mjs';
  import { readFileSync } from 'node:fs';
  const { sites } = normalizeConfig(JSON.parse(readFileSync('$APP/sites.json', 'utf8')));
  console.log('sites.json OK: ' + sites.length + ' sites');
" || die "sites.json is invalid; nothing was activated"

if [[ ! -f "$ETC/env" ]]; then
  install -m 600 -o root -g root "$SRC/deploy/env.example" "$ETC/env"
  echo "Created $ETC/env from the template."
fi
chown root:root "$ETC/env"
chmod 600 "$ETC/env"

for unit in sitewatch-check.service sitewatch-check.timer sitewatch-daily.service sitewatch-daily.timer; do
  sed -e "s|@NODE@|$NODE_BIN|g" -e "s|@TZ@|$TZ_NAME|g" "$SRC/deploy/$unit" >"/etc/systemd/system/$unit"
done
systemctl daemon-reload
systemctl enable --now sitewatch-check.timer sitewatch-daily.timer >/dev/null

echo
echo "Night Watch is installed. Daily digest: 07:30 $TZ_NAME."
systemctl list-timers 'sitewatch*' --no-pager
if ! grep -qE '^NTFY_TOPIC=.+' "$ETC/env"; then
  echo
  echo "Next: add your secrets with   sudo nano $ETC/env"
  echo "Then test with                sudo systemctl start sitewatch-check && journalctl -u sitewatch-check -n 30 --no-pager"
fi

if [[ -d "$SRC/dashboard" ]]; then
  echo
  bash "$SRC/deploy/install-dashboard.sh" "$SRC" "$TZ_NAME" "$NODE_BIN" "${3:-}"
fi
