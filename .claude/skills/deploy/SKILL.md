---
name: deploy
description: Deploy Night Watch (site monitor + dashboard) to the dedi, check whether the server is already up to date, dry-run collector changes against live data, and verify after a deploy. Use when asked to deploy, ship, push or update Night Watch on the server, "the dedi", "nightwatch" or the Coolify box, or to ask whether a deploy is needed. Also covers what is safe to touch on that Coolify host.
---

# Deploying Night Watch to the dedi

Night Watch is **not a Coolify app**. It runs as systemd services directly on the dedi, the same
Ubuntu server that hosts Coolify and the client sites. Deploys go over SSH with `deploy/deploy.ps1`;
Coolify isn't involved and no client container is touched.

- SSH alias: `nightwatch` (in the user's `~/.ssh/config`). The remote user has sudo.
- Code: `/opt/sitewatch` (`src/`, `dashboard/`, `package.json`, `sites.json`). The `deploy/` folder is not kept there.
- Site monitor: data `/var/lib/sitewatch`, secrets `/etc/sitewatch/env`.
  Units `sitewatch-check.timer` and `sitewatch-daily.timer` (digest at 07:30 America/New_York).
- Dashboard: data `/var/lib/nightwatch-dash` (collector writes `snapshot.json` there). The web server's files,
  including `web/decisions.json` and `web/auth.json`, are mode 700 for its own user; leave them alone. Secrets `/etc/nightwatch-dash/env`.
  Units `nightwatch-collect.timer` (every minute, as root), `nightwatch-watch.service` and `nightwatch-web.service`.
  The web service listens on `10.0.1.1:8787`; Nginx Proxy Manager serves it as `https://nightwatch.glabbio.com`.
- Node is Night Watch's own copy. Get its path from the unit:
  `grep -o "^ExecStart=[^ ]*" /etc/systemd/system/nightwatch-collect.service | cut -d= -f2`.

## 1. Before deploying

1. Run `npm test`. Every test must pass. The suite includes a Safari 13.1 compatibility check on `dashboard/web`; browser code must keep running there.
2. If collector or findings logic changed, dry-run it on the dedi first (below). Live data catches false positives the fixtures don't.
3. Deploying only restarts Night Watch's own units, so it is safe for client sites and needs no extra approval. It does need a test run first.

## 2. Deploy

From the repo root, in PowerShell:

```powershell
.\deploy\deploy.ps1 -SshHost nightwatch -DigestTimezone America/New_York
```

- **Never leave out `-DigestTimezone America/New_York`.** The server clock is UTC. Without the flag, install.sh falls back to the server's timezone and moves the daily digest to 07:30 UTC.
- `-DashboardUrl` is only for a first install; the server keeps `DASH_ORIGIN`.
- The deploy packs the working tree, not a commit, so uncommitted edits go out too. Mockups and `dashboard/tools` are excluded.
- It takes about a minute. It installs code and units, then runs one collection and restarts the web and watch services. Secrets and data are kept.
- Expected noise:
  - The installer prints the "Next steps for the dashboard" text (NPM proxy host, passkey) on every run. Ignore it; setup is done.
  - PowerShell shows `ssh.exe : Connection to ... closed.` as a NativeCommandError. That's harmless. Failure looks like `Install on the server failed.` or `Copying to the server failed.`

## 3. Verify

Run this with the Bash tool. Use quoted heredocs for ssh; nested quotes in one-liners break.

```bash
ssh nightwatch 'bash -s' <<'EOF'
cd /opt/sitewatch
NODE=$(grep -o "^ExecStart=[^ ]*" /etc/systemd/system/nightwatch-collect.service | cut -d= -f2)
"$NODE" --input-type=module -e '
import fs from "node:fs";
import { computeFindings } from "./dashboard/lib/findings.mjs";
const snap = JSON.parse(fs.readFileSync("/var/lib/nightwatch-dash/snapshot.json", "utf8"));
const { findings } = computeFindings({ snap });
const n = (s) => findings.filter((f) => f.sev === s).length;
console.log("snapshot age", Math.round((Date.now() - snap.t) / 1000) + "s");
console.log("crit", n("crit"), "serious", n("serious"), "warn", n("warn"), "confirm", n("confirm"));
for (const f of findings.filter((f) => f.sev !== "confirm")) console.log(`[${f.sev}] ${f.key}: ${f.title}`);
'
systemctl cat sitewatch-daily.timer | grep OnCalendar      # must say 07:30:00 America/New_York
systemctl is-active nightwatch-web nightwatch-watch nightwatch-collect.timer sitewatch-check.timer
EOF
```

This ignores the user's accepted decisions, so it can show items the dashboard hides. A snapshot older than about 2 minutes means the collector is failing. Check `journalctl -u nightwatch-collect -n 50 --no-pager`.

## Is a deploy needed?

Compare checksums of the working tree with the server:

```bash
cd "<repo root>"
git ls-files src dashboard package.json sites.json | grep -vE '^dashboard/(tools|mockups)/' > "$TEMP/nw-files.txt"
xargs sha256sum < "$TEMP/nw-files.txt" | sed 's/ \*/  /' > "$TEMP/nw-local.txt"
ssh nightwatch 'cd /opt/sitewatch && xargs sha256sum 2>&1' < "$TEMP/nw-files.txt" > "$TEMP/nw-remote.txt"
diff "$TEMP/nw-local.txt" "$TEMP/nw-remote.txt" && echo "server is up to date"; rm -f "$TEMP"/nw-*.txt
```

Unit files under `deploy/` aren't covered. If they changed, deploy.

## Dry-run collector changes on live data

Copy only what the script needs to a temp folder on the dedi, run it as root with Night Watch's Node, and remove the folder. Keep the script in the scratchpad, not the repo.

```bash
tar -czf - dashboard/collector/docker.mjs dashboard/lib src/util.mjs -C "<scratchpad>" dry.mjs \
  | ssh nightwatch 'set -e; D=$(mktemp -d /tmp/nwdry.XXXX); tar -xzf - -C "$D"; cd "$D";
      NODE=$(grep -o "^ExecStart=[^ ]*" /etc/systemd/system/nightwatch-collect.service | cut -d= -f2);
      "$NODE" dry.mjs; cd /; rm -rf "$D"'
```

The dry-run script must only print derived results such as findings, names and counts. Never print env values or file contents that may hold secrets.

## Rules on the dedi (it's the Coolify host)

- **Client sites come first.** Don't restart Docker, Coolify, Nginx Proxy Manager or any client container. Don't change client databases, volumes or compose settings without the user's explicit OK for that specific change. Prefer gentle fixes such as `nginx -s reload` inside a container over restarts.
- **Never print secrets.** That includes `/etc/sitewatch/env`, `/etc/nightwatch-dash/env`, container env (`docker inspect` output includes it), and `/root/glabbio-security-audit-20261110/`. To compare passwords, compare hashes inside the container.
- **The firewall for Docker ports is `DOCKER-USER`.** It's set by `/usr/local/sbin/starledger-docker-ingress` (`starledger-docker-ingress.service`), not UFW. UFW rules don't affect published container ports. The user's home IP is allowed through, so port scans from their PC show blocked ports as open. Read rule counters instead.
- **fail2ban guards SSH (since 2026-12-02).** It runs one sshd jail in aggressive mode: 5 failures in 10 minutes means a 1 h ban, doubling for repeat offenders up to a week. Bans live in nftables `inet f2b-table` and only block port 22 on the host, so client sites stay reachable for banned addresses.
  - Config is `/etc/fail2ban/jail.local`, `filter.d/sshd.local` and `fail2ban.local` (`dbpurgeage = 30d`).
  - `sshd.local` is required. Ubuntu's unit is `ssh.service`, but the stock filter watches `sshd.service`, so without it the jail sees nothing.
  - `ignoreip` covers private/Docker ranges (Coolify SSHes in as root from `10.0.1.6`) and the home address from STARLEDGER-IN. If the home IP changes, update both, then `sudo systemctl reload fail2ban`.
  - To unban: `sudo fail2ban-client set sshd unbanip <ip>`. To check: `sudo fail2ban-client status sshd`.
  - `nightwatch-watch` checks for fail2ban when it starts. Restart it after installing or removing fail2ban.
- **Never enable `nftables.service`.** `/etc/nftables.conf` starts with `flush ruleset`, which would wipe the rules of Docker, UFW, the guard tables and fail2ban.
- **Client front ends share the `proxy` network,** where generic aliases like `api` clash across clients. Night Watch flags this (`ctrname:` findings). Before changing networking, read the memory note on the shared proxy network.
- Coolify names containers `<service>-<resource uuid>` and labels them `coolify.projectName`. Coolify itself is compose project `source` (`coolify`, `coolify-db`, `coolify-redis`, ...).
- BusyBox images lack GNU options (for example `grep --include`). Keep commands POSIX inside containers.
