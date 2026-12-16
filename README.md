# Night Watch

Website monitor for Glabbio and its clients. Plain code checks every site every 5 minutes and pushes an alert to your phone through [ntfy](https://ntfy.sh) when something breaks or recovers. Claude only writes text: a short triage note after each new incident, and a daily digest. It has no tools and cannot change anything.

The [dashboard](#dashboard) is a separate private web page for the VPS and the home network: services, system stats, security and these sites in one place.

## What it watches

| Every 5 minutes | Once a day (07:30) |
|---|---|
| Each page answers with a non-error status and contains its `expect` text | Certificate expiry for every host |
| WebSocket endpoints accept the upgrade | Domain expiry (public RDAP; WHOIS for registries without it, such as .co) |
| Response time | Security headers (HSTS, CSP, nosniff, HTTP→HTTPS redirect) |
| Certificate days left, from the live connection | WordPress core version, for sites marked `wordpress` |

## Alerts

| Event | When | Push |
|---|---|---|
| Site down | 2 failed runs in a row (5–10 min) | High priority, then a Claude triage note |
| Server down | 2+ sites on the same IP go down together | One grouped push instead of one per site |
| Back up | First success after an incident | Normal priority, with the downtime |
| Certificate expiring | 14 days or fewer | Once a day per host |
| Domain expiring | 30 days or fewer | Once a day per domain |
| Everything else (slow, headers, WordPress, cert ≤ 30 days) | | In the daily digest |

A site that stays down sends one push, not one every 5 minutes. If every site fails and the VPS can't reach 1.1.1.1 or 8.8.8.8 either, the run treats it as the VPS's own network and stays quiet. The healthchecks.io heartbeat covers that case and the case where the VPS stops running.

## Sites

Sites live in `sites.json`, grouped by client. `sites.example.json` shows every option.

```json
{
  "clients": [
    {
      "name": "Client name",
      "sites": [
        {
          "id": "client-site",
          "name": "client.com",
          "wordpress": true,
          "pages": [
            { "url": "https://client.com/", "expect": "Some text only the real page has" },
            "https://client.com/contact/"
          ]
        }
      ]
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `id` | Unique, never changes. History and incident state are keyed on it. |
| `name` | What the pushes call the site. Defaults to the first page's host. |
| `pages` | URLs to fetch. Add `expect` to catch "200 OK but broken" pages; pick text from the page body, not the menu. |
| `websocket` | `{ "url": "wss://...", "okStatus": [101] }`. `okStatus` lists the handshake answers that count as up. `note` is passed to Claude. |
| `wordpress` | Check the core version against wordpress.org in the digest. |
| `domain` | Domain for the expiry check. Guessed from the first page; set `false` to skip it. |
| `paused` | `true` stops checks and alerts for planned maintenance. Works on a whole client too. |

A client can also carry fields that only the dashboard's Clients page reads. A client with no `sites` is fine; it just isn't checked.

| Client field | Meaning |
|---|---|
| `kind` | `client` (default), `game` or `infra`. Sets which group the Clients page lists it under. |
| `projects` | Coolify project names (Docker compose project) that belong to this client. Projects left out are matched by their domains and names, or you can assign them on the page. |
| `domains` | Extra public domains for the client, such as one Nginx Proxy Manager sends to the host itself. |

`defaults` at the top of the file sets timeouts and thresholds: `timeoutMs` 10000, `failThreshold` 2, `slowMs` 3000, `certWarnDays` 14, `certDigestDays` 30, `domainWarnDays` 30.

After editing, test it locally, then redeploy:

```powershell
node src/run-checks.mjs --dry-run
```

```powershell
.\deploy\deploy.ps1 -SshHost myvps
```

## Running it locally

Needs Node 20.12 or newer.

```powershell
npm install
```

```powershell
node src/run-checks.mjs --dry-run
```

```powershell
node src/run-daily.mjs --dry-run
```

`--dry-run` prints pushes instead of sending them and skips heartbeat pings. It still writes state and history to `data/`. Other flags:

| Flag | Effect |
|---|---|
| `--config <file>` | Use another sites file |
| `--data <dir>` | Keep state and history somewhere else |
| `--env-file <file>` | Load settings from this file (default `.env` in the project) |
| `--no-ai` | Skip Claude; the digest uses a plain template |
| `--print-summary` | Daily run: print the JSON Claude would get |

To send real pushes or try Claude from your PC, copy `deploy/env.example` to `.env` and fill it in. `.env` is in `.gitignore`.

### Tests

```powershell
npm test
```

To see the alert path end to end, run the broken fixture three times with a throwaway data folder. The first run is silent, the second raises the incidents, the third stays quiet:

```powershell
node src/run-checks.mjs --config test/fixtures/failing-sites.json --data data/fixture --dry-run
```

`expired.badssl.com` is flaky on its own end. Sometimes it times out or resets instead of showing the expired certificate.

## Setting up the VPS

Assumes Debian or Ubuntu with systemd and a user with sudo.

1. **ntfy.** Install the ntfy app on your phone and subscribe to a long random topic name. Anyone who knows the name can read the pushes, so treat it like a password. One way to make one:

   ```powershell
   "glabbio-" + -join ((48..57) + (97..122) | Get-Random -Count 24 | ForEach-Object { [char]$_ })
   ```

2. **healthchecks.io.** Create a free account and a check with a 5-minute period and 10-minute grace. Add ntfy as its notification channel, using the same topic. Optionally create a second check (1-day period, 2-hour grace) for the daily digest.

3. **Anthropic API key.** Create one at console.anthropic.com. Optional: without it, alerts still work and the digest uses a plain template.

4. **Install.** From this folder on your PC (`myvps` is a host from `~/.ssh/config`, or `user@host`):

   ```powershell
   .\deploy\deploy.ps1 -SshHost myvps -DigestTimezone America/Chicago
   ```

   Or copy the folder to the server and run `sudo bash deploy/install.sh . America/Chicago` there. The installer:
   - creates a `sitewatch` system user,
   - puts the code in `/opt/sitewatch` and data in `/var/lib/sitewatch`,
   - installs Node 24 into `/opt/sitewatch-node` only if the server has no suitable Node,
   - creates `/etc/sitewatch/env` (root only) from the template, the first time,
   - enables two systemd timers: checks every 5 minutes, digest at 07:30 in the timezone you gave.

   Re-running it updates the code and keeps your settings and data.

5. **Secrets.** On the VPS:

   ```bash
   sudo nano /etc/sitewatch/env
   ```

   Fill in `NTFY_TOPIC`, `ANTHROPIC_API_KEY`, `HC_PING_URL` and optionally `HC_DAILY_PING_URL`.

6. **Check it.**

   ```bash
   sudo systemctl start sitewatch-check && journalctl -u sitewatch-check -n 30 --no-pager
   sudo systemctl start sitewatch-daily && journalctl -u sitewatch-daily -n 30 --no-pager
   systemctl list-timers 'sitewatch*'
   ```

   The daily run sends a digest push right away. To try the down path, add a site with a wrong `expect` phrase, redeploy, and wait about 10 minutes for the push and the triage note. Remove it again and a recovery push follows.

## Day to day

| Task | How |
|---|---|
| See recent runs | `journalctl -u sitewatch-check -n 50 --no-pager` |
| Silence a site for maintenance | `"paused": true` in `sites.json`, redeploy |
| Turn Claude off | `NIGHTWATCH_AI=off` in `/etc/sitewatch/env` |
| Stop everything | `sudo systemctl disable --now sitewatch-check.timer sitewatch-daily.timer` |

Data on the VPS is in `/var/lib/sitewatch`:

| Path | Contents |
|---|---|
| `state.json` | Current status and open incidents per site |
| `history/YYYY-MM-DD.jsonl` | One line per site per run; pruned after 90 days |
| `events.jsonl` | Every down and recovery, kept indefinitely |
| `reports/YYYY-MM-DD.json` | The summary behind each daily digest |
| `daily-state.json` | Which daily warnings were already sent, and when each header finding first appeared |

## Dashboard

A private web page for the VPS and the home network, in `dashboard/`. It has no dependencies beyond Node and makes no Claude calls.

| Part | Where it runs | What it does |
|---|---|---|
| Collector | VPS, as root, every minute | System stats, Docker containers, security (accounts and SSH keys, sshd settings, listening ports compared with a baseline, ufw, updates, reboot needed, fail2ban, SSH logins and failures), the Night Watch sites, and a scan of your home IP's ports from outside. Writes `/var/lib/nightwatch-dash/snapshot.json` and pushes new findings through ntfy. |
| Watcher | VPS, as root, always on | Follows SSH logins and failures, fail2ban bans, container crashes and restarts, and each site check as it finishes. Appends them to `/var/lib/nightwatch-dash/live/watch.jsonl` for the Live page. |
| Web server | VPS, as `nwdash`, behind Nginx Proxy Manager | Serves the dashboard. Sign-in is a password plus passkeys. It can only write its own folder, `/var/lib/nightwatch-dash/web`. |
| Home probe | A PC at home that stays on | Finds devices on the home network, flags new ones and risky open ports, watches the gateway and DNS, and checks which VPS ports answer from outside. It sends nothing when the PC is on another network. |

Pushes use the ntfy topic in `/etc/sitewatch/env`. Which findings push, and quiet hours, are set on the dashboard's Settings page.

### Live page

The Live page shows what Night Watch is doing as it happens, updated every second over one open connection (`GET /api/live`, Server-Sent Events):

- CPU, memory, network and load, read from `/proc` by the web server every second while a page is open
- each collector run, step by step, and what it found
- SSH attempts, bans, container restarts and site checks, from the watcher, within a second or two
- home ping and network sweeps. The probe pings every second and sends the results every 5 seconds while a page is open (every 30 seconds otherwise), and every second during a sweep.
- a countdown to every scheduled job

Important events pop up on every page, and the other pages refresh when something changes instead of every 30 seconds. `DASH_LIVE=0` in `/etc/nightwatch-dash/env` turns the stream off.

### Wall view

`#wall` is a single screen for a tablet left on the wall, sized for a 9.7" iPad in landscape (1024 × 748). Nothing scrolls. It shows:

- the overall status, a clock, and the five live numbers
- the event stream
- home, dedi and client sites
- SSH bans, or the alert that needs you when there is one
- the dedi's last 10 minutes
- what is running and what comes next

From 11 PM to 6 AM it dims, and a new urgent alert brightens it. Tapping the screen shows four buttons for 5 seconds: Full dashboard, Dim now (or Brighten), Pause and Exit wall view.

In **Settings → This device**, "Open in wall view" makes that browser start in the wall view. It also returns there after 5 minutes without a touch. The setting is kept in that browser only, so other devices keep the normal dashboard.

The dashboard runs on iPadOS 13 (Safari 13.1) and later, and `test/dashboard-web-compat.test.mjs` fails on code older Safari can't run. Between 761 and 1180 px wide, the sidebar becomes a 64 px icon rail.

### Setting it up

1. **Deploy.** `deploy.ps1` installs the dashboard along with the site monitor. Give it the address you will open the dashboard at the first time:

   ```powershell
   .\deploy\deploy.ps1 -SshHost myvps -DashboardUrl https://nightwatch.example.com
   ```

   On top of the site monitor install, the installer:
   - creates an `nwdash` system user,
   - copies `dashboard/` to `/opt/sitewatch/dashboard` (without `mockups/` and `tools/`),
   - creates `/etc/nightwatch-dash/env` the first time. It fills in the address, has the server listen on the `coolify` Docker network's gateway (where Nginx Proxy Manager reaches the host), and trusts the proxy's address for client IPs.
   - adds a ufw rule that lets that network reach the dashboard port (8787),
   - enables the collector timer, the watcher and the web service, runs the collector once, and checks that the web server answers.

2. **DNS and proxy.** Point the host name at the VPS. In Nginx Proxy Manager, add a proxy host that forwards to `http://<gateway>:8787` (the installer prints the address). Request a Let's Encrypt certificate and turn on Force SSL and HTTP/2. Leave HSTS off in the proxy: the dashboard sends its own `Strict-Transport-Security` header, and two copies of it are invalid.

3. **Password.** On the VPS (it asks for the password twice):

   ```bash
   sudo -u nwdash /opt/sitewatch-node/bin/node /opt/sitewatch/dashboard/set-password.mjs --user YOUR_NAME
   sudo systemctl restart nightwatch-web
   ```

   Use the node path the installer printed if the server has its own Node. `--remove-passkeys` also clears every passkey, for a lost device. Running it again signs out every session.

4. **Passkey.** Sign in, then Settings > Passkeys > Add a passkey. After that you can sign in with the passkey alone.

5. **Home probe.** On the dashboard, open Settings > Home probe > Make a probe token. The token is shown once. Then, on the home PC from this folder:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\dashboard\probe\install-probe.ps1 -Server https://nightwatch.example.com
   ```

   It copies the probe to `%LOCALAPPDATA%\NightWatchProbe`, saves the token in a file only you can read, checks that the dashboard accepts it, and adds a scheduled task that starts the probe hidden when you sign in. Run it again to update the probe; press Enter at the token prompt to keep the saved one. `-NoTask` skips the scheduled task, `-Node <path>` picks a node.exe, and `-Uninstall` removes everything. The first network it sweeps becomes "home".

### Day to day

| Task | How |
|---|---|
| Collector log | `journalctl -u nightwatch-collect -n 50 --no-pager` |
| Collect right now | `sudo systemctl start nightwatch-collect` (the timer runs it every minute anyway) |
| Web server log | `journalctl -u nightwatch-web -n 50 --no-pager` |
| Watcher log | `journalctl -u nightwatch-watch -n 50 --no-pager` |
| Change dashboard settings | `sudo nano /etc/nightwatch-dash/env`, then `sudo systemctl restart nightwatch-web` |
| Check the probe can reach the dashboard | `node $env:LOCALAPPDATA\NightWatchProbe\app\probe\probe.mjs --check` |
| See what the probe would send | `... probe.mjs --once --dry-run` |
| New router or moved house | `... probe.mjs --forget-home`, and the next network it sees becomes home |
| Lost the probe token | Make a new one in Settings (the old one stops working) and run `install-probe.ps1` again |
| Stop the dashboard | `sudo systemctl disable --now nightwatch-collect.timer nightwatch-watch nightwatch-web` |

Changing `DASH_ORIGIN` later means adding passkeys again, because a passkey is tied to the host name.

Data on the VPS is in `/var/lib/nightwatch-dash`. Only root and `nwdash` can read it.

| Path | Contents |
|---|---|
| `snapshot.json`, `series.json` | The latest collection and up to 30 days of charts |
| `activity.jsonl`, `alert-log.jsonl` | What changed, and every push sent (30 and 90 days) |
| `collector-state.json`, `alerts.json` | The collector's own memory: SSH log position, baselines, push cooldowns |
| `live/collector.jsonl`, `live/watch.jsonl` | What the Live page streams; each file is capped at 2 MB, with one older copy |
| `web/auth.json` | The username, the password hash and passkey public keys |
| `web/sessions.json` | Signed-in sessions (stored as hashes) |
| `web/probe.json`, `web/devices.json` | The home probe's last report and every device seen at home |
| `web/decisions.json`, `web/settings.json` | Findings you accepted, and push settings |

To preview the page locally with saved data, point `DASH_DATA` at a folder holding `snapshot.json` and run `node dashboard/tools/dev.mjs`. It listens on 127.0.0.1:8787 and feeds the Live page made-up activity (`DASH_DEV_LIVE=0` turns that off).

## Cost

Claude runs only on new incidents and once a day, on `claude-opus-5-5` at low effort. Expect under $1 a month:

| Part | Cost |
|---|---|
| Daily digest | About 2 cents (≈2,000 tokens in, 700 out), so about $0.65 a month |
| Incident note | About 2 cents, only when a site goes down |
| ntfy.sh, healthchecks.io free plan, the server | Nothing extra |

A bad month with many outages might reach $1–1.50. At most 3 notes are written per run, a site that stays down gets one, and each reply is capped at 16,000 tokens. If the API key runs out of credit, alerts still arrive and the digest falls back to the plain template. Set `NIGHTWATCH_MODEL` to use a different model.
