<p align="center">
  <img src="assets/vortexwall-brand/vortexwall-hero.svg" alt="VortexWall — bad behavior crosses the threshold, the network forgets the source" width="820">
</p>

[![CI](https://github.com/cybercoretech/vortexwall/actions/workflows/ci.yml/badge.svg)](https://github.com/cybercoretech/vortexwall/actions/workflows/ci.yml)
[![Release](https://github.com/cybercoretech/vortexwall/actions/workflows/release.yml/badge.svg)](https://github.com/cybercoretech/vortexwall/actions/workflows/release.yml)

`Rust` · `nftables` · `systemd`

**Bans SSH attackers at the Linux firewall, without locking you out.**
VortexWall reads your login logs and drops an address once it has failed too
often, before the connection even reaches your other rules. It never bans your
own network, spares addresses you recently logged in from, and can show you why
anyone was banned.

It works alongside your firewall rather than replacing it: `ufw` decides which
ports are open, VortexWall decides who may no longer knock. See
[how it compares](#%EF%B8%8F-how-it-compares) to fail2ban, CrowdSec and others.

## 📦 Install

**Debian 12 or newer, Ubuntu 22.04 or newer** (on ARM: `aarch64` instead of `x86_64`):

```bash
curl -fsSLO https://github.com/cybercoretech/vortexwall/releases/latest/download/vortexwall-x86_64.deb
sudo apt install ./vortexwall-x86_64.deb
```

**Fedora, RHEL 9 or newer, Rocky, AlmaLinux:**

```bash
sudo dnf install https://github.com/cybercoretech/vortexwall/releases/latest/download/vortexwall-x86_64.rpm
```

**Arch Linux,** from the AUR:

```bash
yay -S vortexwall-bin      # or vortexwall, to build it from source
```

The packages come with 0.6.0 and later. They install the services too, but
start nothing. To begin:

```bash
sudo vortexwall --guided-setup
```

It looks at what runs on your computer, shows how many failed logins there were,
asks a few questions and writes the config. Then it starts without banning
anyone, so you can look first. See [Guided setup](#guided-setup).

There is no package repository yet, so for a new version, run the same commands
again. What was running is restarted in the same mode, and bans stay. On Arch,
`yay` updates it with everything else, and tells you how to restart it. Removing
the package lifts every ban. Your settings in `/etc/vortexwall` and the ban
history in `/var/lib/private/vortexwall` stay until you delete them.

**Only the program, on any Linux** (x86_64 or aarch64), into `~/.local/bin`:

```bash
curl -fsSL https://raw.githubusercontent.com/cybercoretech/vortexwall/main/install.sh | sh
```

Or build it yourself with `cargo build --release`.

From 0.2.0 on, releases are signed. To check that a download was really built
by this repository's release workflow, with the [GitHub CLI](https://cli.github.com):

```bash
gh attestation verify vortexwall-x86_64-unknown-linux-gnu.tar.gz --repo cybercoretech/vortexwall
```

## 🚀 What it does

- Watches failed logins on `sshd` and more than 30 other programs, from web and mail servers to Nextcloud, Jellyfin and Home Assistant, in the systemd journal, a log file or a container
- **Names on the allowlist** — follows your dynamic DNS name when your home address changes
- **Guided setup** — finds your programs, asks a few questions, writes the config, and gives the service access to the logs it needs
- **Your own filters** — plain text with placeholders, no regex. A filter that a made-up username could fool is refused
- **Bots probing your website** (optional) — bans whoever keeps asking for `/.env`, `/wp-login.php` and other things you don't have
- **Port scans** (optional) — bans strangers who try many ports, and tells you when a device on your own network does
- **Block for good** — an address or a whole range, with a note, by command or from a ban in the terminal interface
- **Blocklists** (optional) — addresses others already caught, or lists of your own as a file or web address. Download-only: nothing is ever sent
- Sliding-window per-IP failure tracking — N failed logins within a window. sshd logs several lines per bad login; it still counts once
- **Forgery-resistant parsing** — usernames and disconnect messages are text the attacker chose, so every log line is matched whole and only the address sshd wrote itself is used
- **Self-repairing** — if a firewall reload wipes the table, it is rebuilt within a minute with the remaining bans
- **Repeat offenders stay out longer** — 1 hour, then 4 hours, 1 day and 7 days, starting over after 30 quiet days
- **Lockout guard** — an address that logged in successfully in the last 30 days is not banned automatically
- **Bans survive a reboot** — with the time they had left, except any you lifted or have since allowlisted
- **Log reading is locked away** — a separate process without firewall rights, sandboxed by the kernel
- **IPv6 attackers can't hop** — failures are counted and banned per /64 block, not per address
- **Tells you why** — `--why <ip>` shows the log lines behind a ban
- **JSON output** — bans, reasons and health for your own scripts and dashboards
- **Terminal interface** — see who is close to a ban and why others are banned, and try other settings on your past logs
- **Pause** — let everyone in for a few minutes when someone is locked out; the kernel ends it, so it can't be forgotten
- **Trial mode** — enforcement that switches itself off unless you confirm you can still get in
- Bans via a dedicated `inet vortexwall` nftables table — separate from `ufw`'s own tables, no conflict
- Bans **auto-expire** via nftables' native set timeouts — no cleanup thread, no orphaned rules if the daemon dies
- **Loopback and every private range (RFC1918 + link-local + IPv6 ULA + 100.64.0.0/10, which Tailscale uses) are hardcoded-unbannable**, regardless of config — can't be overridden, can't accidentally lock out a LAN you're on
- `--dry-run`: full detection pipeline, zero nftables writes, zero root required — the way to validate real-traffic behavior with no risk

## ⚖️ How it compares

Checked on 2026-12-31 against each project's own documentation and source.
"Not built in" means we found no such setting, not that it can't be scripted.
Something wrong or out of date? [Open an issue](https://github.com/cybercoretech/vortexwall/issues).

| | VortexWall 0.6 | [fail2ban](https://github.com/fail2ban/fail2ban) 1.1.1 | [fail2ban-rs](https://github.com/aejimmi/fail2ban-rs) 1.5.5 | [CrowdSec](https://docs.crowdsec.net) 1.8 | [SSHGuard](https://bitbucket.org/sshguard/sshguard) 2.6 |
|---|---|---|---|---|---|
| **Spares an address that logged in recently** | Yes, by default | Not built in | Not built in | Not built in | Not built in |
| **Private networks** | Never banned, no setting can change it | You list them | You list them | Add-on whitelist (IPv4) | You list them |
| **Attackers hopping within an IPv6 /64** | Banned as one, by default | Each address separately | Each address separately | Add-on | Setting |
| **Trying it without banning** | Watch-only mode, self-undoing trial, replay | Test a filter on a log | Analyze a log | Simulation and replay | Backend that blocks nothing |
| **Seeing what it does** | Terminal screens, `--why` | Command line | Command line | Command line, web console | Log, metrics files |
| **Your own rules** | Plain text, tested against forged lines | Regular expressions | Regular expressions | YAML and patterns | Your own parser program |
| **Longer bans for repeat offenders** | Yes | Setting | Yes | Setting | Yes |
| **Shared blocklists** | Optional, download only, and any list of your own | Can report bans to others | Planned | Yes, and shares the attacks you see unless you opt out | Not built in |
| **Programs it can watch** | 32 | About 100 | 88 | Large online hub | SSH, mail, FTP, web and more |
| **Active bans after a reboot** | Restored | Restored | Restored | Restored | Only permanent ones |
| **Ban notifications** | Email, ntfy, Discord, Slack, Telegram, Gotify, webhook | Email and many more | Webhook | Slack, email and more | No |
| **Runs on** | Linux with nftables and systemd | Linux, BSD, macOS | Linux with systemd | Linux, FreeBSD, Windows, Kubernetes | Linux, BSD, macOS |
| **In distribution packages** | AUR. `.deb` and `.rpm` to download | Yes | Planned | Yes | Yes |

**Choose VortexWall if** you run a Linux server or two, your main worry is
locking yourself out, and you want to see what would happen before it happens.
It's one program, and it sends nothing about you anywhere.

**Choose another one if:**
- You need many kinds of logs, or something proven over many
  years: **fail2ban**. VortexWall is young.
- You have a fail2ban setup and want to keep its way of working without Python:
  **fail2ban-rs**.
- You run many servers, want a web firewall, or want to act on what thousands
  of others see: **CrowdSec**.
- You run BSD or macOS and want something small: **SSHGuard**.

## 🧩 Why a separate nftables table, not `ufw` rules

On most current distributions `iptables` already uses the `nf_tables` kernel
backend (`iptables -V` tells you), so `ufw`'s rules and VortexWall's rules
both ultimately run through nftables — as two independent tables, evaluated
by hook priority. VortexWall's `prerouting` chain runs at priority `-300`
(the "raw" tier), ahead of `ufw`'s filter-tier rules — a banned IP is
dropped before it's even connection-tracked.

## 🔁 Switching from fail2ban

One command reads your fail2ban settings and writes a VortexWall config. It
changes nothing and doesn't stop fail2ban:

```bash
sudo vortexwall --import-fail2ban > config.toml
```

It carries over your limits, ban times, ignored addresses, and the jails for
SSH, Postfix, Dovecot, nginx logins and Vaultwarden. Everything it can't carry
over is listed on your screen, with what to do about it. Then:

1. Read the list, and change `config.toml` where needed.
2. Put it in place: `sudo install -D -m 644 config.toml /etc/vortexwall/config.toml`
3. Check it: `sudo vortexwall --check`. Then see in `sudo vortexwall --tui`,
   under Replay, who it would have banned on your own logs.
4. Start VortexWall in watch-only mode ([As a service](#as-a-service)). It can
   run next to fail2ban.
5. Happy with it? Turn fail2ban off, then VortexWall on:
   `sudo systemctl disable --now fail2ban && sudo vortexwall-toggle try`

If a jail you rely on isn't carried over, keep fail2ban running for it.

## ⚙️ Configuration

`/etc/vortexwall/config.toml` (what the service reads), or
`~/.config/vortexwall/config.toml` when you run it by hand and the first one
doesn't exist. Without either, the defaults below apply:

```toml
threshold = 5                  # failures within window_secs before a ban
window_secs = 600              # sliding window
ban_secs = 3600                # first ban — nftables auto-expires it
ban_growth = [1, 4, 24, 168]   # ban_secs times this for the 1st, 2nd, ... ban
ban_reset_days = 30            # quiet days before an address starts over
allowlist = []                 # IPs and ranges to never ban
allowlist_names = []           # names to never ban, see "If your address changes"
trust_login_days = 30          # lockout guard; 0 turns it off
ipv6_prefix = 64               # IPv6 block size that counts as one attacker
max_tracked = 10000            # most addresses remembered at once
max_bans_per_minute = 120      # brake on new bans

blocklists = []                # see "Blocklists"

[[watch]]
service = "sshd"               # also finds "ssh", its name on Debian and Ubuntu
```

After a change, `vortexwall --check` tells you whether the config and every
filter in it are sound.

Misspelled settings and bad addresses stop the service with an error. For real
bans the file must belong to root and be writable only by root.

**About the lockout guard:** an attacker who shares an address with someone who
logs in here (same office, same VPN) is spared too. Set `trust_login_days = 0`
if that matters more to you than locking yourself out.

### If your address changes

Most home connections get a new address now and then. With a dynamic DNS name,
such as one from DuckDNS or your router, VortexWall can follow it:

```toml
allowlist_names = ["home.example.com"]
```
```bash
sudo systemctl enable --now vortexwall-names.timer   # looks it up every 5 minutes
```

Guided setup turns the timer on for you. A few minutes after the name points to
a new address, that address is no longer banned, and a ban it already had is
lifted. The old one loses its protection. `--check` shows what each name stands
for now.

- If a lookup fails, the last answer counts for 7 days.
- For IPv6, the whole block of your home counts (`ipv6_prefix`).
- Whoever controls the name decides who is never banned. Only use names of your
  own, and protect that account well.
- Your DNS provider sees the lookups. The part that bans still has no access to
  the internet: a separate service does this.

## 🔎 Watching more than SSH

Add one `[[watch]]` per log, with a systemd `service`, a `file` or a
`container`:

```toml
[[watch]]
service = "sshd"

[[watch]]
file = "/var/log/nginx/access.log"
filter = "nginx"
```

| Filter | Watch | Catches |
|---|---|---|
| `sshd` (default) | `service = "sshd"` | Failed SSH logins |
| `nginx`, `apache` | `file`: the access log, default format | Failed HTTP basic auth |
| `caddy` | `file`: an access log, or `service = "caddy"` if it logs there | Failed `basic_auth`. Caddy 2.7 or newer |
| `traefik` | `file`: the access log, with `accessLog.format: json` | Failed `basicAuth`. The text format isn't supported, because it can be forged |
| `nginx-proxy-manager` | `file`: the log of a proxy host | Failed logins for an access list |
| `postfix` | `service = "postfix"` (Debian: `"postfix@-"`) | Failed SMTP logins |
| `dovecot` | `service = "dovecot"` | Failed IMAP, POP3 and ManageSieve logins |
| `haproxy` | `service`, `file` or `container` | Failed passwords HAProxy asks for itself |
| `mariadb` | `service = "mariadb"`, with its audit plugin | Failed database logins |
| `postgresql` | `file` or `container`, text or JSON | Failed database logins |
| `asterisk` | `service = "asterisk"`, with its security log | Failed phone and manager logins |
| `dropbear` | `service = "dropbear"` | Failed SSH logins |
| `exim` | `file`: the main log | Failed SMTP logins |
| `roundcube` | `file`: `userlogins.log`, once turned on | Failed webmail logins |
| `vsftpd`, `proftpd` | `file` or `service` | Failed FTP logins |
| `proxmox` | `service = "pvedaemon"` | Failed logins to Proxmox VE |
| `squid` | `file`: the access log | Failed proxy logins |
| `vaultwarden` | `file`: Vaultwarden's `LOG_FILE` | Failed logins, admin tokens and 2FA codes |
| `authelia` | `container` or `file` | Failed passwords and second factors |
| `authentik` | `container`: the server | Failed logins |
| `gitea`, `forgejo` | `file`: the access log, once turned on | Failed logins on the web page |
| `gitlab` | `file`: `application_json.log` | Failed logins on the web page |
| `grafana` | `file` or `container` | Failed logins |
| `home-assistant` | `file`: `home-assistant.log` | Failed logins |
| `immich` | `container`: the server | Failed logins |
| `jellyfin` | `file`: an extra JSON log | Failed logins |
| `keycloak` | `container` or `service` | Failed logins |
| `nextcloud` | `file`: `nextcloud.log` | Failed logins |
| `wordpress` | `file`: the web server's access log | Failed logins on `wp-login.php` |
| `web-scanner` | `file`: any web server's access log | Bots trying `/.env`, `/wp-login.php` and the like, see below |

**[Setting up each app](docs/apps.md)** has the block to copy for every app,
and what to change in the app first.

Failures on all watched logs add up per address, unless a log has limits of its
own. Then it is counted apart, and its other limits stay the general ones:

```toml
[[watch]]
file = "/var/log/nginx/access.log"
filter = "nginx"
threshold = 20
window_secs = 300
ban_secs = 600
```

A repeat offender is remembered across all logs. `vortexwall --check` lists
the limits of each log.

**Not sure about a log yet?** Add `alert_only = true` to it. An address that
reaches the limit there is then only reported, not banned: in the log, in the
terminal interface, and as a message if you turned on
[notifications](#-ban-notifications), at most once an hour per address. Your
other logs go on banning, and failures on this one don't count toward their
bans. Happy with what you see? Remove the line, run `vortexwall --check`, and
restart the service:

```toml
[[watch]]
file = "/var/log/nginx/access.log"
filter = "nginx"
alert_only = true
```

**Before you add one:**
- **Behind a proxy or CDN,** the log may show the proxy's address instead of
  the visitor's, and VortexWall would ban the proxy. Set up real client
  addresses first (nginx: `set_real_ip_from`, Caddy: `trusted_proxies`, Traefik:
  `forwardedHeaders.trustedIPs`), and put the proxy in `allowlist`.
- **Vaultwarden believes the `X-Real-IP` header**, which anyone can send. Put
  it behind a proxy that sets that header, or set `IP_HEADER=none`.
  Otherwise a stranger can get any address banned.
- **The service must be allowed to read the file.** Guided setup does this for
  you. By hand, run
  `sudo systemctl edit vortexwall vortexwall-enforce` and add the group that
  owns the log, for example:
  ```ini
  [Service]
  SupplementaryGroups=adm
  ```

### Bots probing your website

Most websites get a steady stream of requests for files and login pages they
don't have. The `web-scanner` filter catches those. It is off until you add it,
and can read the same log as another filter:

```toml
[[watch]]
file = "/var/log/nginx/access.log"     # or Apache, Caddy (JSON), Traefik (JSON)
filter = "web-scanner"
threshold = 3
window_secs = 3600
ban_secs = 86400
```

Only requests your server refused (400, 403, 404, 410, 444) count, so a
WordPress you really run isn't affected. The full list of addresses is in
[web-scanner.toml](filters/web-scanner.toml). To change it, copy that file to
`/etc/vortexwall/filters.d/my-scanner.toml`, edit it, and use
`filter = "my-scanner"`.

**Another website can't use this against your visitors,** once your log says
where a request came from. A page could hide a link to your `/.env` as a
picture, so that everyone who opens it asks your server for it. Browsers say so
in the `Sec-Fetch-Site` header, which the page can't remove, and such requests
don't count. Caddy logs that header on its own. For nginx, Apache and Traefik
it takes [one line](docs/apps.md#any-website-bots-looking-for-holes). Without
it, only pages that don't hide where they link from are recognized. Browsers
send the header over HTTPS only.

### Port scans

Someone looking for a way in tries one port after another. `ufw` refuses those
connections and has the kernel log them, and the `port-scan` filter reads that.
It is off until you add it, and needs no service or file:

```toml
[[watch]]
filter = "port-scan"
# threshold = 5        # different ports...
# window_secs = 60     # ...within this time
# ban_secs = 3600
# alert_only = true    # send a message, never ban
```

- **Strangers are banned,** like after failed logins.
- **Your own network is only reported,** because private addresses are never
  banned. So is anyone who logged in over SSH recently. You get
  `[scan] 192.168.1.20 tried 5 ports within 1m` in the log, and a notification
  if you turned those on, at most once an hour per address.
- **If you run a scanner yourself,** put its address in `allowlist`.

Good to know:

- It needs `ufw` with logging on (`sudo ufw logging low`, the default).
- `ufw` logs about ten refused packets in one go and then three a minute. Keep
  `threshold` below ten. A slow scan, or one during a lot of other refused
  traffic, can go unnoticed.
- Only refused TCP connections count, not UDP, and not ports you opened.
- **The sender of a single packet can be made up.** On a server that is directly
  on the internet, someone could get an address banned that isn't theirs. Put
  addresses you depend on, like your DNS server, in `allowlist`, or use
  `alert_only`. Behind a home router that forwards nothing, strangers can't
  reach you to try.

### Your own filters

Create `/etc/vortexwall/filters.d/myapp.toml`, owned by root, and use
`filter = "myapp"`:

```toml
description = "My app: failed logins"

# The whole line, as text. Symbols have no special meaning.
match = ['login failed for "<TEXT>" from <IP>']

# Optional: lines that look like a failed login but aren't one.
ignore = ['login failed for "" from <IP>']

# At least one real line per match, with the address to find in it...
[[example]]
line = 'login failed for "bob" from 203.0.113.9'
ip = "203.0.113.9"

# ...and lines that must not count: leave out the ip.
[[example]]
line = 'login ok for "bob" from 203.0.113.9'
```

| Placeholder | Stands for |
|---|---|
| `<IP>` | The address to ban. Exactly one per line |
| `<NUM>` | Digits |
| `<TOKEN>` | One word the program itself writes: letters, digits and `. _ : / + = -` |
| `<SPACE>` | One or more spaces |
| `<QUOTED>` | Anything between quotes, if the program writes a quote inside it as `\"` or `\x22`. One of your examples has to show that it does |
| `<PLAIN>` | Anything except a double quote |
| `<TEXT>` | Anything. **Use it for whatever a visitor can choose**, like a username |

**For a choice of words,** make a list with a name in capital letters. Here
`<PAGE>` stands for either page:

```toml
match = ['<IP> was refused <PAGE>']

[lists]
PAGE = ["/admin", "/setup"]
```

**If your program puts usernames in its log without cleaning them,** a line
break in a username starts a new line, and anyone can write that line. Let the
program log to syslog, add `syslog = true` to the filter, and watch the
service. VortexWall then reads only what was sent to syslog, where a message
always stays in one piece.

**If your program logs JSON,** name the fields instead. Everything in one
`[[match]]` has to fit:

```toml
description = "My app: failed logins"
format = "json"
ip = "client.ip"                       # the field with the address

[[match]]
event = "login"
status = [401, 403]                    # any of these
user.name = "<TEXT>"                   # must be there, whatever it says

[[example]]
line = '{"event":"login","status":401,"user":{"name":"bob"},"client":{"ip":"203.0.113.9"}}'
ip = "203.0.113.9"
```

Optional `[[ignore]]` blocks work the same way. `ip` can't be a request header
such as `X-Forwarded-For`, because a visitor can send any address in it. Lines
that aren't valid JSON, or give a field twice, are skipped. Your program must
escape quotes in what it logs; if it doesn't, don't watch that file.

When a text filter is loaded, VortexWall plays the attacker: it takes your example
lines and hides fake addresses in every placeholder. If one gets through, the
filter is refused and you see the line that fooled it. The same goes for an
`<IP>` inside a JSON field, for programs that only name the address in their
message; leave out `ip =` then. One thing it can't
check is whether your program writes line breaks from a username into a log
file as they are. If it does, a visitor can forge whole lines, so don't watch
that file.

## 🌐 Blocklists

### Block someone for good

```bash
sudo vortexwall --block 203.0.113.9 --note "scraper"
sudo vortexwall --block 198.51.100.0/24
sudo vortexwall --unblock 203.0.113.9
```

Or press `b` on a ban in the terminal interface. These go into
`/etc/vortexwall/blocked.txt`, one per line with your note. You can edit that
file or copy it to another server; changes are picked up within a minute, also
without a restart.

If the address logged in here recently, it might be yours, so `--block` asks
for `--force`. Your allowlist always wins.

### Lists

```toml
blocklists = [
  "spamhaus-drop",                  # by name
  "/etc/vortexwall/mine.txt",       # a file on this machine
  "https://example.com/bans.txt",   # a file on the web, such as your own server
]
```

| Name | What it is |
|---|---|
| `blocklist-de-ssh` | Addresses reported for SSH attacks in the last days, from [blocklist.de](https://www.blocklist.de) |
| `spamhaus-drop` | Networks taken over or run by criminals, from the [Spamhaus DROP list](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) |

A list has one address or range per line. Anything behind it, like a comment or
more columns, is ignored. `--check` shows how many entries each list has, and
which lines can't be used. `--why <ip>` names the list an address is on.

Lists from the web, including those two, are downloaded once a day. Needs `curl`:

```bash
sudo systemctl enable --now vortexwall-blocklists.timer   # once a day
sudo systemctl start vortexwall-blocklists.service        # and now
```

Listed addresses are dropped entirely while VortexWall enforces. To keep a bad
list from doing harm:

- Your allowlist and anyone who logged in over SSH in the last 30 days win over
  a list.
- Private addresses and absurdly large ranges on a list are ignored.
- A web list must be `https://`, and isn't used once it is 7 days old.
- A file must belong to root and be writable only by root.
- An empty or broken download doesn't replace a good one.

Only use lists you trust: whoever runs one decides who can't reach you. Keep
files in `/etc/vortexwall`, because the service can't read home directories.

## 🔔 Ban notifications

ntfy, email, Discord, Slack, Telegram, Gotify, or any webhook. Off until you
set it up:

```bash
sudo install -m 600 notify.example.toml /etc/vortexwall/notify.toml
sudo nano /etc/vortexwall/notify.toml      # keep the ones you want
sudo vortexwall --test-notify
sudo systemctl enable --now vortexwall-notify.service
```

Bans within 30 seconds of each other arrive as one message. A message names
your machine, the addresses, how long they are banned and which log caught
them, never the log lines. Logs with `alert_only` send a message without a ban.
A webhook gets those under `alerts`, apart from `bans`. If a place can't be reached, VortexWall tries for
about 3 minutes and then drops that message; `--bans` always has the full list.

The part that controls your firewall still has no internet access: a separate
service sends the messages, and it can't touch the firewall or read your logs.
Use `https://` unless the server is on your own network. Needs `curl`.

## 🖥 Terminal interface

```bash
sudo vortexwall --tui
```

| Screen | What it shows |
|---|---|
| **Live** | Who is failing to log in right now and how close each address is to a ban, the last 24 hours, and the log |
| **Bans** | Every ban, its time left, which log caught it and the lines behind it. `u` lifts one, `b` makes it last for good |
| **Replay** | Your past logs run through other settings: how many addresses they would ban, and whether that includes one you log in from. Changes nothing |
| **Health** | Whether the service, config, firewall table and blocklists are in order |
| **Filters** | Every filter, which ones you use, and the lines to add for the others |

`p` pauses, `?` lists the keys. Without root you get Live, Replay, Filters and part of
Health, as far as your user may read the logs. Set `CYBERGRID_THEME` to use a
[Cybercore theme](https://cybercoretech.github.io/cybercore/).

Replay reads up to 30 days of the systemd journal. Log files are included when
their lines carry a time in nginx's or Vaultwarden's format, and only the
current file is read, not the rotated ones. An address that was banned at the
time stopped leaving lines, so stricter or looser settings are an estimate.

**Pausing** lets everyone past VortexWall, including banned and listed
addresses, for a set time. `ufw` and your other rules still apply. Bans keep
running down during a pause, and those with time left apply again after it. A
reboot ends a pause too.

```bash
sudo vortexwall --pause 15     # minutes
sudo vortexwall --resume       # end it sooner
```

## ▶️ Running

```bash
cargo build --release
vortexwall --dry-run              # detect + log only, no root needed, no nftables writes
vortexwall                        # real enforcement — needs CAP_NET_ADMIN (or root)
```

### CLI reference

| Flag | What it does |
|---|---|
| `--dry-run` | Run the daemon, log what *would* be banned, never touch nftables |
| `--setup` | Create the nftables table/set/chain and exit (idempotent) |
| `--test-ban <ip>` | Ban one IP immediately, bypassing log detection — refuses loopback/private ranges. For testing the mechanism against a safe address (RFC 5737 documentation ranges: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) |
| `--tui` | Open the terminal interface |
| `--pause <minutes>` | Let everyone in for 1 to 1440 minutes (needs root) |
| `--resume` | End a pause now |
| `--bans` | List currently-banned IPs (needs root) |
| `--unban <ip>` | Lift the ban covering this address immediately |
| `--why <ip>` | Show the log lines behind an address's latest ban (needs root) |
| `--block <ip or range>` | Block it for good. `--note "why"` to remember the reason |
| `--unblock <ip or range>` | Let it back in |
| `--health` | Whether everything is in order. Fails if something isn't, so a monitor can run it |
| `--json` | Answer in JSON, with `--bans`, `--why`, `--check` or `--health` |
| `--check` | Check the config and every filter in it, and exit |
| `--import-fail2ban [dir]` | Print a config made from fail2ban's settings, and say what couldn't be carried over |
| `--update-blocklists` | Download the chosen blocklists and exit (the timer does this) |
| `--update-names` | Look up the names in `allowlist_names` and exit (the timer does this) |
| `--test-notify` | Send a test message to every place in `notify.toml` (needs root) |
| `--teardown` | **Remove the entire table** — every rule, every ban, gone |
| `--admin --start/--stop/--restart/--status` | Wraps `systemctl` for whichever mode is in use, dry-run or enforcing |

### For scripts and dashboards

```bash
vortexwall --bans --json | jq -r '.bans[].net'        # needs root
vortexwall --health --json | jq '.checks[] | select(.status == "problem")'
```

| With `--json` | What you get |
|---|---|
| `--bans` | `bans`, each with `net`, `until`, `banned_at`, `times` and `source`; `blocked`, each with `net` and `note`; `paused_until` |
| `--why <ip>` | `ban` with the log lines in `evidence`, and `active` if it still runs; `by_hand`; `lists`; `allowlisted` |
| `--health` | `mode` (`enforcing`, `dry-run` or `stopped`), the number of `bans` and `blocked`, `paused_until`, and `checks` with a `status` of `ok`, `problem` or `unknown` |
| `--check` | `watch` with the limits for each log and `alert_only`, `blocklists`, `allowlist_names` with their `addresses`, `blocked` |

Every answer is one line with `version` and `ok`. If something went wrong, `ok`
is `false`, the command fails, and `error` says why. Times are seconds since
1970. Fields may be added, but the ones here keep their meaning as long as
`version` is 1. `evidence` has text that attackers wrote: escape it before you
put it on a web page.

### Guided setup

```bash
sudo vortexwall --guided-setup
```

1. **Finds** SSH, the programs above with a service or a log in the usual place,
   and containers that log to the journal.
2. **Warns** if a log shows your proxy or Cloudflare instead of your visitors,
   and leaves it out unless you insist. `vortexwall --check` warns about this too.
3. **Asks** what to watch, how strict to be, which addresses to never ban, and
   whether you want blocklists. Enter takes the careful answer.
4. **Shows** the config before it saves it. An older one is kept as
   `config.toml.old1`.
5. **Gives the service the group** that may read the logs, such as `adm`, and
   starts it without banning anyone.

If fail2ban is installed, it offers to take over its settings instead. With
`--config my.toml` it only writes that file, and doesn't need root.

### As a service

```bash
vortexwall --admin --status
journalctl -u vortexwall -u vortexwall-enforce -f
```

The `.deb` and the `.rpm` have already done this. By hand, install root-owned
files. The service holds `CAP_NET_ADMIN`, so its binary must not be writable by
your user:

```bash
sudo install -m 755 target/release/vortexwall /usr/local/bin/vortexwall
sudo install -m 755 scripts/vortexwall-toggle /usr/local/sbin/vortexwall-toggle
sudo install -m 644 systemd/*.service systemd/*.timer /etc/systemd/system/
sudo install -D -m 644 config.example.toml /etc/vortexwall/config.toml
sudo systemctl daemon-reload
sudo systemctl enable --now vortexwall.service      # dry-run, starts at boot
```

The service runs as a throwaway system user and can't read home folders.
**Upgrading from 0.1.0:** move your `~/.config/vortexwall/config.toml` to
`/etc/vortexwall/config.toml`, owned by root, or your settings and allowlist
won't be used.

Ships **starting in `--dry-run`**: watch it against real traffic for a
while before enabling real bans. Then try it:

```bash
sudo vortexwall-toggle try      # real bans for 10 minutes, then back to dry-run
# open a new SSH session; if you got in:
sudo vortexwall-toggle keep
```

Do nothing and it goes back to dry-run with every ban lifted. Or switch directly:

```bash
sudo vortexwall-toggle on       # stop dry-run, start vortexwall-enforce.service (real bans)
sudo vortexwall-toggle off      # back to dry-run, lifting every ban
sudo vortexwall-toggle status
```

The toggle keeps exactly one of the two units enabled, and they conflict
with each other, so the two never run at once and **the choice survives
reboots**: you come back up in whichever mode you last chose. Only the
toggle enables `vortexwall-enforce.service`; installing it changes nothing.

`systemd/vortexwall-toggle.sudoers.example` is an **optional** passwordless
rule for automated triggers (e.g. a laptop hook that enforces on untrusted
Wi-Fi). Manual use doesn't need it.

## 🛑 How to fully kill this

With a package: `sudo apt remove vortexwall` or `sudo dnf remove vortexwall`,
or on Arch `yay -R vortexwall-bin`.
Installed by hand, this removes the service and everything it put in the
firewall:

```bash
sudo systemctl disable --now vortexwall vortexwall-enforce vortexwall-notify vortexwall-blocklists.timer vortexwall-names.timer
sudo vortexwall --teardown          # removes every rule + ban immediately
sudo rm /etc/systemd/system/vortexwall.service /etc/systemd/system/vortexwall-enforce.service /etc/systemd/system/vortexwall-notify.service /etc/systemd/system/vortexwall-blocklists.service /etc/systemd/system/vortexwall-blocklists.timer /etc/systemd/system/vortexwall-names.service /etc/systemd/system/vortexwall-names.timer /usr/local/sbin/vortexwall-toggle
sudo systemctl daemon-reload
```

Stop the service first: while it is enforcing, it rebuilds a missing table
within a minute. After those two commands nothing is left in nftables; the
rest fully removes the service. No manual nftables cleanup needed
either way — it's all in the one table `--teardown` deletes.

## 🗺 Roadmap / known limitations

- [x] sshd log watching, sliding-window bans, nftables blackhole with auto-expiry
- [x] Hardcoded loopback/private-range protection (not configurable, by design)
- [x] `--dry-run` for zero-risk validation
- [x] CIDR ranges in `allowlist`, and names for addresses that change
- [x] Longer bans for repeat offenders, lockout guard, trial mode, signed releases
- [x] More services than `sshd`, your own filters, blocklists
- [x] Terminal interface, replay, pause
- [x] Persistent ban history across restarts (in-progress failure counts are still forgotten)
- [x] Restore active bans after a reboot
- [x] Ban notifications
- [x] Import of fail2ban's settings
- [x] Port scans
- [x] Guided setup
- [x] Packages for Debian, Ubuntu, Fedora, RHEL and Arch (AUR)

## 📄 License

MIT
