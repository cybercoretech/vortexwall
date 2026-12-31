<p align="center">
  <img src="assets/vortexwall-brand/vortexwall-hero.svg" alt="VortexWall — bad behavior crosses the threshold, the network forgets the source" width="820">
</p>

[![CI](https://github.com/cybercoretech/vortexwall/actions/workflows/ci.yml/badge.svg)](https://github.com/cybercoretech/vortexwall/actions/workflows/ci.yml)
[![Release](https://github.com/cybercoretech/vortexwall/actions/workflows/release.yml/badge.svg)](https://github.com/cybercoretech/vortexwall/actions/workflows/release.yml)

`Rust` · `nftables` · `systemd`

**Active-blackholing firewall.** Tails auth logs, tracks per-IP failures in
a sliding window, and drops the offender at the network level — before
connection tracking even runs — once a threshold is crossed. Not a
replacement for a real firewall (`ufw` handles that baseline); this is the
"actively respond to bad behavior" layer on top of it.

## 📦 Install

```bash
curl -fsSL https://raw.githubusercontent.com/cybercoretech/vortexwall/main/install.sh | sh
```

Downloads the latest release for your platform (Linux, x86_64 or
aarch64), verifies its SHA-256 checksum, and installs `vortexwall`
to `~/.local/bin`. Or build from source with `cargo build --release`.

From 0.2.0 on, releases are signed. To check that a download was really built
by this repository's release workflow, with the [GitHub CLI](https://cli.github.com):

```bash
gh attestation verify vortexwall-x86_64-unknown-linux-gnu.tar.gz --repo cybercoretech/vortexwall
```

## 🚀 What it does

- Tails `journalctl -f -u <service>` for auth-failure patterns (v1: `sshd` only)
- Sliding-window per-IP failure tracking — N failed logins within a window. sshd logs several lines per bad login; it still counts once
- **Forgery-resistant parsing** — usernames and disconnect messages are text the attacker chose, so every log line is matched whole and only the address sshd wrote itself is used
- **Self-repairing** — if a firewall reload wipes the table, it is rebuilt within a minute with the remaining bans
- **Repeat offenders stay out longer** — 1 hour, then 4 hours, 1 day and 7 days, starting over after 30 quiet days
- **Lockout guard** — an address that logged in successfully in the last 30 days is not banned automatically
- **IPv6 attackers can't hop** — failures are counted and banned per /64 block, not per address
- **Tells you why** — `--why <ip>` shows the log lines behind a ban
- **Trial mode** — enforcement that switches itself off unless you confirm you can still get in
- Bans via a dedicated `inet vortexwall` nftables table — separate from `ufw`'s own tables, no conflict
- Bans **auto-expire** via nftables' native set timeouts — no cleanup thread, no orphaned rules if the daemon dies
- **Loopback and every private range (RFC1918 + link-local + IPv6 ULA + 100.64.0.0/10, which Tailscale uses) are hardcoded-unbannable**, regardless of config — can't be overridden, can't accidentally lock out a LAN you're on
- `--dry-run`: full detection pipeline, zero nftables writes, zero root required — the way to validate real-traffic behavior with no risk

## 🧩 Why a separate nftables table, not `ufw` rules

This box's `iptables` is actually the `nf_tables` kernel backend already
(`iptables v1.8.13 (nf_tables)`), so `ufw`'s rules and VortexWall's rules
both ultimately run through nftables — as two independent tables, evaluated
by hook priority. VortexWall's `prerouting` chain runs at priority `-300`
(the "raw" tier), ahead of `ufw`'s filter-tier rules — a banned IP is
dropped before it's even connection-tracked.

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
trust_login_days = 30          # lockout guard; 0 turns it off
ipv6_prefix = 64               # IPv6 block size that counts as one attacker
max_tracked = 10000            # most addresses remembered at once
max_bans_per_minute = 120      # brake on new bans

[[watch]]
service = "sshd"               # "ssh" on Debian and Ubuntu
```

Misspelled settings and bad addresses stop the service with an error. For real
bans the file must belong to root and be writable only by root.

**About the lockout guard:** an attacker who shares an address with someone who
logs in here (same office, same VPN) is spared too. Set `trust_login_days = 0`
if that matters more to you than locking yourself out.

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
| `--bans` | List currently-banned IPs (needs root) |
| `--unban <ip>` | Lift the ban covering this address immediately |
| `--why <ip>` | Show the log lines behind an address's latest ban (needs root) |
| `--teardown` | **Remove the entire table** — every rule, every ban, gone |
| `--admin --start/--stop/--restart/--status` | Wraps `systemctl` for whichever mode is in use, dry-run or enforcing |

### As a service

```bash
vortexwall --admin --status
journalctl -u vortexwall -u vortexwall-enforce -f
```

Install as root-owned files. The service holds `CAP_NET_ADMIN`, so its
binary must not be writable by your user:

```bash
sudo install -m 755 target/release/vortexwall /usr/local/bin/vortexwall
sudo install -m 755 scripts/vortexwall-toggle /usr/local/sbin/vortexwall-toggle
sudo install -m 644 systemd/vortexwall.service systemd/vortexwall-enforce.service /etc/systemd/system/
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

Since this is explicitly a learning project ahead of setting up `fail2ban`
for real:

```bash
sudo systemctl disable --now vortexwall vortexwall-enforce
sudo vortexwall --teardown          # removes every rule + ban immediately
sudo rm /etc/systemd/system/vortexwall.service /etc/systemd/system/vortexwall-enforce.service /usr/local/sbin/vortexwall-toggle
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
- [x] CIDR ranges in `allowlist`
- [x] Longer bans for repeat offenders, lockout guard, trial mode, signed releases
- [ ] Watch additional services beyond `sshd` (schema already supports it — `[[watch]]` is an array)
- [x] Persistent ban history across restarts (in-progress failure counts are still forgotten)
- [ ] Restore active bans after a reboot

## 📄 License

MIT
