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

## 🚀 What it does

- Tails `journalctl -f -u <service>` for auth-failure patterns (v1: `sshd` only)
- Sliding-window per-IP failure tracking — N failed logins within a window. sshd logs several lines per bad login; it still counts once
- **Forgery-resistant parsing** — usernames and disconnect messages are text the attacker chose, so every log line is matched whole and only the address sshd wrote itself is used
- **Self-repairing** — if a firewall reload wipes the table, it is rebuilt within a minute with the remaining bans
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
threshold = 5        # failures within window_secs before a ban
window_secs = 600    # sliding window
ban_secs = 3600      # ban duration — nftables auto-expires it
allowlist = []        # exact IPs to never ban (no CIDR yet), on top of the
                      # hardcoded loopback/private exclusion

[[watch]]
service = "sshd"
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
| `--bans` | List currently-banned IPs (needs root) |
| `--unban <ip>` | Remove one ban immediately |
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
while before enabling real bans. Then switch with the toggle:

```bash
sudo vortexwall-toggle on       # stop dry-run, start vortexwall-enforce.service (real bans)
sudo vortexwall-toggle off      # back to dry-run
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
- [ ] CIDR ranges in `allowlist` (currently exact IPs only)
- [ ] Watch additional services beyond `sshd` (schema already supports it — `[[watch]]` is an array)
- [ ] Persistent ban history across restarts (currently in-memory only — a restart forgets in-progress failure counts, though active *bans* survive since they live in nftables, not the daemon's memory)

## 📄 License

MIT
