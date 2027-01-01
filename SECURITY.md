# Security Policy

## Threat model

What VortexWall's design actually defends against, and what it
doesn't — read this before ever turning off `--dry-run`.

### What's defended

- **No network access at all.** The daemon only reads local logs
  (`journalctl`, `tail`) and shells out to `nft`; its service can't open an
  internet connection. Separate services that can download blocklists and look
  up the names on your allowlist, but have no power over the firewall. Nothing
  is ever uploaded.
- **A name on the allowlist** is as safe as the account that controls it:
  whoever can change where it points decides who is never banned.
- **Forged log lines.** The log is still a way in: sshd writes the
  username and the disconnect message exactly as the client sent them, so
  anyone who can reach port 22 can put text in it. In 0.1.0 that text could
  name another address and get it banned. Since 0.1.1 every pattern must
  match the whole line and takes the address only from where sshd itself
  writes it, with tests for each known forgery. Upgrade if you run 0.1.0.
- **Filters that can be fooled.** Every other filter, built in or your own,
  is attacked with forged lines before it is used, and refused if one works.
  A line that can still be read two ways bans nobody. Filter files must be
  writable only by root, like the config.
- **Bad blocklists.** Private, local and very large ranges on a list are
  ignored, and the allowlist and recent logins win over every list. The lists
  are still other people's judgment, which is why they are off by default.
- **Loopback and private ranges can never be banned, regardless of
  config.** `detector::is_never_bannable` hardcodes this exclusion for
  every RFC1918/RFC4193 range and loopback — it isn't a config
  setting, so a typo'd or missing `allowlist` entry can't accidentally
  let you ban your own LAN (home, a neighbor's, a library — any
  network this box has ever been physically on).
- **`--dry-run` is real, not cosmetic.** In dry-run mode, `nft::setup`/
  `nft::ban` are never called — every would-be ban is logged
  (`[DRY-RUN] would ban ...`) with nothing touching the actual
  firewall state. The deployed unit starts in `--dry-run` by design;
  switching to real bans is a deliberate `vortexwall-toggle on`.
- **Locking yourself out.** Addresses with a recent login are spared,
  `vortexwall-toggle try` undoes itself, and `off` lifts every ban.
- **Old bans coming back.** After a reboot the unexpired bans are put back,
  but never one you lifted, nor an address that is private, on the allowlist,
  or has logged in recently. Commands run as root leave their notes for the
  service as new files only, so the service's own user can't trick them into
  writing anywhere else.
- **Notifications.** The daemon can't reach the internet. A separate service
  sends messages, and it can't touch the firewall, the logs or the ban
  history. Messages never contain log text. `notify.toml` is refused if others
  can read it, and its passwords never appear in the log or in the list of
  running programs.
- **Holes in reading the logs.** Strangers choose what is in a log, so a
  separate process reads it. It has no power over the firewall, and Linux's
  Landlock stops it from writing files, opening TCP connections and
  signalling the daemon. Older kernels enforce only
  part of that, or none; it always loses its privileges, and the log says
  how much is enforced. The daemon checks every report itself: the
  allowlist, private ranges, recent logins and the ban limit always apply. A
  hijacked reader could still report false failures or logins. The terminal
  interface reads logs in its own process, without this protection.
- **Lines made to slow it down or fill the memory.** Patterns are matched in
  time that grows evenly with the line (no ReDoS), and lines over 256 KB are
  skipped.
- **Floods.** The number of tracked addresses and of new bans per minute
  are both capped.
- **The ban history is private.** `/var/lib/vortexwall/state.json` holds log
  lines, and people do type passwords into username prompts, so only root
  can read it.
- **Settings come from a trusted place.** Real bans are refused if the
  config can be changed by anyone but root. The service reads
  `/etc/vortexwall/config.toml`, runs as a throwaway user and can't see
  home folders. The current directory is never searched for a config.
- **Config is validated before anything else happens.**
  `config::validate` rejects `threshold`/`window_secs`/`ban_secs` of
  `0` at startup — these would otherwise silently disable banning
  entirely with no error or warning, discovered only much later when
  an attack that should have triggered a ban simply never does.

### What's NOT defended (by design, or by necessity)

- **`config.toml`'s `watch`/`allowlist` are trusted input**, same as
  every other project in this workspace — the config is written by the
  same person who runs the daemon, not by an untrusted or remote
  party. Treat it like a shell script you'd run yourself.
- **A compromised `nft` binary, or a local attacker who already has
  `CAP_NET_ADMIN`-equivalent access.** This hardening pass narrows what
  a *compromised vortexwall process* could do to the rest of the
  system (no home access, no unnecessary
  kernel/module/cgroup access, no realtime scheduling) — it isn't
  protection for vortexwall against a host-level compromise that
  happens some other way. Same framing GhostPort's own `SECURITY.md`
  uses for the identical caveat.
- **The host it runs on.** Like every other daemon in this workspace,
  VortexWall assumes the machine it runs on isn't already compromised.
- **Someone attacking from an address you also log in from.** The lockout
  guard spares any address with a successful login in the last 30 days.
  Lower `trust_login_days`, or set it to 0, if you share an address with
  people you don't trust.
- **Programs that log carelessly.** If a program writes line breaks from a
  username into its log file unchanged, whole lines can be forged and no
  filter can tell. The built-in filters were chosen and tested with that in
  mind (nginx: the access log, never the error log). Vaultwarden must sit
  behind a proxy that sets `X-Real-IP`, or run with `IP_HEADER=none`.
- **Slow or widely spread attacks.** Fewer than `threshold` failures per
  window from each address stays under the limit. Use SSH keys and turn
  password logins off; VortexWall is an extra layer, not a replacement.

## Supported deployment model

A single box's own logs, actively administered by the person
running it — the same "a handful of things you personally administer"
model as the rest of this workspace. Not designed for multi-tenant use
or for watching a log source you don't control.

## Reporting a vulnerability

Use **[Report a vulnerability](https://github.com/cybercoretech/vortexwall/security/advisories/new)**
on GitHub, or email
**[security@cybercoretech.net](mailto:security@cybercoretech.net)**. Include:

- the affected file/commit and a minimal repro or PoC
- what you'd expect to happen instead
- how you'd rate the impact (your best guess is fine)

Expect an acknowledgement within a few days. Please don't include
exploit details in a public GitHub issue or PR until a fix has
shipped.

## Supported versions

Only the [latest release](https://github.com/cybercoretech/vortexwall/releases/latest)
is supported.
