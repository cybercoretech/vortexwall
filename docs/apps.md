# Setting up each app

Every app below was set up and attacked with wrong passwords, and its real log
lines are the examples built into its filter. Add the block to
`/etc/vortexwall/config.toml`, run `vortexwall --check`, then
`sudo systemctl restart vortexwall-enforce`. Paths are examples; use yours.

## First: which address ends up in the log?

Most of these apps run behind a proxy (Caddy, nginx, Traefik) and learn the
visitor's address from a header the proxy adds. Two things must be right, or
VortexWall bans the wrong address:

1. **The app believes your proxy.** Otherwise it logs the proxy's address.
   Put the proxy in `allowlist` too.
2. **The app believes nobody else.** Otherwise a visitor sends the header
   themselves and gets anyone banned. Make sure the app can only be reached
   through the proxy: publish its port as `127.0.0.1:3000:3000`, not
   `3000:3000`.

To check, log in with a wrong password from your phone with Wi-Fi off. The log
must show the address your phone has on the internet.

| App | Setting for 1 | Believes strangers unless you change it |
|---|---|---|
| Authelia | none needed | Yes, so never publish its port |
| authentik | `AUTHENTIK_LISTEN__TRUSTED_PROXY_CIDRS` | From private networks |
| Forgejo | `REVERSE_PROXY_TRUSTED_PROXIES` | Yes, in its container image |
| Gitea | `REVERSE_PROXY_TRUSTED_PROXIES` | No |
| GitLab | `gitlab_rails['trusted_proxies']` | No |
| Grafana | none needed | Yes, so never publish its port |
| Home Assistant | `use_x_forwarded_for`, `trusted_proxies` | No |
| Immich | `IMMICH_TRUSTED_PROXIES` | From private networks |
| Jellyfin | Dashboard → Networking → Known proxies | No |
| Keycloak | `KC_PROXY_HEADERS`, `KC_PROXY_TRUSTED_ADDRESSES` | No, until you set the first one. Then set both |
| Nextcloud | `trusted_proxies` | No |
| Nginx Proxy Manager | none needed, it is the proxy | From private networks and some clouds, see [below](#nginx-proxy-manager) |
| Proxmox VE | none needed if you open it directly | No |
| Roundcube | In the web server: `mod_remoteip` or `real_ip_header` | No |
| Vaultwarden | `IP_HEADER` | Yes, so never publish its port |

## Apps that only log to their container

Some apps write no log file. Let Docker send the output to the system journal,
in `compose.yml`:

```yaml
services:
  immich-server:
    container_name: immich_server
    logging:
      driver: journald
```

Then watch the container by its name:

```toml
[[watch]]
container = "immich_server"
filter = "immich"
```

This works with Docker, and with Podman run by root. Only entries written by
root count, so other users on the machine can't fake them. Containers of an
ordinary user can't be watched for the same reason. A line too long for one
journal entry is skipped.

## Asterisk

In `/etc/asterisk/logger.conf`, under `[logfiles]`, then
`asterisk -rx 'logger reload'`:

```ini
syslog.local0 => security
```

```toml
[[watch]]
service = "asterisk"
filter = "asterisk"
```

Counts failed logins of phones (PJSIP) and of the manager interface. A phone
with an account that doesn't exist counts twice per try. Only works with the
service, not with a log file or a container. The old `chan_sip` isn't
supported.

## Authelia

```toml
[[watch]]
container = "authelia"     # or file = "...", if you set log.file_path
filter = "authelia"
```

Failed passwords and second factors, in text and JSON.

## authentik

```toml
[[watch]]
container = "authentik-server-1"
filter = "authentik"
```

The server container, not the worker.

## Dropbear

```toml
[[watch]]
service = "dropbear"
filter = "dropbear"
```

Older versions don't give the address of someone who tries a user that doesn't
exist. VortexWall then counts connections that end without a login, also those
of a monitoring check. Put its address in `allowlist`.

## Exim

```toml
[[watch]]
file = "/var/log/exim4/mainlog"        # Fedora: /var/log/exim/main.log
filter = "exim"
```

Made for Exim's normal log lines. `incoming_port` in `log_selector` is fine;
other additions before the address, like `pid`, aren't.

## Forgejo and Gitea

VortexWall reads the access log, which has one fixed format. Turn it on in
`app.ini`.

```ini
[log]
# Gitea
logger.access.MODE = file
# Forgejo
ENABLE_ACCESS_LOG = true
LOGGER_ACCESS_MODE = file

[security]
REVERSE_PROXY_TRUSTED_PROXIES = 127.0.0.1/32   # your proxy
```

```toml
[[watch]]
file = "/srv/gitea/gitea/log/access.log"
filter = "gitea"           # or "forgejo"
```

Counts failed logins on the web page. Failed logins of `git` over HTTPS and
SSH are not in there; for SSH through the system's own server, watch `sshd`.

## GitLab

```toml
[[watch]]
file = "/var/log/gitlab/gitlab-rails/application_json.log"
filter = "gitlab"
```

Counts failed logins on the web page. Failed logins of `git` over HTTPS and of
the API aren't in this log; GitLab's own rate limits cover those.

## Grafana

```toml
[[watch]]
file = "/var/log/grafana/grafana.log"     # or container = "grafana"
filter = "grafana"
```

Text and JSON.

## HAProxy

Needs `option httplog`.

```toml
[[watch]]
service = "haproxy"            # or file = "/var/log/haproxy.log", or container
filter = "haproxy"
threshold = 15
```

Counts passwords that HAProxy asks for itself, with `http-request auth`. Logins
that an app behind it refuses aren't counted: watch the app itself. The log
doesn't say whether a password was sent, so the first visit, before the
browser asks for one, counts as well. That's why the threshold is higher here.

## Home Assistant

```toml
[[watch]]
file = "/srv/homeassistant/home-assistant.log"
filter = "home-assistant"
```

## Immich

```toml
[[watch]]
container = "immich_server"
filter = "immich"
```

Both settings of `IMMICH_LOG_FORMAT` work.

## Jellyfin

VortexWall reads Jellyfin's log as JSON, which keeps what a visitor types
apart from what Jellyfin says. Create `logging.json` in its config folder, next to `logging.default.json`, and
restart it. This adds a second log and leaves the normal one as it is:

```json
{"Serilog":{"WriteTo":{"VortexWall":{"Name":"File","Args":{"path":"%JELLYFIN_LOG_DIR%//vortexwall.json","formatter":"Serilog.Formatting.Json.JsonFormatter, Serilog"}}}}}
```

```toml
[[watch]]
file = "/srv/jellyfin/config/log/vortexwall.json"
filter = "jellyfin"
```

## Keycloak

```toml
[[watch]]
container = "keycloak"            # or service = "keycloak"
filter = "keycloak"
```

Both settings of `KC_LOG_CONSOLE_OUTPUT` work, as long as the format of the
lines is the normal one.

## MariaDB

Don't open a database to the internet if you can avoid it. If you must:
VortexWall reads MariaDB's audit plugin, which comes with MariaDB. Put this in
a file in its config folder, such as
`/etc/mysql/mariadb.conf.d/99-audit.cnf`, and restart MariaDB:

```ini
[mysqld]
plugin_load_add = server_audit
server_audit_logging = ON
server_audit_events = CONNECT
server_audit_output_type = syslog
skip_name_resolve = ON
```

```toml
[[watch]]
service = "mariadb"
filter = "mariadb"
```

`skip_name_resolve` makes MariaDB log addresses instead of names. Users that
are limited to a host name can't connect over the network then: give them an
address first. Only works with the service, not with a log file or a container.
MySQL isn't supported.

## Nextcloud

```toml
[[watch]]
file = "/srv/nextcloud/data/nextcloud.log"
filter = "nextcloud"
```

`loglevel` must be 2 (the default) or lower.

## Nginx Proxy Manager

Every proxy host has a log of its own. The number is in the file name, in the
order you created them:

```toml
[[watch]]
file = "/srv/npm/data/logs/proxy-host-1_access.log"
filter = "nginx-proxy-manager"
threshold = 15
```

Nginx Proxy Manager takes the address from an `X-Real-IP` header if the
request comes from a private network or from Cloudflare or CloudFront. Without
another proxy in front of it, turn that off: put this line in
`data/nginx/custom/server_proxy.conf`, then restart it.

```nginx
set_real_ip_from 127.0.0.1;
```

With another proxy in front, name that one there instead, and make sure
visitors can't get past it.

This counts wrong passwords for an access list. The log doesn't say whether a
password was sent, so the first visit, before the browser asks for one, counts
as well. That's why the threshold is higher here.

Logins that an app behind it refuses aren't counted: watch the app itself. For
bots looking for holes, add the same file again with `filter = "web-scanner"`.
Failed logins to Nginx Proxy Manager's own page aren't in any log with an
address, so don't open port 81 to the internet.

## PostgreSQL

Don't open a database to the internet if you can avoid it. If you must, put the
address in the log, in `postgresql.conf`:

```ini
log_line_prefix = '%m [%p] %h '
```

```toml
[[watch]]
file = "/var/log/postgresql/postgresql-17-main.log"     # or a container
filter = "postgresql"
```

With PostgreSQL 15 or newer, `log_destination = 'jsonlog'` works as well,
without that prefix. Use it if the log isn't in English. Keep `log_hostname`
off.

Many programs try once with encryption and once without, so one wrong password
can count twice.

## ProFTPD

```toml
[[watch]]
file = "/var/log/proftpd/proftpd.log"  # without SystemLog: service = "proftpd"
filter = "proftpd"
```

## Proxmox VE

```toml
[[watch]]
service = "pvedaemon"
filter = "proxmox"
```

Covers the web interface and logins through the API. Use the service as shown,
not a log file. Failed API tokens aren't logged with an address.

## Roundcube

Turn the login log on in `config/config.inc.php`:

```php
$config['log_logins'] = true;
$config['log_driver'] = 'file';
```

```toml
[[watch]]
file = "/var/log/roundcube/userlogins.log"   # or logs/ in Roundcube's folder
filter = "roundcube"
```

The container image logs to its output instead, which VortexWall doesn't read.
Set the two lines above there as well, and keep its `logs` folder on the host.

Leave `log_session_id` as it is, VortexWall needs it. Logins that fail because the mail server is down don't count.

If Dovecot runs on the same computer, its failed logins from Roundcube come
from the computer itself and are never banned. That's why this log is needed.

## vsftpd

```toml
[[watch]]
file = "/var/log/vsftpd.log"           # with syslog_enable: service = "vsftpd"
filter = "vsftpd"
```

If `vsftpd.conf` says `xferlog_std_format=YES`, failed logins aren't logged.
Change it to `NO`.

## WordPress

WordPress doesn't log failed logins, so this reads the web server's access
log: a login page that answers 200 is a failed login, a redirect is a good one.
Apache, nginx, Caddy (JSON) and Traefik (JSON) work.

```toml
[[watch]]
file = "/var/log/apache2/access.log"
filter = "wordpress"
threshold = 10
```

Logins through `xmlrpc.php` can't be told apart. Turn that off if you don't
use it. Plugins that change the login page may need a filter of your own.

## Any website: bots looking for holes

The `web-scanner` filter catches bots that ask for `/.env`, `/wp-login.php` and
other things you don't have. See
[the README](../README.md#bots-probing-your-website).

Let your log say where a request came from, so that a page elsewhere can't get
your visitors banned with a hidden picture. Caddy does it on its own.

nginx, in the `http` block, and then use the format in `access_log`:

```nginx
log_format vortexwall '$remote_addr - $remote_user [$time_local] "$request" '
                      '$status $body_bytes_sent "$http_referer" "$http_user_agent" '
                      '"$http_sec_fetch_site"';
access_log /var/log/nginx/access.log vortexwall;
```

Apache:

```apache
LogFormat "%h %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-Agent}i\" \"%{Sec-Fetch-Site}i\"" vortexwall
CustomLog ${APACHE_LOG_DIR}/access.log vortexwall
```

Traefik:

```yaml
accessLog:
  format: json
  fields:
    headers:
      names:
        Sec-Fetch-Site: keep
        Referer: keep
```

The other filters for these servers read these formats too. Bots that pretend
to come from a page are missed. That is the price for never banning someone
who only opened one.

A site that answers every address with 200, as many single-page apps do, never
refuses anything, so there is nothing to catch there.

## Squid

```toml
[[watch]]
file = "/var/log/squid/access.log"
filter = "squid"
```

Squid's own log format, which is the default.

Privoxy has no logins, so there is nothing to watch. Just don't let it listen
on the internet.
