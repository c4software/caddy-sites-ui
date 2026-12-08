# caddy-sites-ui

A small web UI for [Caddy](https://caddyserver.com) in the spirit of Nginx Proxy Manager, but
lighter: each site is a plain Caddyfile that stays readable and editable by hand, and the UI
watches the traffic live. Single Rust binary, page embedded in it (Alpine.js with Pinecone Router,
Tailwind and Leaflet, all served by the binary: no CDN; Tailwind is compiled when the image
is built, `scripts/css.sh` by hand). The interface is in French.

![Tour: dashboard, Ctrl+K, a site's page with its live requests, its feed and live map, then a site's form and its tabs](docs/tour.gif)

![Sites](docs/sites.png)

- **Sites**: list or grid, with a search box and filters, access, protections and 24 h traffic
  for each site. You can create, edit, enable/disable and delete sites, and open a site's requests in one click.
  Simple sites are edited with a form, with a live preview of the generated file. The form has tabs, only
  those the kind of site uses:
  - **Site**: domains; what the site does: forward to an application (target picked among the running
    containers when the Docker API is reachable), redirect to another address (path kept or not, 301 or
    302), or serve the files of a folder; description;
  - **Accès**: who may reach the site, login, Internet protection (rate and zone), HSTS;
  - **Chemins** (applications): specific paths, like Nginx Proxy Manager's custom locations. A path such
    as `/api` (it covers `/api` and `/api/…`, not `/apiv2`) is sent to another target, and/or has its own
    access (another access profile, the Internet, login, protection). Each path becomes a `handle` block
    with its own imports, longest first, the site's own access going in a last `handle`: for example
    `/mcp` reachable from the Internet while the rest of the site stays local;
  - **Options**: streaming, self-signed target, upload size.

  A refusal marks the tab of the field at fault and opens it on save; the warning about a site or a
  path reachable from the Internet without protection stays in view. On a phone the preview is a tab too.

  Other files are edited as text.
- **Safe changes**: every change is checked with `caddy validate`, then applied with
  `caddy reload`. When either fails, the files are put back as they were and the error is shown.
- **Target health**: every 30 s (and right after a change), a TCP connection to each target of the enabled
  sites, while a page is open or a monitoring tool reads `/api/status` (nothing runs when nobody looks); a target that does not answer shows red in the list and the sidebar, with the reason and since when,
  and a filter lists those sites. Loopback addresses, Unix sockets and placeholders are not checked (they are
  Caddy's, not this container's): the container must reach the targets, e.g. on Caddy's Docker network.
- **Certificates**: the certificates Caddy obtained (read from its data directory, mounted read-only),
  with the sites each one serves and the time left. A certificate whose renewal is late (less than a third of
  its validity left, when Caddy renews) shows amber, then red; domains without a certificate are listed.
- **History**: each file changed through the page keeps its last 50 versions (in
  `.caddy-sites-ui/history/` next to the Caddyfile), including changes found made by hand in between and
  deletions. Any version can be compared with the current file and restored, with the same checks; a site
  deleted while disabled comes back disabled.
- **Settings page**: everything specific to an installation is managed from the page:
  - which snippet the form imports for each option;
  - the access restrictions (allowed IP ranges);
  - the snippets themselves.
- **A page per site** (`/site/<name>`), reached from the list, the sidebar or **Ctrl+K** (⌘K), which jumps to
  any site or page by typing part of its address, name, description or target. It gathers every action
  (requests, live map, open, edit, history, enable, delete), the configuration (addresses, targets and their
  health, certificate, file and its text), the statistics, and its last requests live in a side panel
  that its requests icon opens and closes.
- **Live traffic**: the JSON access log is followed (rotated files are read at startup: Caddy's
  `access-<date>.log[.gz]` and logrotate's `access.log.1[.gz]`) and pushed to the
  page in real time over a single Server-Sent Events stream (`/api/events`), which also carries the site
  list when it changes and the traffic statistics every minute: the page does not poll. Views:
  - dashboard, the home page: requests, refused, server errors, response time and volume over a day or
    the days kept, with their trend and hourly bars; targets that do not answer, certificates, blocks,
    countries; sites by traffic;
  - request feed, filterable per site, live or over a period (1 h to the days kept, or dates typed)
    read from the log files, rotated ones included, with the same filters;
  - traffic, one page with three tabs: clients on the world map; live, the map and the feed together
    with arcs for the requests the filters keep; graph of clients → Caddy → sites;
  - a JSON status for monitoring tools, `/api/status` (see [Monitoring](#monitoring)): this tool sends
    no alerts itself;
  - blocked addresses: block one from the feed, the map or the statistics, for an hour to a month or
    without limit, with a reason; Caddy closes its connections on every site, and an expired block is
    taken out by itself;
  - statistics of a site (on its page) over a day or the history kept: requests per hour by response class, refused and
    server errors, response time percentiles, volume, most requested paths, clients and countries (enough to
    do without a separate log analyser such as GoAccess);
  - animated graph clients → Caddy → sites.
- **Login, if you want one**: OpenID Connect (code flow with PKCE, users or groups let in), or one user and
  password from the environment; or none, behind Caddy's own protection as before (see *Login*).
- **MCP server** for an agent: the state, sites, traffic, logs and certificates, and for a token with that right
  sites and blocks changed through the same checks (see *MCP server*).
- **Access tokens** made, changed and revoked on the settings page, one per tool or agent (see *Access tokens*).
- **Starts from nothing**: on an empty directory it writes a working `Caddyfile`, a
  `snippets.caddy` with a base snippet (JSON access log, headers) and a “private networks only”
  restriction.

| | |
|---|---|
| ![Editor](docs/editor.png) | ![Settings](docs/settings.png) |
| ![Feed](docs/feed.png) | ![Grid](docs/sites-grid.png) |
| ![Map](docs/map.png) | ![Graph](docs/graph.png) |
| ![Dashboard](docs/dashboard.png) | ![Site page](docs/site.png) |
| ![Live map](docs/live.png) | ![Certificates](docs/certs.png) |
| ![Ctrl+K](docs/palette.png) | |

## Deploy

### New installation

Create an empty directory, put this `docker-compose.yml` in it (also in
[`examples/`](examples/docker-compose.yml)), then run `docker compose up -d`:

```yaml
services:
  caddy:
    image: caddy:2-alpine
    restart: unless-stopped
    depends_on:
      caddy-ui:
        condition: service_healthy   # the Caddyfile exists once the UI is up
    ports:
      - "80:80"
      - "443:443"
      - "443:443/udp"
    volumes:
      - ./conf:/etc/caddy
      - ./config:/config         # admin socket, shared with the UI
      - ./data:/data             # certificates
      - ./logs:/var/log/caddy    # JSON access log

  caddy-ui:
    image: ghcr.io/c4software/caddy-sites-ui:latest
    restart: unless-stopped
    environment:
      CADDY_ADMIN: unix//config/admin.sock
      ACME_EMAIL: you@example.com      # written into the first Caddyfile
      BASE_DOMAIN: example.com         # suggested suffix for new sites
      UI_HOST: caddy.example.com       # optional: a site for this page, private networks only
      HOME_NAME: Home                  # map centre
      HOME_LAT: "48.8566"
      HOME_LON: "2.3522"
    ports:
      - "127.0.0.1:8080:8080"          # direct access, keep it local
    volumes:
      - ./conf:/etc/caddy
      - ./config:/config
      - ./logs:/logs:ro
      - ./data:/caddy-data:ro          # certificates (never the keys)
      - ./geo:/geo                     # DB-IP database, downloaded monthly
      - ./state:/state                 # session key, logouts (never shared with Caddy)
    healthcheck:
      test: ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/healthz"]
      interval: 10s
      start_period: 5s
```

On first start the UI writes:

```
conf/
├── Caddyfile              global options (admin socket, ACME e-mail), imports the rest
├── snippets.caddy         (base): JSON access log + headers; (local): private networks only
├── caddy-sites-ui.json    settings edited from the page
└── sites/
    └── caddy-ui.caddy     the page itself, when UI_HOST is set
```

Open `https://caddy.example.com` from your local network (or `http://127.0.0.1:8080` on the
server), then create sites with **Nouveau site**. Each one becomes `conf/sites/<name>.caddy`.

The page has no login of its own. Keep it on a private network, or put a login in front of it.
To do that, add a snippet with `forward_auth` or `basic_auth` in **Réglages**, choose it as the
login brick, then turn on “Connexion obligatoire” for the UI site.

### Existing Caddy

The UI expects one file per site, imported by the Caddyfile:

```caddyfile
import snippets.caddy      # optional, any *.caddy next to the Caddyfile is read
import sites/*.caddy
```

Then:

1. Mount the Caddyfile directory read-write, and the access log directory read-only.
2. Give the UI access to Caddy's admin endpoint (a shared unix socket, or `localhost:2019` in the same network namespace).
3. Have your sites log in JSON (`log { output file … ; format json }`), usually from a shared snippet.
4. Optionally, mount Caddy's data directory read-only at `/caddy-data` for the certificates view.
   Blocking addresses needs the block snippet imported by your base snippets and `order abort first` in
   the global options (otherwise Caddy aborts after redirections and `forward_auth`): the **Blocages**
   page does both in one checked change. New installations have them already.
   For container suggestions in the form, give read access to the Docker API: preferably a socket proxy
   that only allows listing containers (`DOCKER_HOST=tcp://docker-proxy:2375`, e.g. `CONTAINERS=1` with
   tecnativa/docker-socket-proxy), or the socket itself mounted read-only (`/var/run/docker.sock:ro`,
   which still gives full control of Docker to whoever controls this container).
5. In **Réglages**, pick which of your snippets the form uses. A site file is shown with the form when it only holds what the form writes: the chosen snippets, `request_body`, and a single `reverse_proxy`, `redir`, or `root` + `file_server`. Other files open in the text editor.

The UI runs `caddy validate` with its own Caddy binary. If you use plugins (DNS providers,
CrowdSec, rate limiting…), build the image on a Caddy image with the same modules:

```sh
docker build --build-arg CADDY_IMAGE=your/caddy-with-plugins:latest -t caddy-sites-ui .
```

Also give the UI the same environment as Caddy, for placeholders such as `{$DNS_API_TOKEN}`.

## Settings page

In tabs: the form's bricks (below), access restrictions, snippets, MCP server, access tokens,
monitoring and history.

| Brick | Imported | Typical content |
|---|---|---|
| Base with HSTS | by every site, when HSTS is on | log, headers, HSTS, TLS options |
| Base | by every site; when there is no HSTS base, HSTS is a `header` line | log, headers |
| Login | when “Connexion obligatoire” is on | `forward_auth` (Authelia, Authentik, oauth2-proxy…), `basic_auth` |
| Internet protection | `import <name> <zone> <requests/min>` | CrowdSec, AppSec, `rate_limit` |
| Access restrictions | one per site, or none (“Internet”) | `@m not remote_ip <ranges>` + `abort @m` |

Every brick is optional: an empty one hides its option in the form. Access restrictions made of
an IP list are edited as ranges (`private_ranges`, CIDR, single addresses); other snippets are
edited as text. A snippet still used by a site cannot be removed.

The roles are saved in `caddy-sites-ui.json` next to the Caddyfile. The `SNIPPET_*` and
`ACCESS_SNIPPETS` variables only give the initial values when that file does not exist.

## Monitoring

caddy-sites-ui sends no alerts: when to warn, how often and where is the job of the monitoring tool you
already run. It gives that tool what it sees, at `GET /api/status`:

```json
{
  "ok": false,
  "ready": true,
  "health_checks": true,
  "targets_down": 1,
  "down": [{ "target": "https://192.0.2.10:5001", "sites": ["nas"], "since": 1765100000, "minutes": 12, "error": "pas de réponse" }],
  "errors_5min": 31,
  "errors": [{ "site": "cloud", "count": 31 }],
  "refused_5min": 240,
  "certs_expiring": 0,
  "certs": [],
  "ts": 1765100720
}
```

- `ok`: no target down and no certificate in use that expires within the warning delay or has expired;
- `down`: targets of enabled sites that do not answer the TCP check (none when `HEALTH_INTERVAL=0`). The checks
  go on for 15 minutes after a read; when the state is older than two intervals, the read checks first (a few
  seconds at most), so poll at least every 15 minutes, with a timeout of 10 s;
- `errors_5min`, `refused_5min`: server errors (5xx) and requests refused by Caddy over the last 5
  minutes, all hosts, from the access log; `errors` splits the 5xx by enabled site (`ready` is false while the history is still being read at startup);
- `certs`: certificates in use, `state` `expiring` or `expired`, `not_after` in seconds.

Without a login of its own (see *Login*), poll it from inside (the Docker network, or a port published on
`127.0.0.1`), not through the public site. With one, send `Authorization: Bearer <token>` with a token from
the settings page (*Jetons*, right *Supervision* is enough; see *Access tokens*).

Home Assistant, with a REST sensor (`configuration.yaml`, or a package):

```yaml
rest:
  - resource: http://127.0.0.1:8089/api/status
    scan_interval: 60
    sensor:
      - name: Caddy cibles injoignables
        value_template: "{{ value_json.targets_down }}"
        json_attributes: [down]
      - name: Caddy erreurs serveur 5 min
        value_template: "{{ value_json.errors_5min }}"
        json_attributes: [errors]
      - name: Caddy requêtes refusées 5 min
        value_template: "{{ value_json.refused_5min }}"
      - name: Caddy certificats à renouveler
        value_template: "{{ value_json.certs_expiring }}"
        json_attributes: [certs]
```

then an automation on these sensors (above 0 for a few minutes, above a threshold…) sends the
notification. Uptime Kuma (*HTTP(s) - Json Query*, `ok`) or Gatus (`[BODY].ok == true`) work the same way.

Up to 0.3.0 the tool sent alerts itself (`ALERT_TELEGRAM_*`, `ALERT_WEBHOOK_URL`, `ALERTS`): these
variables are now ignored, with a line in the log at startup.

## Login

Three ways, chosen by the environment:

- **None** (the default): the page has no login of its own; protect it in front of it, with Caddy
  (`forward_auth` to an SSO, or an access list of private networks), as the first Caddyfile does.
- **OpenID Connect**: set `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` and `PUBLIC_URL` (the address
  of the page as the browser sees it); register `<PUBLIC_URL>/auth/callback` as the redirect URI at the provider.
  The code flow with PKCE is used; the ID token is read from the provider's token endpoint over TLS, and its
  issuer, audience, expiry and nonce are checked. `OIDC_ALLOWED_USERS` and `OIDC_ALLOWED_GROUPS` (the
  `OIDC_GROUPS_CLAIM` claim, `groups` by default; add the scope that gives it to `OIDC_SCOPES`) say who gets in;
  one of them is required, unless `OIDC_ALLOW_ANY=on` lets in everyone the provider knows. A user entry is
  `sub:<subject>` (exact), `email:<address>` or a bare address (an e-mail the provider says it verified), or
  `username:<name>` (`preferred_username`: only where users cannot change it themselves). The groups claim is
  read flat (Keycloak: a *Group Membership* mapper, its names start with `/`). *Déconnexion* ends the session of this page only, not the one at the provider: the next login
  may go through without a password.
- **One user and password**, when OIDC is not set: `AUTH_USER` and `AUTH_PASSWORD_HASH`, an Argon2 hash made with
  `docker run --rm -i ghcr.io/c4software/caddy-sites-ui caddy-sites-ui hash-password` (type the password, then
  Enter). `AUTH_PASSWORD` takes the password in clear instead. After 10 failures in a minute from one address,
  its logins are refused for a while (from a proxy of `TRUSTED_PROXIES`, private networks by default, the
  address is the last one of `X-Forwarded-For`), and after 100 in a minute from all, every login.

A login gives a session cookie (`HttpOnly`, `SameSite=Lax`, `Secure`, `__Host-` prefix) signed by the server,
valid `SESSION_HOURS`. Its key is `SESSION_SECRET` (32 characters at least), or a key written at the first start
in `session.key` of `STATE_DIR` (`/state` in the image: give it a volume of its own, never one Caddy reads);
deleting it ends every session. A session also ends at a logout (kept in `logouts.json` of `STATE_DIR` until its
end), and when the login settings change
(user, password, provider, who gets in). The live stream of a page ends with its session. Without a session,
the pages lead to the login and the API answers 401. Open without one: the login, the page's own files (code,
no data), `/healthz` for the container's healthcheck, `/mcp` and `/api/status` with an access token. Each change is logged with its author (`change: PUT /api/sites/app by alice: 200`).

In every mode, the page answers only to the names it knows: an IP address, `localhost`, a name without a dot
(a container), `PUBLIC_URL`, `UI_HOST`, `ALLOWED_HOSTS` and the sites' own hosts; any other `Host` gets 421. A web
page cannot then reach it through a name of its own pointed here (DNS rebinding). Site text typed in the editor
may import snippets only, not files, and may not use `{file.…}`. Whatever its form, the text is read
(imports, snippets, `{$VAR}`) by `caddy adapt` as the `nobody` user, which cannot read the session key or this
program's environment; Caddy then checks and loads that JSON. The configuration files and the folders they
import must be readable by all (the default): a glob in a folder `nobody` cannot open imports nothing.

## Access tokens

What calls the page without a session uses a bearer token (`Authorization: Bearer <token>`): a supervision tool on
`/api/status`, an agent on `/mcp`. The settings page (tab *Jetons*) makes them, one per tool or agent, each with
a name and its rights:

| Rights | Opens |
|---|---|
| `status` (*Supervision*) | `/api/status` only |
| `read` (*Agent MCP · lecture*) | `/mcp` with the reading tools, and `/api/status` |
| `write` (*Agent MCP · modification*) | also the tools that change sites (form's fields) and blocks |
| `raw` (*Agent MCP · texte Caddyfile*) | also a site's Caddyfile text: as much power as the admin |

Tokens are kept in `tokens.json` of `STATE_DIR` (0600, beside the session key, which gives as much) and compared
by their SHA-256; the page shows one again on demand, with the `claude mcp add` or `curl` command. The list shows
when each was made and last used (since the start); rights change and a token is revoked from there, at once. `MCP_TOKEN` (with `MCP_WRITE`) and `STATUS_TOKEN` from the environment work as well
and are listed with them; the page can turn them off. A file that cannot be read refuses every token until the
page makes a new one. An MCP tool cannot see or change the tokens. The single MCP token of 0.7.0 to 0.7.3
(`mcp.json`) is taken into the list at the first start (its digest only: it cannot be shown).

## MCP server

An agent (Claude, or any MCP client) reaches the server at `<address>/mcp` (Streamable HTTP, JSON answers) with an
access token that opens it (see *Access tokens*). Without a token, or with another, the answer is 401; when no
token opens it, `/mcp` does not exist.

Read tools: `status`, `overview`, `list_sites`, `get_site` (with its Caddyfile text), `site_stats`,
`recent_requests`, `search_logs`, `list_certificates`, `list_blocks`, `history`. With the `write` right, also:
`create_site`, `update_site`, `set_site_enabled`, `delete_site`, `block_ip`, `unblock_ip`; sites are given with the
form's fields (`spec`), and with `raw` also as Caddyfile text. Each tool is a request to the API, with
its checks: a site Caddy refuses is put back and the tool says why. Changes are logged with `mcp:<token name>` as their author.

The settings page (tab *MCP*) shows whether the server is on and through which tokens, the tools each right
opens, and a journal of the tools called: when, with which token, the arguments (long text by its size only),
the result and the time taken. The last 1000 calls are kept in `mcp-log.jsonl` of `STATE_DIR`.

Traffic is written by anyone on the Internet: a path or a user agent can hold text meant for the agent (prompt
injection). The tools hand it under `untrusted_request_data` and tell the agent not to act on it, which lowers
the risk but does not remove it. Give `write` only to an agent whose changes are reviewed, and never give
`raw` to an agent that reads logs unattended.

For Claude Code:

```sh
claude mcp add --transport http caddy https://caddy-ui.example.com/mcp --header "Authorization: Bearer <token>"
```

## Environment

| Variable | Default | |
|---|---|---|
| `CONF_DIR` | `/etc/caddy` | Caddyfile directory (read-write) |
| `CADDYFILE` | `Caddyfile` | |
| `SITES_SUBDIR` | `sites` | site files `<name>.caddy`; disabled ones are `<name>.caddy.off` |
| `CADDY_BIN` | `caddy` | used for `validate` and `reload` |
| `CADDY_ADMIN` | `localhost:2019` | admin endpoint, e.g. `unix//config/admin.sock` |
| `LOG_DIR`, `LOG_FILE` | `/logs`, `access.log` | JSON access log, as seen by the UI |
| `BACKLOG_DAYS` | `7` | rotated logs read at startup |
| `GEO_DIR` | `/geo` | DB-IP City Lite database, refreshed monthly; `off` disables geolocation |
| `CADDY_DATA_DIR` | `/caddy-data` | Caddy's data directory, read-only: certificates (`.crt` files only) |
| `HEALTH_INTERVAL` | `30` | Seconds between two TCP checks of the targets (at least 5); `0` turns the checks off |
| `DOCKER_HOST` | `unix:///var/run/docker.sock` | Docker API for container suggestions (`unix://` or `tcp://`, one GET of the containers); off when unreachable |
| `BASE_DOMAIN` | `example.com` | suggested suffix for new sites |
| `HOME_NAME`, `HOME_LAT`, `HOME_LON` | `Caddy`, Paris | server position on the map |
| `LISTEN` | `0.0.0.0:8080` | |
| `BOOTSTRAP` | `on` | write a configuration when there is no Caddyfile; `off` to wait for one |
| `ACME_EMAIL` | | `email` global option of the first Caddyfile |
| `CADDY_LOG_PATH` | `/var/log/caddy/access.log` | access log path, as seen by Caddy (first `snippets.caddy`) |
| `UI_HOST`, `UI_UPSTREAM` | , `caddy-ui:8080` | site for the UI written at first start |
| `SNIPPET_TLS`, `SNIPPET_TLS_NO_HSTS`, `SNIPPET_SSO`, `SNIPPET_PUBLIC` | | initial brick names |
| `ACCESS_SNIPPETS` | | initial access restrictions, `snippet:Label,…` |
| `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | | OpenID Connect login (see *Login*) |
| `PUBLIC_URL` | | address of the page as the browser sees it, for the OIDC callback |
| `OIDC_SCOPES` | `openid profile email` | |
| `OIDC_ALLOWED_USERS`, `OIDC_ALLOWED_GROUPS` | | who gets in, comma-separated (`sub:`, `email:`, `username:`); one required |
| `OIDC_ALLOW_ANY` | `off` | with no list, let in everyone the provider knows |
| `OIDC_ENDPOINT_HOSTS` | | hosts of the token and userinfo endpoints when not the issuer's |
| `TRUSTED_PROXIES` | private networks | proxies whose `X-Forwarded-For` is believed (addresses, ranges, `none`) |
| `OIDC_GROUPS_CLAIM` | `groups` | claim holding the groups (ID token, else userinfo) |
| `OIDC_ALLOW_HTTP` | `off` | accept a provider in plain http (tests only) |
| `AUTH_USER`, `AUTH_PASSWORD_HASH`, `AUTH_PASSWORD` | | one user and its password, when OIDC is not set |
| `SESSION_SECRET` | | key of the session cookies; none: a key kept in `STATE_DIR` |
| `STATE_DIR` | `/state` (image), `CONF_DIR/.caddy-sites-ui` | session key and logouts; not a folder Caddy reads |
| `ALLOWED_HOSTS` | | other names the page answers to, comma-separated |
| `SESSION_HOURS` | `168` | how long a login lasts |
| `AUTH_INSECURE_COOKIES` | `off` | cookies without `Secure` (plain http, tests only) |
| `STATUS_TOKEN` | | a token that reads `/api/status` without a session (32 characters at least); tokens are better made on the settings page |
| `MCP_TOKEN` | | a token that opens `/mcp` (32 characters at least); tokens are better made on the settings page, which can turn this one off |
| `MCP_WRITE` | `off` | rights of `MCP_TOKEN`: `on` (form fields), `raw` (also Caddyfile text) |

Changes from the page require the header `x-requested-by: caddy-sites-ui`, which a cross-site form cannot send,
and the API refuses any request a browser marks as coming from another site (`Sec-Fetch-Site`). The page is
served with a Content-Security-Policy (its own files and the map tiles only; no `unsafe-eval`: Alpine runs in its CSP build),
`X-Frame-Options: DENY` and `nosniff`. A settings change and the snippet it touches are one change: both are
put back if Caddy refuses it. Files are written atomically and keep the owner of the directory they are in;
the container runs as root for that `chown` and to reach Caddy's admin socket. On `docker stop`, a change
being applied is finished first. The container's healthcheck reads `/healthz`.

## Build

```sh
cargo test
cargo run          # with CONF_DIR, LOG_DIR… pointing to a test directory
docker build -t caddy-sites-ui .
```

Layout:
- `src/`: `main.rs` starts the workers and the server; `app.rs` holds the shared state; `api/` the HTTP
  handlers (sites, settings, traffic, event stream); `web.rs` serves the page; `caddy.rs` applies changes
  (write, `caddy validate`, reload, put back on failure); `sites.rs`, `settings.rs` read and write
  Caddyfiles; `logs.rs`, `geo.rs` follow the access log and locate addresses.
- `static/`: the page, a single-page app with real paths (`/sites`, `/flux/<site>`, `/carte`…).
  `index.html` is the shell and its routes; `views/*.html` the views, `views/parts/` fragments included
  with `x-include`; `js/state/` one part of the page state per domain, `js/views/` the map and the graph
  (drawn outside Alpine), `js/lib/` shared helpers. Debug builds read `static/` from disk: reload the page
  after an edit.

CI (`.github/workflows/build.yml`) runs Clippy and the tests, then builds the image and publishes it to
`ghcr.io/c4software/caddy-sites-ui`. Tags:
- `latest` and a date for each build of `main`;
- the commit hash;
- `X.Y.Z` for each `vX.Y.Z` tag.

Pull requests build the image without publishing it. A daily check rebuilds when the Caddy base image
changes, and a weekly build picks up Alpine fixes.

IP geolocation by [DB-IP](https://db-ip.com) (CC BY 4.0). MIT licence.
