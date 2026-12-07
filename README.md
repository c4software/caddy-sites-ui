# caddy-sites-ui

A small web UI for [Caddy](https://caddyserver.com) in the spirit of Nginx Proxy Manager, but
lighter: each site is a plain Caddyfile that stays readable and editable by hand, and the UI
watches the traffic live. Single Rust binary, page embedded in it (Alpine.js with Pinecone Router,
Tailwind and Leaflet from CDNs). The interface is in French.

![Sites](docs/sites.png)

- **Sites**: list or grid, with a search box and filters, access, protections and 24 h traffic
  for each site. You can create, edit, enable/disable and delete sites, and open a site's requests in one click.
  Simple sites are edited with a form, with a live preview of the generated file. The form covers:
  - what the site does: forward to an application (target picked among the running containers when
    the Docker API is reachable), redirect to another address (path kept or not, 301 or 302), or serve
    the files of a folder;
  - domains and target;
  - who may reach the site;
  - login;
  - Internet protection;
  - HSTS;
  - streaming;
  - self-signed target;
  - upload size.

  Other files are edited as text.
- **Safe changes**: every change is checked with `caddy validate`, then applied with
  `caddy reload`. When either fails, the files are put back as they were and the error is shown.
- **Target health**: every 30 s (and right after a change), a TCP connection to each target of the enabled
  sites; a target that does not answer shows red in the list and the sidebar, with the reason and since when,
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
- **Live traffic**: the JSON access log is followed (rotated `.gz` files are read at startup) and pushed to the
  page in real time over a single Server-Sent Events stream (`/api/events`), which also carries the site
  list when it changes and the traffic statistics every minute: the page does not poll. Views:
  - dashboard, the home page: requests, refused, server errors, response time and volume over a day or
    the days kept, with their trend and hourly bars; targets that do not answer, certificates, blocks,
    countries; sites by traffic;
  - request feed, filterable per site, live or over a period (1 h to the days kept, or dates typed)
    read from the log files, rotated ones included, with the same filters;
  - traffic, one page with three tabs: clients on the world map; live, the map and the feed together
    with arcs for the requests the filters keep; graph of clients → Caddy → sites;
  - alerts to Telegram and/or a webhook (Home Assistant or any JSON receiver): a target that stops
    answering and when it answers again, a burst of server errors on a site, a burst of refused requests,
    a certificate close to expiry; thresholds on the settings page, with a test button;
  - blocked addresses: block one from the feed, the map or the statistics, for an hour to a month or
    without limit, with a reason; Caddy closes its connections on every site, and an expired block is
    taken out by itself;
  - statistics of a site over a day or the history kept: requests per hour by response class, refused and
    server errors, response time percentiles, volume, most requested paths, clients and countries (enough to
    do without a separate log analyser such as GoAccess);
  - animated graph clients → Caddy → sites.
- **Starts from nothing**: on an empty directory it writes a working `Caddyfile`, a
  `snippets.caddy` with a base snippet (JSON access log, headers) and a “private networks only”
  restriction.

| | |
|---|---|
| ![Editor](docs/editor.png) | ![Settings](docs/settings.png) |
| ![Feed](docs/feed.png) | ![Grid](docs/sites-grid.png) |
| ![Map](docs/map.png) | ![Graph](docs/graph.png) |
| ![Dashboard](docs/dashboard.png) | ![Statistics](docs/stats.png) |
| ![Live map](docs/live.png) | ![Certificates](docs/certs.png) |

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
    healthcheck:
      test: ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/api/info"]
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
| `ALERTS` | `on` | `off` turns the alerts off, whatever channel is set |
| `DOCKER_HOST` | `unix:///var/run/docker.sock` | Docker API for container suggestions (`unix://` or `tcp://`, one GET of the containers); off when unreachable |
| `ALERT_TELEGRAM_TOKEN`, `ALERT_TELEGRAM_CHAT` | — | Telegram bot token and chat id for alerts |
| `ALERT_WEBHOOK_URL` | — | Alerts as JSON `POST` (`title`, `kind`, `subject`, `message`, `ts`), e.g. a Home Assistant webhook (`https://ha.example.com/api/webhook/<id>`) |
| `BASE_DOMAIN` | `example.com` | suggested suffix for new sites |
| `HOME_NAME`, `HOME_LAT`, `HOME_LON` | `Caddy`, Paris | server position on the map |
| `LISTEN` | `0.0.0.0:8080` | |
| `BOOTSTRAP` | `on` | write a configuration when there is no Caddyfile; `off` to wait for one |
| `ACME_EMAIL` | | `email` global option of the first Caddyfile |
| `CADDY_LOG_PATH` | `/var/log/caddy/access.log` | access log path, as seen by Caddy (first `snippets.caddy`) |
| `UI_HOST`, `UI_UPSTREAM` | , `caddy-ui:8080` | site for the UI written at first start |
| `SNIPPET_TLS`, `SNIPPET_TLS_NO_HSTS`, `SNIPPET_SSO`, `SNIPPET_PUBLIC` | | initial brick names |
| `ACCESS_SNIPPETS` | | initial access restrictions, `snippet:Label,…` |

Changes from the page require the header `x-requested-by: caddy-sites-ui`, which a cross-site form cannot send.
Files are written atomically and keep the owner of the directory they are in.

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
