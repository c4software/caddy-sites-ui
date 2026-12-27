# caddy-sites-ui

A small web UI for [Caddy](https://caddyserver.com) in the spirit of Nginx Proxy Manager, but
lighter: each site is a plain Caddyfile that stays readable and editable by hand, and the UI
watches the traffic live. Single Rust binary, page embedded in it (Alpine.js with Pinecone Router,
Tailwind and Leaflet, all served by the binary: no CDN; Tailwind is compiled when the image
is built, `scripts/css.sh` by hand). The interface is in French.

One page drives one Caddy or several: the same image runs as an **agent** next to each Caddy (its files,
logs and certificates, no page) and as the **central** (the page, the login, the tokens, the MCP server),
which drives the agents. A single Caddy is one central and one agent; another server adds its Caddy and an
agent (see [Several servers](#several-servers)). Coming from 0.x: [Migrating to 1.0](#migrating-to-10).

![Tour: dashboard, Ctrl+K, a site's page with its live requests, its feed and live map, then a site's form and its tabs](docs/tour.gif)

![Sites](docs/sites.png)

- **Sites**: list or grid, with search, filters, access, protections and 24 h traffic. Simple sites are
  edited with a form and a live preview of the file, in tabs:
  - **Site**: domains; forward to an application (target picked among the running containers when the
    Docker API is reachable), redirect (path kept or not, 301 or 302), or serve a folder;
  - **Accès**: who may reach it, login, Internet protection (rate, zone, paths AppSec skips), HSTS;
  - **Chemins**: paths such as `/api` (not `/apiv2`) sent to another target or with their own access, like
    Nginx Proxy Manager's custom locations: for example `/mcp` reachable from the Internet while the rest of
    the site stays local;
  - **Options**: streaming, self-signed target, `header_up Host {host}`, upload size.

  Other files are edited as text. Every change is checked with `caddy validate`, then applied with
  `caddy reload`; when either fails, the files are put back and the error is shown.
- **A page per site** (`/site/<name>`), reached from anywhere with **Ctrl+K** (⌘K; it finds the pages and the
  settings too): its actions, configuration, target health, certificate, statistics and live requests.
  **Dupliquer** opens the form for a new site with the same settings, its name and address left to type.
- **TCP/UDP ports**: Caddy relays a port as is (SSH, a database…) with
  [caddy-l4](https://github.com/mholt/caddy-l4), for some addresses only and refusing CrowdSec's bans, with
  its connections shown like a site's requests. The entries go to `layer4.caddy`, imported in the global
  options; the list says whether Docker publishes each port on Caddy's container, and gives the line to add.
  caddy-l4 logs its connections at DEBUG only, so `layer4.caddy` sends them to `layer4.log`, next to the
  access log (10 MiB, 5 kept).
- **Target health**: a TCP connection to each target every 30 s, only while someone looks (or the [alerts](#alerts) tell outages). Loopback
  addresses, Unix sockets and placeholders are not checked: the agent must reach the targets, e.g. on Caddy's
  Docker network.
- **Certificates** read from Caddy's data (read only): time left, amber then red when a renewal is late
  (less than a third of its validity left), domains without one.
- **Live traffic**, from the JSON access log (rotated files included) over one Server-Sent Events stream, the
  page never polls: dashboard, request feed (live or over a period), map, live map with arcs, graph clients →
  Caddy → sites, statistics per site (enough to do without GoAccess). The address of the feed, of the live map
  and of the site list holds the search (text, code, period, dates…): copied, it opens the same one.
- **Blocages**: block an address from the feed, the map or the statistics, for a while or for good; and, with
  [CrowdSec and AppSec](#crowdsec-and-appsec), its bans (lifted from the page), the requests AppSec refused
  or let through and the rule behind each, its allowlist and the rules it loads. What matched in a request is
  never shown: it may hold secrets.
- **History and backups**: every server's configuration in a git repository, one version per change with its
  author, compared and restored with the same checks, pushed to a forge if you want (see [Backups](#backups)).
- **Settings page**: the snippets the form uses, the access restrictions, the snippets themselves.
- **Monitoring**: a JSON status, `/api/status`, for your tools (see [Monitoring](#monitoring)).
- **Alerts**, off by default: attacks (thresholds set on the page), certificates in trouble and outages, told
  through [Apprise](https://github.com/caronc/apprise) to Telegram, Slack, mail, ntfy, Home Assistant… (see
  [Alerts](#alerts)).
- **Login, if you want one**: OpenID Connect, or one user and password, or none (see [Login](#login)).
- **MCP server** for an agent, with **access tokens** per tool and per server (see [MCP server](#mcp-server)).
- **Several servers** from one page, with an « all servers » view (see [Several servers](#several-servers)).
- **Starts from nothing**: on an empty directory it writes a working `Caddyfile` and its snippets.

| | |
|---|---|
| ![Editor](docs/editor.png) | ![Settings](docs/settings.png) |
| ![Feed](docs/feed.png) | ![Grid](docs/sites-grid.png) |
| ![Map](docs/map.png) | ![Graph](docs/graph.png) |
| ![Dashboard](docs/dashboard.png) | ![Site page](docs/site.png) |
| ![Live map](docs/live.png) | ![Certificates](docs/certs.png) |
| ![Ctrl+K](docs/palette.png) | ![All servers](docs/servers.png) |

## Deploy

### New installation

Create an empty directory, put this `docker-compose.yml` in it (also in
[`examples/`](examples/docker-compose.yml)), give the agent a token, then start it:

```sh
echo "AGENT_TOKEN=$(openssl rand -hex 32)" > .env
# the page's password (type it, then Enter)
echo "AUTH_PASSWORD_HASH='$(docker run --rm -i ghcr.io/c4software/caddy-sites-ui caddy-sites-ui hash-password)'" >> .env
docker compose up -d
```

```yaml
services:
  caddy:
    image: caddy:2-alpine
    restart: unless-stopped
    depends_on:
      caddy-agent:
        condition: service_healthy
    ports:
      - "80:80"
      - "443:443"
      - "443:443/udp"
    volumes:
      - ./conf:/etc/caddy
      - ./config:/config         # admin socket shared with the agent
      - ./data:/data             # certificates
      - ./logs:/var/log/caddy    # JSON access log

  caddy-agent:
    image: ghcr.io/c4software/caddy-sites-ui:latest
    restart: unless-stopped
    # A change under way (check, reload, putting back) finishes before the stop
    stop_grace_period: 2m
    environment:
      MODE: agent
      AGENT_TOKEN: ${AGENT_TOKEN:?AGENT_TOKEN in .env}
      AGENT_NAME: local
      CADDY_ADMIN: unix//config/admin.sock
      # Written into the first Caddyfile (Let's Encrypt account)
      ACME_EMAIL: you@example.com
      # Suggested suffix for new sites
      BASE_DOMAIN: example.com
      # Optional: a site for the page, reachable from private networks only
      UI_HOST: caddy.example.com
      UI_UPSTREAM: caddy-ui:8080
      # Map centre
      HOME_NAME: Home
      HOME_LAT: "48.8566"
      HOME_LON: "2.3522"
    # No port published: only the central reaches it, on this Docker network
    volumes:
      - ./conf:/etc/caddy
      - ./config:/config
      - ./logs:/logs:ro
      - ./data:/caddy-data:ro    # certificates (never the keys)
      - ./geo:/geo               # DB-IP database, downloaded monthly
    healthcheck:
      test: ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/healthz"]
      interval: 10s
      start_period: 5s

  caddy-ui:
    image: ghcr.io/c4software/caddy-sites-ui:latest
    restart: unless-stopped
    depends_on:
      caddy-agent:
        condition: service_healthy
    environment:
      MODE: central
      # The agents: name=http://host:port, each with SERVER_TOKEN_<NAME>
      SERVERS: local=http://caddy-agent:8080
      SERVER_TOKEN_LOCAL: ${AGENT_TOKEN:?AGENT_TOKEN in .env}
      # Names the page is reached by (besides addresses and localhost)
      ALLOWED_HOSTS: caddy.example.com
      # The page's login (or OIDC_*, see the README): it drives every server
      AUTH_USER: admin
      AUTH_PASSWORD_HASH: ${AUTH_PASSWORD_HASH:?AUTH_PASSWORD_HASH in .env}
    ports:
      # Direct access before UI_HOST works; keep it on localhost
      - "127.0.0.1:8080:8080"
    volumes:
      - ./state:/state           # tokens, session key, logouts, MCP journal, backups
    healthcheck:
      test: ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/healthz"]
      interval: 10s
      start_period: 5s
```

Two containers of the same image: `caddy-agent` (`MODE=agent`) sits next to Caddy with its files, and
`caddy-ui` (`MODE=central`) is the page, which reaches the agent on the Docker network with the token of
`.env`. The agent publishes no port.

On first start the agent writes:

```
conf/
├── Caddyfile              global options (admin socket, ACME e-mail), imports the rest
├── snippets.caddy         (base): JSON access log + headers; (local): private networks only
├── caddy-sites-ui.json    settings edited from the page
├── layer4.caddy           TCP/UDP ports relayed by Caddy (Sites, kind Port TCP/UDP), imported by the global options
└── sites/
    └── caddy-ui.caddy     the page itself, when UI_HOST is set
```

Open `https://caddy.example.com` from your local network (or `http://127.0.0.1:8080` on the
server, in Chrome or Firefox: Safari refuses the session cookie over plain http), then create sites with **Nouveau site**. Each one becomes `conf/sites/<name>.caddy`.

The page logs in as `admin` with that password (OIDC instead: see *Login*).

### Existing Caddy

The UI expects one file per site, imported by the Caddyfile:

```caddyfile
import snippets.caddy      # optional, any *.caddy next to the Caddyfile is read
import sites/*.caddy
```

Then run the agent and the central as in the compose file above, and for the agent:

1. Mount the Caddyfile directory read-write, and the access log directory read-only.
2. Give the agent access to Caddy's admin endpoint (a shared unix socket, or `localhost:2019` in the same network namespace).
3. Have your sites log in JSON (`log { output file … ; format json }`), usually from a shared snippet.
4. Optionally, mount Caddy's data directory read-only at `/caddy-data` for the certificates view.
   Blocking addresses needs the block snippet imported by your base snippets and `order abort first` in
   the global options (otherwise Caddy aborts after redirections and `forward_auth`): the **Blocages**
   page does both in one checked change. New installations have them already.
   Relayed TCP/UDP ports need `import layer4.caddy` in the global options (the **Sites** page adds it,
   the first time a port is relayed) and a Caddy with caddy-l4 (the published image has it); publish each port on Caddy's container.
   For container suggestions in the form, and the reason Caddy fails to obtain a certificate (read from
   the output of Caddy's container, `CADDY_CONTAINER`), give read access to the Docker API: preferably a socket proxy
   that only allows reading containers (`DOCKER_HOST=tcp://docker-proxy:2375`, e.g. `CONTAINERS=1` with
   tecnativa/docker-socket-proxy), or the socket itself mounted read-only (`/var/run/docker.sock:ro`,
   which still gives full control of Docker to whoever controls this container).
5. In **Réglages**, pick which of your snippets the form uses. A site file is shown with the form when it only holds what the form writes: the chosen snippets, `request_body`, an HSTS header, a single `reverse_proxy`, `redir`, or `root` + `file_server`, and the `handle` blocks of its paths. Other files open in the text editor.

The agent runs `caddy validate` with its own Caddy binary: the published image's has the OVH and Cloudflare DNS,
CrowdSec, rate limiting and caddy-l4 modules besides the standard ones. A configuration that uses a module your Caddy lacks passes the
check, then fails the reload, and the agent puts the previous files back. With other plugins (DNS providers,
rate limiting…), build the image on a Caddy image with the same modules:

```sh
docker build --build-arg CADDY_IMAGE=your/caddy-with-plugins:latest -t caddy-sites-ui .
```

Also give the agent the same environment as Caddy, for placeholders such as `{$DNS_API_TOKEN}`.

### Several servers

Each other server runs its Caddy and an agent; the central reaches the agents over a private network
(a VPN such as Tailscale or WireGuard: the agent's token goes in plain HTTP, so a bare LAN only if you trust
every machine on it).

Flows between the servers (arrows point from who opens the connection):

![Flows between the central and the agents](docs/flows.png)

<sub>Source: [docs/flows.svg](docs/flows.svg).</sub>

- The browser and AI clients only talk to the central, through the Caddy that serves the page.
- The central opens every connection to the agents: requests are relayed to `/api/s/{server}/…`, and the
  live events of every agent are merged into one stream (`/api/all/events`).
- An agent never opens a connection to the central or to another agent; allow only central → agent port on
  the private network.
- Each agent reaches only its own server: its Caddy (admin socket, `conf/` files, logs, certificates
  read-only), its sites' targets and, when set, its Docker API and CrowdSec (see
  [CrowdSec and AppSec](#crowdsec-and-appsec)).

On each other server, the compose file above without `caddy-ui`,
the agent's port published on the private address only:

```yaml
  caddy-agent:
    image: ghcr.io/c4software/caddy-sites-ui:latest
    environment:
      MODE: agent
      AGENT_TOKEN: ${AGENT_TOKEN:?AGENT_TOKEN in .env}   # its own: one token per agent
      AGENT_NAME: vps
      CADDY_ADMIN: unix//config/admin.sock
      # … the rest as above, without UI_HOST and UI_UPSTREAM (the page is served by the central's server)
    ports:
      - "100.80.1.2:8080:8080"   # the private address only, never 0.0.0.0
```

and on the central, one more entry in `SERVERS` with its token:

```yaml
      SERVERS: local=http://caddy-agent:8080,vps=http://100.80.1.2:8080
      SERVER_TOKEN_LOCAL: ${AGENT_TOKEN}
      SERVER_TOKEN_VPS: ${VPS_AGENT_TOKEN}
```

Mind what trusts what:
- the agents must not reach the central: open the private network one way only, central → agent port (a
  Tailscale ACL, a firewall), and publish the central on `127.0.0.1` or behind the Caddy that serves it;
- the server whose Caddy serves the page holds the admin's TLS: its agent is as trusted as the central;
- the central holds every agent's token, and an agent's token gives all of its server (the Caddyfile included):
  whoever holds the central, or its environment, holds every server; rights and per-server limits are the
  central's;
- an agent taken over reaches its own server only: the central gives it no token of the others, refuses an
  event it would send for another, and bounds what it may send;
- but an AI agent reads every server its token opens: what one server answers comes back named and marked as
  data, yet a token that writes is best given one server only.

`SERVER_TOKEN_<NAME>` is the name in upper case, `-` as `_`. The central speaks plain HTTP to the agents,
with the agent's token as a bearer and the user's name for the agents' change log: use a network that is
encrypted and private, never the Internet. An agent answers only with its token (`/healthz` aside). Each
agent has its own address and token (the central refuses the same twice) and says its `AGENT_NAME`: the
central logs a server that answers under another name.

A server only watched (traffic, certificates, state, never a change) has `AGENT_READONLY: on` on its agent:
the agent itself refuses changes and makes none (no first Caddyfile, expired blocks left in place), the page
offers none there.

Nothing runs while nobody looks (unless [alerts](#alerts) are on: then each agent is read every
minute, and checks its targets if outages are told): the central checks its agents (`/api/ping`, every 15 s, every 3 s one that
is down) and the backups read each server (at most every hour) only while the page, MCP or `/api/status` is
used. The agents follow their access log, take out expired blocks and refresh the geolocation database
once a month.

**Upgrading**: give the central and every agent the same version (pin a tag, `:1.0.0`, rather than
`:latest` on machines updated apart). The central shows an agent of another protocol as incompatible and
leaves it alone until both match: upgrade the agents, then the central.

**Monitoring**: with two servers or more, `/api/status` gives one entry per server instead of the single
server's fields (see *Monitoring*): a probe reading them changes when the second server is added.

The page has a server selector (also in the address, `?s=<name>`). Sites, settings, snippets, blocks and
history stay each server's own: a change is made on one server. **Tous les serveurs** (`?s=*`) is for
reading: the dashboard adds up the servers and has a card for each, the sites, request feed (live or over a period), certificates
and map show every server's, each marked with its own; opening a site goes to its server. Ctrl+K finds the sites
of every server. When a server does not answer, its page is tried again until it does; **Sauvegardes** still
reads and downloads its versions meanwhile. The MCP server and the tokens are the central's (see *Access tokens* and *MCP server*).

![Sites of every server](docs/sites-servers.png)

### Migrating to 1.0

1.0 splits the old single container in two. Without `MODE`, the container stops at once and says so.
With the compose file of 0.x (`caddy` and `caddy-ui`):

1. Rename the `caddy-ui` service to `caddy-agent`, add `MODE: agent` and `AGENT_TOKEN` (from `.env`), keep its
   volumes except `./state`, remove its `ports` (the central publishes the page now), add
   `stop_grace_period: 2m` (a change under way finishes before the stop), and point Caddy's
   `depends_on` to it.
2. Add a `caddy-ui` service with `MODE: central`, `SERVERS: local=http://caddy-agent:8080`,
   `SERVER_TOKEN_LOCAL` (the same token), the `./state:/state` volume, the published port, and a
   `depends_on` on `caddy-agent` (healthy), as in the compose file above. Keeping the
   name `caddy-ui` keeps the site of the page (`UI_UPSTREAM`, `caddy-ui:8080`) as it is.
3. Move the page's settings to the central (see [Environment](#environment)): `OIDC_*`, `AUTH_*`,
   `SESSION_*`, `PUBLIC_URL`, `TRUSTED_PROXIES`, `MCP_*`, `STATUS_TOKEN`, `ALLOWED_HOSTS` (with the page's own
   name: the central does not read the sites' hosts). Everything about Caddy stays on the agent, which logs
   the main ones it ignores.

Tokens are no longer shown again (copy them where they are used before the upgrade, or make new ones), and
with several servers one that writes names its servers.

The central runs as user 10001 rather than root: at its start it gives it its `STATE_DIR` (files included).
Where it cannot (rootless container with a single user, `cap_drop: ALL`, NFS), run it as that user
(`user: "10001:10001"`, a `STATE_DIR` it owns).

The central takes the state of 0.x as it is (`./state`): sessions, tokens and monitoring keep working. Outside
the published image (which sets `STATE_DIR=/state`) it requires `STATE_DIR`: one that kept its state under
`CONF_DIR/.caddy-sites-ui` moves `tokens.json`, `session.key`, `logouts.json` and `mcp-log.jsonl` there.

Without a login of the page's own (no `AUTH_USER`, no OIDC), MCP tokens now read only: give the central a login
to keep the `write` and `raw` rights (see *Login*). With one server, `/api/status` answers as before; MCP tools
take an optional `server` argument.

## Settings page

In tabs: the form's bricks (below), access restrictions, snippets, MCP server, access tokens,
monitoring and backup (see *Backups*).

| Brick | Imported | Typical content |
|---|---|---|
| Base with HSTS | by every site, when HSTS is on | log, headers, HSTS, TLS options |
| Base | by every site; when there is no HSTS base, HSTS is a `header` line | log, headers |
| Login | when “Connexion obligatoire” is on | `forward_auth` (Authelia, Authentik, oauth2-proxy…), `basic_auth` |
| Internet protection | `import <name> <zone> <requests/min>` | CrowdSec, AppSec, `rate_limit` |
| Internet protection, paths without AppSec | `import <name> <zone> <requests/min> <path>…`, when the form lists paths | the same, with `@inspect not path {args[2:]}` and `appsec @inspect` |
| Access restrictions | one per site, or none (“Internet”) | `@m not remote_ip <ranges>` + `abort @m` |

Every brick is optional: an empty one hides its option in the form. Access restrictions made of
an IP list are edited as ranges (`private_ranges`, CIDR, single addresses); other snippets are
edited as text. A snippet still used by a site cannot be removed.

Addresses without rate limit (Access tab): addresses the `rate_limit` of the Internet protection
bricks does not count, such as the address of a box a whole office comes out of. caddy-sites-ui
writes them in a `sans_limite` snippet (`not client_ip <addresses>`, or `path *` when there are
none) and adds `match { import sans_limite }` to each zone of those bricks; CrowdSec and AppSec
still check them. A zone with a `match` of its own is left as it is: add `import sans_limite` to it by hand.

The roles are saved in `caddy-sites-ui.json` next to the Caddyfile. The `SNIPPET_*` and
`ACCESS_SNIPPETS` variables only give the initial values when that file does not exist.

## Backups

The central keeps a git repository of every server's configuration in `STATE_DIR/backup/repo`, one
folder per server: its Caddyfile, `sites/` (disabled sites included), the other `*.caddy` next to the
Caddyfile (snippets, `layer4.caddy`) and `caddy-sites-ui.json` (the form's settings), as the agent reads
them (`GET /api/backup`). It needs nothing to be set up, and makes a version:

- for each change made from the page or by MCP, with what it did (« Site app modifié ») and its author (the
  name and verified e-mail of an OpenID Connect login, the `AUTH_USER` login, or `mcp:<token name>`);
- for what was changed by hand (« Modification hors de la page ») or the blocks that ended (« Blocage
  expiré »), found before the next change, when a history is opened, or at the hourly read;
- for each restoration (« Restauration de <version> »), itself a version.

The **Sauvegardes** page lists a server's versions with what each changed, downloads any of them as a
`.tar.gz`, and restores a whole server as it was at a version: a preview shows every file written or
deleted (files added since are kept unless « Supprimer les fichiers ajoutés depuis » is checked), then it
is checked by `caddy validate` and reloaded at once, or nothing changes. The **Historique** button of a
site, and of each snippets file, shows the versions of that file alone. **Sauvegarder maintenant** reads the
servers at once. A menu dot says when something needs a look (push failed, forge ahead, agent too old).

The agent's `.caddy-sites-ui/history/` of earlier versions is no longer read (it can be deleted).

### Forge

Without a forge, the history lives only on the central and is lost with it. In **Réglages › Sauvegarde**,
give the URL of an empty **private** repository (the configuration may hold password hashes and internal
addresses) and a branch:

- **SSH** (`git@forge.example:team/caddy-conf.git` or `ssh://…`): **Créer la clé** makes the central's key,
  to add to the repository as a deploy key with write access. On the first connection, **Enregistrer**
  trusts the forge's host keys by itself and shows them; **Tester la connexion** only shows them. A host key
  that changed is shown as such and trusted only once confirmed, never silently.
- **HTTPS** (`https://forge.example/team/caddy-conf.git`), when SSH is not possible: a user and an access
  token with write access to the repository (kept in `STATE_DIR/backup`, never shown again). A forge with
  a certificate from a private authority: paste the authority (PEM), or, when the forge presents a
  self-signed authority, pin it after checking its fingerprint (**Enregistrer** shows it too).

Versions are pushed a few seconds after they are made, never forced. If the branch already exists on the
forge when saving, the page offers to take its history (this central's versions not yet pushed are then
lost, the servers' current state is saved on top) or to choose another branch. If someone else pushes to
the branch, pushes stop and the page shows **Rattraper**: the forge's versions are taken and this central's
put on top.

A push that fails (the deploy key taken away, a token expired, the forge's key changed, the forge down) is
shown on **Sauvegardes** (a red dot on the menu) with what to do; the versions stay on the central and are
pushed by the next push that works, tried again at the next change, **Sauvegarder maintenant**, or when
the central is used again. For an alert without the page open, read `backup` in `/api/status` (see
[Monitoring](#monitoring)).

### Recovering

The forge holds everything a server needs. On a new machine:

```sh
git clone git@forge.example:team/caddy-conf.git
cp -r caddy-conf/<server>/. ./conf/     # the agent's CONF_DIR
docker compose up -d
```

To restore a server from the page instead, the central only needs the forge's history: on a new central,
set the same forge and branch, take its history when asked, and restore from **Sauvegardes**.

## Monitoring

caddy-sites-ui only tells of attacks, certificates and outages (see [Alerts](#alerts)). For the rest (server
errors, backups) or finer rules, when to warn, how often and where is the job of the monitoring tool you already
run. It gives that tool what it sees, at `GET /api/status`:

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
  "certs_failing": 1,
  "failing": [{ "site": "files", "host": "*.files.example.com", "name": "*.files.example.com", "code": "dns_zone",
               "hint": "Le jeton DNS n'a pas accès à la zone example.com", "error": "[*.files.example.com] solving challenges: …", "since": 1765090000, "fallback": false }],
  "ts": 1765100720
}
```

- `ok`: no target down, no certificate in use that expires within the warning delay or has expired, and none
  that Caddy fails to obtain;
- `down`: targets of enabled sites that do not answer the TCP check (none when `HEALTH_INTERVAL=0`). The checks
  go on for 15 minutes after a read; when the state is older than two intervals, the read checks first (a few
  seconds at most), so poll at least every 15 minutes, with a timeout of 25 s (the central waits up to 20 s for its agents);
- `errors_5min`, `refused_5min`: server errors (5xx) and requests refused by Caddy itself over the last 5
  minutes, all hosts, from the access log; `errors` splits the 5xx by enabled site (`ready` is false while the history is still being read at startup);
- `certs`: certificates in use, `state` `expiring` or `expired`, `not_after` in seconds;
- `failing`: hosts of enabled sites with no certificate, or one late to renew, that Caddy fails to obtain,
  from Caddy's own log (read through the Docker API, see `DOCKER_HOST`): `code` is the cause recognised
  from Caddy's ACME library messages and the authorities' RFC 8555 problem types, whatever the DNS provider
  or authority (`dns_zone`, `dns_auth`, `dns_provider`, `dns_propagation`, `dns`, `unreachable`, `challenge`,
  `rate_limit`, `caa`, `not_public`, `rejected`, `account`, `contact`, `ca_error`, else empty), `hint` says it in French,
  `error` is Caddy's (values after `token=`, `key=`, `Bearer`… masked); `fallback`: a certificate from Caddy's
  own authority serves meanwhile (`tls { issuer acme … issuer internal }`), not trusted by browsers.

Read with the page's session or a token opening every server, `/api/status` also gives the backups under
`backup`, and `ok` is false when they fail:

```json
"backup": { "ok": false, "error": "Envoi vers la forge en échec. La forge refuse la clé du central : …",
            "forge": true, "unpushed": 3, "waiting_since": 1765100000, "pushed": 1765096400, "servers": [] }
```

- `ok`: git present, the forge neither diverged nor refusing the pushes, every server's last backup done
  (`servers` lists those that failed), and no version waiting to be pushed for more than an hour;
- `error`: what is wrong and what to do, for a person (a key or a token refused, the forge's key changed, a
  repository not found, the forge unreachable…);
- `unpushed`, `waiting_since`: versions not on the forge yet and when the oldest was made (`null` without a
  forge, without git, or when the repository was busy at that moment).

Reading `/api/status` counts as using the central: the backups go on, a push that failed being tried again
at the next change or at most every hour. With a single server and `backup` given, an agent that does not
answer is a 502 with `ok: false`, as before.

With several servers, `/api/status` gives each one's under `servers` (by name; one that does not answer is
`{"ok": false, "error": …}`), with `ok` false when one is not, and the counts added up (`targets_down`,
`errors_5min`, `refused_5min`, `certs_expiring`, `certs_failing`). `/api/s/<server>/status` is one server's, in the form above.
A token limited to one server reads that one's at `/api/status`.

Without a login of its own (see *Login*), poll it from inside (the Docker network, or a port published on
`127.0.0.1`), not through the public site. With one, send `Authorization: Bearer <token>` with a token from
the settings page (*Jetons*, right *Supervision* is enough; see *Access tokens*).

Home Assistant, with a REST sensor (`configuration.yaml`, or a package; with several servers, one block per
server on `/api/s/<server>/status`, for the `down`, `errors` and `certs` attributes):

```yaml
rest:
  - resource: http://127.0.0.1:8080/api/status
    headers:
      Authorization: !secret caddy_status_token   # "Bearer <token>"
    timeout: 25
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

Up to 0.3.0 the tool sent alerts set by variables (`ALERT_TELEGRAM_*`, `ALERT_WEBHOOK_URL`, `ALERTS`): these
are ignored.

## Alerts

**Réglages › Alertes**: when a server crosses a threshold, has a certificate in trouble or a target down, a message goes to
the service you choose: [Apprise](https://github.com/caronc/apprise), part of the image, sends it to Telegram, Slack,
Discord, mail, ntfy, Gotify, a webhook and [about a hundred others](https://github.com/caronc/apprise/wiki). Off by default. One setting for the whole central; each server is measured on
its own, over the last minutes (5 by default, 15 at most):

| Threshold | Counts | Default |
| --- | --- | --- |
| Requêtes refusées | requests refused by Caddy itself, all sites: connection closed, 403, 429. An application's own 403 or 429 is not one (told by the `Via` header Caddy adds to what it relays) | 500 |
| Échecs d'une même adresse | failed requests of one public address: refused, 404 and other 4xx, but 401 (a registry's login starts with one). The addresses without rate limit (*Réglages › Accès*) are left out | 200 |
| Adresses bannies par CrowdSec | addresses its engine banned: neither by hand nor from a list | 10 |
| Trafic total | all requests: the only one that sees a flood served normally | 20 000 |

The page shows each server's current figures next to the thresholds, alerts on or off: set them from there. 0
turns one off. **Ignorer le réseau local** (off by default) leaves the private networks and Tailscale out of
*Requêtes refusées* and *Trafic total*; keep it off when a router or a proxy hides the visitors' addresses, or
nothing would be counted. The thresholds crossed at the same time make one message; each is told again at most every 60
minutes (5 to 1440) while it goes on. A sending that fails is shown on the page and tried again a minute
later, then less and less often (every 15 minutes at most).

**Certificats** (on with the alerts, one box to leave them out) makes a message of its own, once a day while it
lasts: the certificates of enabled sites that expire soon or have expired (`expiring`, `expired`, as in
[Monitoring](#monitoring)), and those Caddy has failed to obtain or renew for an hour, with the cause. The failures
are read from Caddy's log through the Docker API: an agent without `DOCKER_HOST` only tells of the expiry.

**Pannes** (off by default) tells what has been down for 5 minutes: a target of an enabled site or of a port that
no longer answers (the TCP check of [Monitoring](#monitoring), not an application's errors), or a server whose
agent cannot be read. Once, then once a day while it lasts, and a message when it is over. The agents then check
their targets all the time (every `HEALTH_INTERVAL`; nothing is told with 0). A server restarted or a container
updated within 5 minutes says nothing.

**Alertes**, in the options of a site (*Modifier*), turns them off for that site, one whose pages keep asking for what they are
refused for one: its requests count towards no threshold (CrowdSec's bans still do), its certificates and its targets
are not told of. A host with a site of its own beside a `*.example.com` turned off is still watched.

An attack's message names the address behind it, the hosts it failed on (as the sites name them, the three most
asked for) and says whether it still gets through: « bannie par CrowdSec », « bloquée par
Caddy » (its last requests were all refused) or « non bloquée ». **Textes des messages** sets the words of each
message (attack, certificates, outage, its end) around `{serveur}` and `{details}`, and for an attack `{etat}`
(« bloquée » or « probable ») and `{duree}`; the first line is the title, an emptied text goes back to the usual one.

- The agents measure (`GET /api/attack`), the central decides and sends: it needs a way out to the service, the
  agents do not. A central that is down sends nothing.
- The address holds a secret (a bot's token, a webhook): kept in `alerts.json` of `STATE_DIR` (0600), out of the
  backups and of the logs, given to `apprise` in its environment. The tab shows it whole, to whoever may open the
  page: never leave a central without a login (see [Login](#login)). One address, that Apprise must know; none that
  would have it read a file of the central (`template=`, a key by its path).
- Like the rest of the settings, whoever reaches a central without a login can change them (see [Login](#login)), and
  have the central send a message to any address, its own network included.
- Update the agents too: one older than 1.11 tells nothing (the tab says so), 1.11 tells its attacks but not its
  certificates; before 1.13, an application's 403 and 429 count as refused and the local network is never left out;
  before 1.14, its targets down are not told; before 1.16, a message does not say whether the address is blocked.

| Service | Address |
| --- | --- |
| Telegram | `tgram://<bot token>/<chat id>` (a group's id starts with `-`) |
| Slack | the webhook as Slack gives it, `https://hooks.slack.com/services/A/B/C`; for an older one that takes a channel, `slack://A/B/C/#alertes`, or its ID when its name has an accent, `slack://A/B/C/+C0123ABCD` |
| Mail | `mailto://<user>:<password>@example.com?to=me@example.com` |
| ntfy | `ntfy://<topic>`, or `ntfys://<token>@ntfy.example/<topic>` |
| Home Assistant | `json://<address>:8123/api/webhook/<id>`, `jsons://` over HTTPS |

A special character of a password or a name is written `%xx`. Then **Envoyer un essai**: only the message received
proves it works (Home Assistant answers the same when the id is unknown).

Home Assistant receives `title` (the first line), `message` (the rest) and `type` (`warning`, `success` when it is
over, `info` for a test): an automation with a `webhook` trigger uses `{{ trigger.json.title }}` and
`{{ trigger.json.message }}`.

Up to 1.14 the alerts went to a Slack or Home Assistant webhook. Slack's goes on as it is, but its *Salon* is now
part of the address. Home Assistant's must be saved again, `json://` in place of `http://` (`jsons://` for `https://`);
until then no alert is sent, and the tab says so.

## Login

Three ways, chosen by the environment:

- **None**: the page has no login of its own; protect it in front of it, with Caddy (`forward_auth` to an SSO,
  or an access list of private networks). Then whatever reaches the central directly (its Docker network, a
  published port) drives every server, and the access tokens only read (a token that writes could make a site
  leading to the page). With several servers the central starts so only with `AUTH=off` set, on purpose.
- **OpenID Connect**: set `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` and `PUBLIC_URL` (the address
  of the page as the browser sees it); register `<PUBLIC_URL>/auth/callback` as the redirect URI at the provider.
  The code flow with PKCE is used; the ID token is read from the provider's token endpoint over TLS, and its
  issuer, audience, expiry and nonce are checked. `OIDC_ALLOWED_USERS` and `OIDC_ALLOWED_GROUPS` (the
  `OIDC_GROUPS_CLAIM` claim, `groups` by default; add the scope that gives it to `OIDC_SCOPES`) say who gets in;
  one of them is required, unless `OIDC_ALLOW_ANY=on` lets in everyone the provider knows. A user entry is
  `sub:<subject>` (exact), `email:<address>` or a bare address (an e-mail the provider says it verified),
  `domain:<domain>` (any e-mail of that domain the provider says it verified, not of its subdomains; with
  Google, also only accounts the domain manages, whose `hd` claim is that domain), or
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

In every mode, the page answers only to the names it knows: an IP address, `localhost` and `*.localhost`, a name
without a dot (a container), `PUBLIC_URL`, `ALLOWED_HOSTS` (and `UI_HOST` when given to the central); any other `Host` gets 421. A web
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
| `write` (*Agent MCP · modification*) | also the tools that change sites (form's fields), blocks and CrowdSec bans |
| `raw` (*Agent MCP · texte Caddyfile*) | also a site's Caddyfile text: as much power as the admin |

With several servers, a token opens all of them (those added later too) or only some, chosen when it is made
and changed in its line: limited to one, it sees and changes that one only, for MCP (the others are unknown
to it) and for `/api/status`. A token that changes things (`write`, `raw`) names its servers: "all" is for
those that only read. One made before 1.0 that writes everywhere is shown with a warning, to be limited.

Without a login of the page's own, every token reads only (`write` and `raw` are refused, and those made before
read only): see *Login*.

Tokens are kept in `tokens.json` of `STATE_DIR` of the central (0600, beside the session key, which gives as much) and compared
by their SHA-256: only the digest is kept, the token itself is shown once, when it is made, with the
`claude mcp add` or `curl` command (a token lost is replaced by a new one). The list shows
when each was made and last used (since the start); rights change and a token is revoked from there, at once. `MCP_TOKEN` (with `MCP_WRITE`) and `STATUS_TOKEN` from the environment work as well
and are listed with them; the page can turn them off. A file that cannot be read refuses every token until the
page makes a new one. An MCP tool cannot see or change the tokens.

## MCP server

An agent (Claude, or any MCP client) reaches the server at `<address>/mcp` (Streamable HTTP, JSON answers) with an
access token that opens it (see *Access tokens*). Without a token, or with another, the answer is 401; when no
token opens it, `/mcp` does not exist.

Read tools: `status`, `overview`, `list_sites`, `get_site` (with its Caddyfile text), `site_stats`,
`recent_requests`, `search_logs`, `list_certificates`, `list_blocks`, `list_ports`, `list_crowdsec_bans`,
`list_crowdsec_allowlists`, `list_appsec_blocks` (requests AppSec refused or let through, with their rules),
`crowdsec_alert` (why a ban or a refused request), `list_crowdsec_rules` and `crowdsec_rule` (the rules and
scenarios CrowdSec loads, see [CrowdSec and AppSec](#crowdsec-and-appsec)), `history`. With the `write` right, also:
`create_site`, `update_site`, `set_site_enabled`, `delete_site`, `block_ip`, `unblock_ip`, `lift_crowdsec_ban`; sites are given with the
form's fields (`spec`), and with `raw` also as Caddyfile text. With several servers, `list_servers` gives them and each other tool takes
a `server` argument (required when the token opens more than one). Each tool is a request to the API, with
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
claude mcp add --transport http caddy https://caddy.example.com/mcp --header "Authorization: Bearer <token>"
```

## Environment

`MODE` is required. The central reads the page's settings (`SERVERS`, `SERVER_TOKEN_<NAME>`, login,
sessions, tokens, `ALLOWED_HOSTS`, `UI_HOST`, `PUBLIC_URL`, `TRUSTED_PROXIES`, `LISTEN`, `STATE_DIR`); the
agent reads all the others.

| Variable | Default | |
|---|---|---|
| `MODE` | | `agent` (next to each Caddy) or `central` (the page) |
| `AUTH` | | central: `off` to run without a login of its own with several servers (see *Login*) |
| `AGENT_TOKEN` | | agent: the token the central gives (32 printable characters at least, `openssl rand -hex 32`) |
| `AGENT_NAME` | | agent: a name for its log and its `/api/info` (the page shows the central's names, `SERVERS`) |
| `AGENT_READONLY` | `off` | agent: `on` for a server only watched: it refuses every change, whatever the central asks |
| `SERVERS` | | central: the agents, `name=http://host:port,…` (lower case, digits and `-`) |
| `SERVER_TOKEN_<NAME>` | | central: each agent's `AGENT_TOKEN` |
| `CONF_DIR` | `/etc/caddy` | Caddyfile directory (read-write) |
| `CADDYFILE` | `Caddyfile` | |
| `SITES_SUBDIR` | `sites` | site files `<name>.caddy`; disabled ones are `<name>.caddy.off` |
| `CADDY_BIN` | `caddy` | used for `validate` and `reload` |
| `APPRISE_BIN` | `apprise` | central: sends the [alerts](#alerts) |
| `CADDY_ADMIN` | `localhost:2019` | admin endpoint, e.g. `unix//config/admin.sock` |
| `LOG_DIR`, `LOG_FILE` | `/logs`, `access.log` | JSON access log, as seen by the UI |
| `BACKLOG_DAYS` | `7` | rotated logs read at startup |
| `GEO_DIR` | `/geo` | DB-IP City Lite database, refreshed monthly; `off` disables geolocation |
| `CADDY_DATA_DIR` | `/caddy-data` | Caddy's data directory, read-only: certificates (`.crt` files only) |
| `HEALTH_INTERVAL` | `30` | Seconds between two TCP checks of the targets (at least 5); `0` turns the checks off |
| `DOCKER_HOST` | `unix:///var/run/docker.sock` | Docker API for container suggestions, the ports Caddy publishes and the certificates it fails to obtain (`unix://` or `tcp://`, GET of the containers and of Caddy's container output every 2 minutes); off when unreachable |
| `CADDY_CONTAINER` | `caddy` | Caddy's container (name or Compose service), for the ports it publishes and its log (certificate failures) |
| `CROWDSEC_MACHINE_ID`, `CROWDSEC_MACHINE_PASSWORD` | — | A machine of CrowdSec's local API (`cscli machines add caddy-sites-ui --password … -f /dev/null`): its bans, the requests AppSec refused or let through, alerts and its allowlist in tabs of the Blocages page; off without them |
| `CROWDSEC_LAPI_URL` | `http://crowdsec:8080` | CrowdSec's local API, reached by the agent |
| `CROWDSEC_CONFIG_DIR` | — | CrowdSec's files mounted read only (see [CrowdSec and AppSec](#crowdsec-and-appsec)): the rules and scenarios it loads in the Blocages page; off without it |
| `BASE_DOMAIN` | `example.com` | suggested suffix for new sites |
| `HOME_NAME`, `HOME_LAT`, `HOME_LON` | `Caddy`, Paris | server position on the map |
| `LISTEN` | `0.0.0.0:8080` | |
| `BOOTSTRAP` | `on` | write a configuration when there is no Caddyfile; `off` to wait for one |
| `ACME_EMAIL` | | `email` global option of the first Caddyfile |
| `CADDY_LOG_PATH` | `/var/log/caddy/access.log` | access log path, as seen by Caddy (first `snippets.caddy`) |
| `UI_HOST`, `UI_UPSTREAM` | , `caddy-ui:8080` | site for the UI written at first start |
| `SNIPPET_TLS`, `SNIPPET_TLS_NO_HSTS`, `SNIPPET_SSO`, `SNIPPET_PUBLIC`, `SNIPPET_PUBLIC_SKIP` | | initial brick names |
| `ACCESS_SNIPPETS` | | initial access restrictions, `snippet:Label,…` |
| `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | | OpenID Connect login (see *Login*) |
| `PUBLIC_URL` | | address of the page as the browser sees it, for the OIDC callback |
| `OIDC_SCOPES` | `openid profile email` | |
| `OIDC_ALLOWED_USERS`, `OIDC_ALLOWED_GROUPS` | | who gets in, comma-separated (`sub:`, `email:`, `domain:`, `username:`); one required |
| `OIDC_ALLOW_ANY` | `off` | with no list, let in everyone the provider knows |
| `OIDC_ENDPOINT_HOSTS` | | hosts of the token and userinfo endpoints when not the issuer's |
| `TRUSTED_PROXIES` | private networks | proxies whose `X-Forwarded-For` is believed (addresses, ranges, `none`) |
| `OIDC_GROUPS_CLAIM` | `groups` | claim holding the groups (ID token, else userinfo) |
| `OIDC_ALLOW_HTTP` | `off` | accept a provider in plain http (tests only) |
| `AUTH_USER`, `AUTH_PASSWORD_HASH`, `AUTH_PASSWORD` | | one user and its password, when OIDC is not set |
| `SESSION_SECRET` | | key of the session cookies; none: a key kept in `STATE_DIR` |
| `STATE_DIR` | `/state` (image) | central: tokens, session key, logouts, MCP journal, alerts (`alerts.json`), backups (`backup/`: repository, forge key and token); not a folder Caddy reads |
| `ALLOWED_HOSTS` | | other names the page answers to, comma-separated |
| `SESSION_HOURS` | `168` | how long a login lasts |
| `AUTH_INSECURE_COOKIES` | `off` | cookies without `Secure` (plain http, tests only) |
| `STATUS_TOKEN` | | a token that reads `/api/status` without a session (32 characters at least); tokens are better made on the settings page |
| `MCP_TOKEN` | | a token that opens `/mcp` (32 characters at least); tokens are better made on the settings page, which can turn this one off |
| `MCP_WRITE` | `off` | rights of `MCP_TOKEN`: `on` (form fields), `raw` (also Caddyfile text); with several servers it reads only (it names no server: make a token on the page) |

Changes from the page require the header `x-requested-by: caddy-sites-ui`, which a cross-site form cannot send,
and the API refuses any request a browser marks as coming from another site (`Sec-Fetch-Site`). The page is
served with a Content-Security-Policy (its own files and the map tiles only; no `unsafe-eval`: Alpine runs in its CSP build),
`X-Frame-Options: DENY` and `nosniff`. A settings change and the snippet it touches are one change: both are
put back if Caddy refuses it. Files are written atomically and keep the owner of the directory they are in;
the agent runs as root for that `chown` and to reach Caddy's admin socket; the central leaves root for user
10001 at its start. On `docker stop`, a change
being applied is finished first. The container's healthcheck reads `/healthz`.

## CrowdSec and AppSec

[CrowdSec](https://www.crowdsec.net) protects the sites in two ways, both through Caddy's CrowdSec module
(the image `ghcr.io/c4software/caddy-ovh-crowdsec`, which this one is built on):

- **bans**: CrowdSec reads Caddy's access log; its scenarios (scans, brute force…) ban the addresses at fault,
  and community lists add others. Caddy fetches the bans every 15 s and answers a banned address 403;
- **AppSec**, a web application firewall: Caddy hands each request to CrowdSec before the site gets it. A rule
  loaded **in band** refuses it (403, the address not banned); a rule loaded **out of band** only reports it and
  lets it through, and repeated reports can lead to a ban.

Every refusal or report is an alert, read by the **Blocages** page.

![CrowdSec and AppSec around Caddy, and what the agent reads](docs/crowdsec.png)

<sub>Source: [docs/crowdsec.svg](docs/crowdsec.svg).</sub>

### Install

`examples/docker-compose.crowdsec.yml` adds CrowdSec to the [compose example](#new-installation): its
container (Caddy's log read, AppSec listening for Caddy on the Docker network), Caddy with CrowdSec's
modules, and the agent's account and mounts. Its first lines give the commands, `examples/crowdsec/acquis.yaml`
included: it must be in `./crowdsec/acquis.yaml` before the first start (Docker would otherwise make a
directory of it). AppSec loads `crowdsecurity/appsec-default` (known flaws and generic rules, in band); the
OWASP CRS can be added, but it also matches legitimate traffic of some applications (APIs, GraphQL).

Caddy then asks CrowdSec: these lines go into the global options block the agent wrote at the top of the
Caddyfile, next to what it holds, and the snippet after it:

```caddyfile
{
	# … admin, order abort first, imports: kept
	crowdsec {
		api_url http://crowdsec:8080
		api_key {$CROWDSEC_BOUNCER_KEY}
		ticker_interval 15s
		appsec_url http://crowdsec:7422
		appsec_fail_open
	}
	order crowdsec after abort
	order appsec after crowdsec
}

(protection) {
	crowdsec
	appsec
}
```

Each site to protect imports it, by hand or from the form: its Internet protection brick (see
[Settings page](#settings-page)) is such a snippet, with a `rate_limit` using the zone and rate the form
passes. CrowdSec comes after `abort`: an address blocked from the page is cut off before CrowdSec is asked.
`appsec_fail_open` lets requests through while CrowdSec does not answer: a stopped CrowdSec does not take
the sites down.

### What the page reads

Both optional. The tabs read from the API show only while CrowdSec answers; **Règles** stays whenever its
files are mounted:

- its local API, as a machine (`CROWDSEC_MACHINE_ID`, `CROWDSEC_MACHINE_PASSWORD`, made with
  `cscli machines add caddy-sites-ui --password … -f /dev/null`): bans, lifting them, the requests AppSec
  refused or let through, the detail of an alert, the allowlist;
- its files, mounted read only, for the **Règles** tab: every AppSec rule and scenario installed, whether
  each refuses requests (in band), only reports them (out of band), bans (scenarios) or is not loaded, and
  each one's card (description, CVE, ATT&CK techniques, threshold, the file as written). The compose
  example mounts them:

```yaml
  caddy-agent:
    environment:
      CROWDSEC_CONFIG_DIR: /crowdsec
    volumes:
      - ./crowdsec/config/hub:/crowdsec/hub:ro
      - ./crowdsec/config/appsec-rules:/crowdsec/appsec-rules:ro
      - ./crowdsec/config/appsec-configs:/crowdsec/appsec-configs:ro
      - ./crowdsec/config/scenarios:/crowdsec/scenarios:ro
      - ./crowdsec/acquis.yaml:/crowdsec/acquis.yaml:ro
```

Only these are mounted: CrowdSec's credentials (`local_api_credentials.yaml`, `online_api_credentials.yaml`)
stay out of the agent's reach. The links CrowdSec writes in `appsec-rules/` and the others point to absolute
paths of its own container: the agent reads them again under the `hub/` mounted, and never outside it. The
hub's files are root's (mode 600): the agent, which runs as root, reads them. A file not linked to the hub is
shown as a local rule, with its text.

CrowdSec's alerts keep pieces of the request that fired them (headers, arguments, bodies, user agent), where
secrets were seen. The page, its API and the MCP tools never show them: only the method, host, path without
its query string, status and the names of the zones that matched.

## Build

```sh
cargo test
MODE=agent AGENT_TOKEN=$(openssl rand -hex 32) cargo run   # CONF_DIR, LOG_DIR… pointing to a test directory
# MODE=central with SERVERS, SERVER_TOKEN_<NAME> and STATE_DIR for the page (tests/stack runs both)
docker build -t caddy-sites-ui .
```

Layout:
- `src/`: `main.rs` starts the agent or the central. Each layer only uses the ones below it:
  - `agent/`: the agent: its gate, `app.rs` (shared state), `api/` (HTTP handlers), `service/` (what
    handlers and background work share: blocks, certificates, traffic), `workers.rs`
  - `central/`: the central: `router.rs`, `proxy.rs` and `mux.rs` (relay to the agents and their
    merged event stream), `monitor.rs` (agents' state), `alerts/` (attacks, certificates and outages told by Apprise), `backup/` (git history and forge), `auth/` (login), `tokens/`, `mcp/`, `web.rs`
    (the page); it never uses the agent's code
  - `infra/`: the agent's links to the system: `caddy.rs` applies changes (write, `caddy validate`,
    reload, put back on failure), `logs/` (access log: parse, aggregate, follow, search),
    `geo.rs`, `health.rs`, `docker.rs`, `bootstrap.rs`, `crowdsec/` (local API, hub files)
  - `domain/`: no I/O of its own: `backup.rs` (the files of a configuration), `caddyfile/` (Caddyfile reader, snippets), `sites/` (the form's
    model, the text it writes, what a site does), `settings.rs`, `blocks.rs`,
    `unlimited.rs`, `ports.rs`, `invalid.rs`, `certs.rs`, `stats.rs`, `alerts.rs` (thresholds and messages), `outages.rs`, `crowdsec/` (alerts cleaned, hub rules)
  - `http/` (errors, request checks, the agent protocol), `util/` (time, files, text, addresses,
    crypto), `config.rs` (environment)
- `static/`: the page, a single-page app with real paths (`/sites`, `/flux/<site>`, `/carte`…).
  `index.html` is the shell and its routes; `views/*.html` the views, `views/parts/` fragments included
  with `x-include`; `js/state/` one part of the page state per domain, `js/views/` the map and the graph
  (drawn outside Alpine), `js/lib/` shared helpers. Debug builds read `static/` from disk: reload the page
  after an edit.

[`tests/stack/`](tests/stack/README.md) is a Docker test stack, started by hand only: two Caddy servers with their
agents, the central and an OpenID Connect provider (Dex).

CI (`.github/workflows/build.yml`) runs Clippy and the tests on each push and pull request. A `vX.Y.Z` tag
builds the image (`linux/amd64` and `linux/arm64`, each on its own runner, no emulation) and publishes it to `ghcr.io/c4software/caddy-sites-ui` as `X.Y.Z`,
`latest` and the date. A daily check rebuilds the last tag when the Caddy base image changes, and a weekly
build picks up Alpine fixes: both publish it again under the same tags (`X.Y.Z` included). `latest` is the last
version tagged, never `main`.

IP geolocation by [DB-IP](https://db-ip.com) (CC BY 4.0). MIT licence.
