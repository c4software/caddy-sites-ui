# caddy-sites-ui

Small web UI (French) for a [Caddy](https://caddyserver.com) setup where each site is one file
(`import sites/*.caddy` in the Caddyfile) built from snippets. Single Rust binary, page served from
the binary (Tailwind, Leaflet from CDNs).

- **Sites**: list with access, protections and 24 h traffic; create, edit, enable/disable, delete.
  Simple sites are edited with a form (domains, target, access restriction, login, Internet protection,
  HSTS, streaming, self-signed upstream, body size); other files are edited as text.
  Every change is checked with `caddy validate`, then `caddy reload`; on failure the files are put back.
- **Live**: the JSON access log is followed (rotated `.gz` files read at startup) and pushed to the page
  (server-sent events): request feed, world map of clients, animated graph clients → Caddy → sites.

No login of its own: serve it behind Caddy with an access list and `forward_auth`.

## Expected snippets

| Variable | Default | Use |
|---|---|---|
| `SNIPPET_TLS` | `interne` | certificate, headers, log, HSTS |
| `SNIPPET_TLS_NO_HSTS` | `interne_sans_hsts` | same without HSTS |
| `SNIPPET_SSO` | `sso` | `forward_auth` login |
| `SNIPPET_PUBLIC` | `public` | `import public <zone> <requests per minute>`: CrowdSec, AppSec, rate limit |
| `ACCESS_SNIPPETS` | `local_only:Local network` | access restrictions, `snippet:label,…` |

## Settings

| Variable | Default | |
|---|---|---|
| `CONF_DIR` | `/etc/caddy` | Caddyfile directory (read-write) |
| `SITES_SUBDIR` | `sites` | site files, `<name>.caddy` (disabled: `<name>.caddy.off`) |
| `CADDY_ADMIN` | `localhost:2019` | admin endpoint, e.g. `unix//config/admin.sock` |
| `LOG_DIR`, `LOG_FILE` | `/logs`, `access.log` | JSON access log (read-only) |
| `BACKLOG_DAYS` | `7` | history read at startup |
| `GEO_DIR` | `/geo` | DB-IP City Lite database, downloaded monthly; `off` to disable |
| `BASE_DOMAIN` | `example.com` | suggested domain for new sites |
| `HOME_NAME`, `HOME_LAT`, `HOME_LON` | | server position on the map |
| `LISTEN` | `0.0.0.0:8080` | |

The container runs `caddy validate` / `caddy reload` itself: give it the same environment as Caddy
(placeholders such as `{$OVH_KEY}`) and access to the admin socket.

```yaml
  caddy-ui:
    image: ghcr.io/c4software/caddy-sites-ui:latest
    env_file: .env            # same as caddy
    environment:
      CADDY_ADMIN: unix//config/admin.sock
      BASE_DOMAIN: example.com
      ACCESS_SNIPPETS: "local_only:Local network"
    volumes:
      - ./conf:/etc/caddy      # Caddyfile, snippets, sites/
      - ./config:/config       # admin socket
      - ./logs:/logs:ro        # access log
      - ./ui-geo:/geo
```

IP geolocation by [DB-IP](https://db-ip.com) (CC BY 4.0).
