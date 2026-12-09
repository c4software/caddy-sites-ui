# Test stack

Two Caddy servers (`maison`, `vps`), each with its agent, driven by one central behind an OpenID Connect
login (Dex), plus a small target for the test sites. Built from this checkout; never started by CI or by
`cargo test`.

```sh
cd tests/stack
docker compose up -d --build
./sites.sh         # app and api on each server
./traffic.sh       # some requests on both
```

Then open <http://localhost:38090> and log in through Dex:

| Account | Password | |
|---|---|---|
| `alice@example.com` | `test-password` | let in (`OIDC_ALLOWED_USERS`) |
| `bob@example.com` | `test-password` | known to the provider, refused by the page |

| Port (127.0.0.1) | |
|---|---|
| 38090 | the central (the page, `/mcp`, `/api/status`) |
| 38080 | Caddy of `maison` (`Host: app.maison.localhost`…) |
| 38081 | Caddy of `vps` (`Host: app.vps.localhost`…) |
| 5556 | Dex (`dex.localhost`: the browser reaches it on 127.0.0.1, the central by a Docker network alias) |

After a first start and `./sites.sh`, `VPS_READONLY=on docker compose up -d` makes `vps` a server only watched
(`AGENT_READONLY`); not on an empty `run/`: a watched agent writes no first Caddyfile.

Everything the stack writes is in `run/` (configurations, logs, tokens, sessions): `./reset.sh` stops it
and removes it. Every token, secret and password here is a test value: never reuse them.
