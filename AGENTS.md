# AGENTS.md

Règles de contribution pour `caddy-sites-ui` (binaire Rust unique `MODE=agent|central` + SPA embarquée Alpine CSP / Pinecone Router / Tailwind v4).

## Architecture en couches (`src/`)
Chaque couche n'utilise que celles en dessous :
1. `agent/` et `central/` — **étanches en production** (`central/` n'importe jamais `agent/` ni `infra/`, sauf dans `#[cfg(test)]`).
2. `infra/` — système, Caddy, logs, Docker, CrowdSec, GeoIP. N'importe ni `agent/` ni `central/`.
3. `domain/` — logique métier pure. Jamais d'import de `infra/`, `agent/`, `central/`, `http/`, `tokio`, `axum` ou `ureq`.
4. `http/`, `util/`, `config.rs` — socle commun. `config.rs` centralise les `std::env::var` et ne doit pas dépendre d'`infra/` ni d'`axum`.

## Qualité Rust
- **Zéro `unwrap()` hors tests** et **zéro warning** (`clippy::pedantic` actif dans `Cargo.toml`).
- **Pas d'état global `static`** (sémaphores, caches, compteurs) : les porter sur `App` ou `Central`.
- **Modifications Caddy** : toujours atomiques via `caddy.apply(...)` (`validate` → `reload` → rollback en cas d'échec).
- **Sécurité** : limiter les nouveaux blocs `unsafe` (commentaire `// SAFETY:` obligatoire), utiliser `libc::geteuid()` plutôt que `/proc/self`, ne jamais exposer de secrets dans l'environnement passé à `caddy`.
- **Protocole** : préserver la compatibilité de l'API JSON et du protocole agent/central (`src/http/protocol.rs`).
- **Dépendances** : éviter d'ajouter un crate sans justification forte ; garder les fichiers concis (~400 lignes max).

## Frontend (`static/`)
- **Aucun bundler, aucun CDN** : toutes les libs sont dans `static/vendor/`.
- **Alpine.js build CSP strict** : dans les attributs HTML, pas de `?.`, pas de fonctions fléchées, pas d'affectations multiples ni de globals JS.
- **Zéro `innerHTML` / `x-html`** sur des données externes : utiliser `x-text` ou le helper DOM `el()` (`static/js/lib/format.js`).
- **Erreurs API structurées** : ne jamais parser des phrases d'erreur côté JS pour piloter l'UI (utiliser des champs/codes structurés sur `ApiError`).
- **Interface en français** ; ne pas dupliquer le montage de fragments live (`x-include`) entre mobile et desktop.
- **Tailwind** : `static/css/tailwind.css` est généré (gitignored). Si de nouvelles classes sont ajoutées, vérifier la compilation avec `scripts/css.sh`.

## Vérifications avant fin de tâche
```sh
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```
