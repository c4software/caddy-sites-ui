# Plan de correction — Architecture & qualité du code

Ce plan reprend les éléments identifiés lors de l'audit, organisés en **4 phases indépendantes** (de l'impact le plus fort au plus léger), avec une section d'éléments volontairement laissés en option pour éviter les refontes risquées sans gain immédiat.

Les modifications préservent la compatibilité descendante de l'API JSON et du protocole agent/central (`src/http/protocol.rs`), ainsi que le passage strict de `cargo clippy --locked --all-targets -- -D warnings` et `cargo test --locked`.

---

## Phase 1 — Erreurs structurées API / Frontend (supprimer le couplage au texte français)

**Objectif** : éliminer le matching fragile de préfixes de phrases françaises dans `errorTab(msg)` (`static/js/state/editor.js:242-258`).

1. **`src/http/error.rs`** :
   - Étendre `ApiError` avec un champ optionnel `section: Option<&'static str>` (ou un constructeur dédié `bad_section(section, msg)`), sérialisé en JSON dans `"section"` uniquement lorsqu'il est présent (`#[serde(skip_serializing_if = "Option::is_none")]`) afin de rester 100 % rétrocompatible avec les clients existants (`{ error, detail }`).
2. **`src/domain/sites/spec.rs` & `src/domain/ports.rs`** :
   - Introduire un type `ValidationError { pub section: &'static str, pub message: String }` (avec sections stables : `"site"`, `"access"`, `"paths"`, `"options"`, `""`) retourné par `SiteSpec::check`, `Port::normalized` et `ports::check`.
   - Adapter `src/agent/api/sites.rs` et `src/agent/api/ports.rs` pour propager `section` dans `ApiError`.
3. **`static/js/lib/api.js` & `static/js/state/editor.js`** :
   - Exposer `e.section` sur l'erreur renvoyée par `api()`.
   - Simplifier `errorTab(err)` pour lire directement `err.section` (avec fallback vide si absent).
4. **Tests** :
   - Ajouter des tests unitaires vérifiant que chaque règle de validation renvoie la bonne `section`.

---

## Phase 2 — Architecture & propreté Backend Rust

**Objectif** : supprimer la dépendance circulaire entre couches, éliminer les allocations/raccourcis inutiles et factoriser les petites duplications.

1. **Casser la dépendance circulaire `config` ↔ `infra`** :
   - Déplacer les types de configuration pure `Endpoint` (Docker) et `LapiCfg` (CrowdSec) dans `src/config.rs` (ou un sous-module `config`), et les faire importer par `src/infra/docker.rs` et `src/infra/crowdsec.rs`.
   - Remplacer `axum::http::Uri` dans `src/config.rs:211` par `url::Url` (déjà dépendance directe) pour retirer le couplage `config` → `axum`.
   - Rapatrier les lectures directes d'environnement (`AGENT_READONLY` dans `src/agent/mod.rs:66-67`, `AUTH` dans `src/central/mod.rs:223`) dans `Config::from_env()`.
2. **Nettoyages ciblés** :
   - **Détection `root`** : remplacer `std::fs::metadata("/proc/self")` dans `src/infra/caddy.rs:79-82` par un helper commun dans `src/util/` basé sur `libc::geteuid() == 0` (comme `src/central/mod.rs:190`).
   - **MCP** :
     - Dans `src/central/mcp/tools.rs:210`, remplacer l'allocation des 21 schémas JSON complets (`tools(true, true)`) par un `matches!` sur un `const` des noms d'outils connus ; supprimer la ligne redondante `let mut update_props = update_props;` (`src/central/mcp/tools.rs:114-115`).
     - Dans `src/central/mcp/mod.rs:116-124`, supprimer `unreachable!()` en retournant directement `(name, id)` depuis le `match`.
   - **Sémaphores globaux** : déplacer `SEARCHING` (`src/agent/api/traffic.rs:70`) sur `App` et `CHECKING` (`src/central/auth/http.rs:18`) sur `Auth`/`Central` pour éviter l'état global caché entre tests.
   - **Factorisations légères** :
     - Extraire `caddyfile::global(nodes)` utilisé par `src/domain/blocks.rs:92-94` et `src/domain/ports.rs:196-198`.
     - Centraliser les constantes `"x-requested-by"` / `"caddy-sites-ui"` et la limite de body `1 << 20` / timeout `15s` dans `src/http/security.rs`.
     - Replacer `PREVIEWS`/`preview()` au bon endroit dans `src/agent/api/mod.rs:10-22` et retirer le `Some(...)` superflu dans `src/agent/api/overview.rs:76`.
     - Simplifier `src/domain/sites/inspect.rs:114-122` pour dériver les `features` directement depuis `SiteSpec` (sans aller-retour `render()` → `parse()` → `scan()`, validé par tests).

---

## Phase 3 — Correctifs & propreté Frontend

**Objectif** : corriger les petits bugs/inefficacités repérés et nettoyer le code mort.

1. **Propager `AbortSignal` en `allMode`** :
   - Ajouter un paramètre optionnel `signal` à `apiAll(url, servers, { signal })` dans `static/js/lib/api.js:29-33` en combinant `AbortSignal.any([AbortSignal.timeout(20000), signal])` (avec fallback si `signal` est absent) et le passer depuis `static/js/state/feed.js:99-102`.
2. **Éviter le double montage de `site-log.html`** :
   - Dans `static/views/site.html:171-173`, utiliser une seule instance du panneau de logs (positionnée en overlay mobile et en panneau latéral en `xl:` via classes CSS Tailwind) afin de ne pas dupliquer le rendu temps réel des 100 lignes.
3. **Corrections & nettoyage mineurs** :
   - Passer `stSite` à `upHealth(u, stSite)` et `healthTitle(u, stSite)` dans `static/views/site.html:39`.
   - Supprimer l'import inutilisé `navigate` dans `static/js/state/stats.js:8`.
   - Replacer/supprimer les 4 commentaires JSDoc orphelins (`static/js/state/core.js:11`, `static/js/state/stats.js:121`, `static/js/state/certs.js:68`, `static/js/state/settings.js:302`).
   - Rendre explicite le paramètre de dépendance dans `syncValue(el, v, _dep)` (`static/js/state/settings.js:316`) pour clarifier l'appel de `static/views/sites.html:12`.

---

## Phase 4 — Durcissement CI & Docker

**Objectif** : sécuriser les permissions CI, tester le build CSS/Docker dès les PR et alléger le contexte Docker.

1. **`.github/workflows/build.yml`** :
   - Passer les permissions top-level à `contents: read` uniquement et restreindre `packages: write` aux jobs `image` et `merge`.
   - Ajouter dans le job `test` une vérification de la compilation Tailwind (`docker build --target css .`) ou un job léger de build Docker sans push sur PR / `main`.
   - Corriger les substitutions non quotées sur `docker buildx imagetools create` (`.github/workflows/build.yml:167-168`) avec un tableau bash.
2. **`.dockerignore`** :
   - Exclure `docs`, `examples`, `tests`, `README.md`, `plan`.

---

## Éléments laissés volontairement hors périmètre (optionnels)

- **Remplacement du client HTTP minimaliste dans `src/infra/docker.rs` et suppression de `ureq`** : unifier sur `hyper-util` (avec support Unix socket) est faisable, mais touche OIDC, CrowdSec, GeoIP et Docker.
- **Refonte de l'architecture d'état Alpine (`compose()`)** : les 13 slices fusionnées restent lisibles à cette taille (~3 000 lignes JS) ; passer à des `Alpine.store()` séparés toucherait les 23 templates HTML.
- **Pinning des images de base / Actions par SHA** : renforce la supply-chain mais demande Renovate/Dependabot pour ne pas figer les correctifs de sécurité.

---

## Vérification prévue après exécution

- `cargo clippy --locked --all-targets -- -D warnings`
- `cargo test --locked`
- Vérification de la compilation Tailwind (`scripts/css.sh`) et revue manuelle des templates modifiés (`site.html`, `sites.html`).
