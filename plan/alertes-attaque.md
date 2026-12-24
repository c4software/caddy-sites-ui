# Alertes d'attaque : seuils dans la page, envoi par webhook (Slack ou Home Assistant)

Objectif : être prévenu quand un serveur subit une attaque, sans garder la page ouverte. Les seuils se règlent dans la page. L'envoi passe par **un webhook par central** : Home Assistant à la maison (qui relaie vers Telegram), Slack au travail.

## Ce qui existe déjà, et ce qu'on en tire

- **Des alertes ont existé (0.2/0.3, `41b9c72`) puis ont été retirées (`083f4f2`)**, au motif que prévenir est le travail de l'outil de supervision. `/api/status` les a remplacées. On ne revient pas sur ce choix pour les pannes, les 5xx et les certificats : ils restent dans `/api/status`. On ajoute seulement ce qu'une supervision ne couvre pas simplement : l'attaque, envoyée sans outil tiers (cas de Slack).
- **Les compteurs existent** : `agg.hosts` (par hôte et par minute : total, refusées) et `agg.recent` (20 000 dernières requêtes, avec adresse et statut). Un seul ajout dans le suivi des journaux : `Agg.minutes`, le total du serveur par minute (un `Bucket`, 24 h, élagué comme les autres). La somme des hôtes ne suffit pas : `agg.hosts` garde 2 000 hôtes, et un flood avec des en-têtes `Host` inventés évince ses propres compteurs. `refused_5min` et `errors_5min` de `/api/status` ont ce défaut aujourd'hui : ils liront aussi ce total.
- **CrowdSec** : `Lapi` et `bans_of` existent.
- **Envoi** : `ureq` est déjà utilisé par le central (OIDC). Aucun nouveau crate.
- **Écarté : les plugins de notification de CrowdSec** (`slack`, `http`). Ils ne voient que ses décisions, se règlent en YAML sur chaque serveur, et ne donnent ni seuil dans la page ni vue des refus de Caddy.

## Décision principale : l'agent mesure, le central décide et envoie

| | Dans l'agent | **Dans le central (retenu)** |
|---|---|---|
| Réglage | à refaire sur chaque serveur | une seule fois |
| Secret (URL du webhook) | dans `caddy-sites-ui.json`, donc **poussé sur la forge par les sauvegardes** | `STATE_DIR/alerts.json` en 0600, hors sauvegardes |
| Sortie Internet | chaque agent | le central seul |
| Central arrêté | alerte quand même | pas d'alerte (limite acceptée) |

Conséquence : « rien ne tourne quand personne ne regarde » reste vrai **tant que les alertes sont désactivées** (le défaut). Activées, le central lit chaque agent une fois par minute. Cette lecture n'appelle pas `touch()` : elle ne réveille ni les contrôles des agents, ni ceux des cibles, ni les sauvegardes.

## Règles

Une fenêtre commune (5 min par défaut, de 1 à 15 : autant de minutes pleines, plus celle en cours, comme `/api/status`). Chaque règle est évaluée **par serveur**, avec les mêmes seuils pour tous. `0` désactive une règle.

| Règle | Mesure sur la fenêtre | Défaut |
|---|---|---|
| `refused` | requêtes refusées, tous hôtes (0, 403, 429 : `Bucket.blocked` de `Agg.minutes`) | 500 |
| `address` | requêtes en échec d'une même adresse **publique** (0 et 4xx, sauf 401) | 200 |
| `bans` | adresses distinctes bannies par CrowdSec (décisions `ban` d'`origin` `crowdsec`) | 10 |
| `traffic` | requêtes en tout (`Bucket.total` de `Agg.minutes`) | 20 000 (environ 60 par seconde) |

- `traffic` est active par défaut : c'est la seule règle qui voit un flood servi normalement (200) ou qui fait tomber une cible (5xx). Son défaut est aussi le nombre de requêtes gardées dans `agg.recent` : quand `address` commence à perdre des requêtes, `traffic` a déjà pris le relais. Un site très fréquenté relève ce seuil d'après la mesure affichée.
- 401 exclu : une connexion normale à un registre Docker ou à une API commence par un 401.
- Seules les décisions du moteur comptent (`crowdsec`) : un ban à la main (`cscli`), une liste importée (`cscli-import`, `lists`) ou la console n'est pas une attaque.
- Les adresses de « Sans limite de débit » sont ignorées par `address` (sortie d'un bureau, par exemple).
- La page montre, à côté de chaque seuil, **la mesure actuelle de chaque serveur**, lue à l'ouverture de l'onglet même si les alertes sont désactivées : on choisit un seuil d'après son trafic réel.

**Cadence d'envoi**
- Une alerte part au franchissement, puis au plus une fois par **délai de rappel** (60 min par défaut, de 5 à 1440) tant que le seuil est dépassé, ou s'il l'est de nouveau.
- La clé est `(serveur, règle)`, jamais l'adresse : un botnet qui change d'adresse n'envoie pas un message par adresse. Un délai unique par serveur serait plus simple, mais un banal scanner (`address`) rendrait alors muet un vrai flood pendant une heure. Au pire : 4 messages par serveur et par délai.
- Les règles franchies au même tour pour un serveur font **un seul message**.
- Le délai ne démarre qu'après un envoi réussi. Un échec est retenté au tour suivant si le seuil est toujours dépassé ; aucune file.
- État en mémoire. Un redémarrage peut répéter une alerte en cours : accepté.
- Pas de message de fin d'attaque dans cette version.

## Agent : `GET /api/attack?minutes=5`

Lecture seule, sans état, sans vérification des cibles. `minutes` est ramené entre 1 et 15, ici comme au central :

```json
{
  "ready": true,
  "total": 5210, "refused": 1240,
  "refused_sites": ["cloud", "forge"], "total_sites": ["cloud"],
  "address": { "ip": "192.0.2.7", "country": "BR", "count": 640 },
  "bans": 12, "bans_error": ""
}
```

- `ready` faux pendant la relecture de l'historique : le central n'évalue pas.
- `refused_sites`, `total_sites` : les 3 sites au plus de requêtes refusées, et au plus de requêtes, par leur **nom de site** ; le message cite ceux de la règle franchie. Jamais l'en-tête `Host` : le client l'écrit, il n'a rien à faire dans un message Slack.
- `address` : l'adresse avec le plus de requêtes en échec, par un parcours de `agg.recent` qui commence à la même minute que les compteurs. Au-delà de 20 000 requêtes dans la fenêtre, le compte est un minimum. `country` est le code à deux lettres (`Event.cc`).
- Adresses « sans limite » : la liste seule, par une fonction `entries(app)` ajoutée à `service/unlimited.rs` (sans l'analyse des protections), comparée avec `util::net::Range` et `unmapped`.
- `bans` : `null` sans CrowdSec. Nouvelle méthode `Lapi::recent_bans(minutes)` : `/v1/alerts?has_active_decision=true&include_capi=false&limit={MAX_ALERTS}&since=<n>m` (sans `limit`, la LAPI s'arrête à 100), puis `bans_of`, en comptant chaque adresse une fois. Appelée dans `spawn_blocking`, comme les autres lectures de la LAPI. **Vérifié dans le code de CrowdSec 1.8.3** : `since` porte sur `started_at` (début de l'activité), pas sur l'heure du ban. Un scénario lent peut donc être manqué ; acceptable pour détecter un pic. LAPI en panne : `bans: null` et `bans_error`, les autres règles continuent.
- Le compte par site de `status.rs` est sorti dans `service/traffic.rs` et partagé, plutôt que copié.
- Protocole inchangé (`API = 1`, route ajoutée). Un agent plus ancien répond 404 : la page affiche « agent à mettre à jour », les autres serveurs continuent. `proxy::get_json` réduit aujourd'hui ce 404 à un texte : sa lecture passe dans une fonction interne dont l'erreur porte aussi le `StatusCode`, `get_json` gardant sa signature. Un agent incompatible n'est pas lu (même contrôle que `one_status`) ; il est revérifié d'abord avec `check`, qui n'appelle pas `touch()`, dans la fonction de lecture commune à la boucle et à la page : sinon, central inutilisé, un agent mis à jour resterait ignoré.

## Central : `src/central/alerts/`

- `mod.rs` : la boucle (1 min, `MissedTickBehavior::Delay`) et l'état. Alertes désactivées : elle attend un `Notify`, sans tic. Agents lus en parallèle (15 s au plus). L'état est porté par `Central`.
- `settings.rs` : `STATE_DIR/alerts.json`, écrit par `write_private` ; en mémoire, l'URL est un `config::Secret`. Une seule fonction vérifie l'URL pour un format ; elle sert à l'enregistrement, à l'essai et à la lecture du fichier (une URL absente y est normale tant que les alertes sont désactivées). Fichier illisible : alertes désactivées, dit au journal et dans la page.
- `send.rs` : corps du message et envoi (`ureq` dans `spawn_blocking`, 10 s, `redirects(0)`).
- `api.rs` : les routes.

La décision (`evaluate(mesure, réglages, derniers envois, maintenant) -> règles franchies`) va dans `domain/alerts.rs` : pure, testée sans réseau.

**Routes** (mêmes accès que `/api/backup/*` : la session de la page, jamais un jeton)
- `GET /api/alerts` : réglages, `url_set` et l'hôte du webhook (**jamais l'URL**, qui est un secret), dernier envoi et dernière erreur par serveur.
- `GET /api/alerts/measures?minutes=5` : mesure de chaque serveur, lue à la demande. Route à part : un agent lent ne retarde pas l'affichage des réglages, et la boucle n'a aucune mesure à garder.
- `PUT /api/alerts` : enregistre. `url` absent : l'URL enregistrée est gardée, si elle convient au format demandé. Activer sans URL est refusé.
- `POST /api/alerts/test` : `{ format, url }` ; envoie un message d'essai sans rien enregistrer. `url` absent : celle enregistrée, revérifiée pour le format demandé. Un seul essai à la fois (sémaphore porté par `Central`).

**Deux formats, une URL**
- **Slack** : `{ "text": "…" }`, avec `&`, `<` et `>` échappés. URL en `https://hooks.slack.com/` seulement (hôte exact, port par défaut).
- **Home Assistant** : `{ "title", "message", "server", "rules": ["refused"], "test": false, "ts" }`. `http` accepté (réseau local). Chemin imposé : `/api/webhook/<id>`, ou `https://hooks.nabu.casa/<id>` (hôte exact, port par défaut), `<id>` non vide et d'un seul segment ; une faute de copie se voit tout de suite, et le central ne peut pas servir à appeler autre chose. L'automatisation n'a qu'à relayer `trigger.json.message` vers Telegram ; `rules` et `server` permettent de filtrer. L'exemple du README mettra `parse_mode: plain_text` : dans le Markdown de Telegram, un `_` dans un nom de site peut faire refuser le message.

Exemple de message :

```text
🛡️ Attaque probable sur maison (5 dernières minutes)
• 1240 requêtes refusées (seuil 500), surtout : cloud, forge
• 192.0.2.7 (BR) : 640 requêtes en échec (seuil 200)
```

**Sécurité**
- L'URL n'apparaît ni dans une réponse, ni dans le journal, ni dans une erreur : `ureq::Error` contient l'URL, on n'en garde que le code HTTP ou `Transport::kind()`.
- URL refusée si elle contient un identifiant (`user:pass@`), un autre schéma que `http`/`https`, ou plus de 2 000 caractères.
- Le corps de la réponse du webhook n'est jamais renvoyé à la page. Les adresses privées restent permises au format Home Assistant : il est sur le réseau local.
- Sans connexion (`AUTH=off`, ou un seul serveur sans compte), ces routes sont ouvertes à qui joint le central, comme toutes les autres : il peut déjà réécrire le Caddyfile. L'en-tête `x-requested-by` bloque toujours un autre site. À dire dans le README.
- Les valeurs reçues d'un agent sont vérifiées par le central avant d'entrer dans un message : adresse relue comme `IpAddr`, pays sur deux lettres ASCII majuscules, noms de site bornés et sans caractère de contrôle.

## Page : onglet « Alertes » des réglages

- Réglage du central : visible aussi en « Tous les serveurs » (`SETTINGS_TABS` et `serverTabId`, chargement dans `openSetTab`, et dans `settingsEnter` si l'onglet est déjà ouvert, hors de la branche `allMode`).
- Activer, format (Slack ou Home Assistant), URL (champ vide avec « enregistrée : hooks.slack.com »), fenêtre, délai de rappel, les 4 seuils avec la mesure actuelle, **Envoyer un essai**, **Enregistrer**.
- État : dernier envoi, dernière erreur, serveurs non lus.
- L'essai affiche « Envoyé : vérifiez la réception ». Home Assistant répond 200 même si l'identifiant du webhook n'existe pas, ou si le webhook est réservé au réseau local (`local_only`) et que le central n'y est pas : un 200 ne prouve pas la réception.
- `static/js/state/alerts.js` et `static/views/parts/settings-alerts.html`, chargé comme `settings-acme.html`.

## Tests

- `domain/alerts.rs` : seuil juste atteint, `0`, rappel avant et après le délai, règles indépendantes (`address` déjà envoyée ne retient pas `traffic`), serveurs indépendants, `bans` à `null`.
- Agent : fenêtre, flood en 200 vu par `traffic`, flood de plus de 2 000 `Host` inventés compté en entier, ban importé non compté, 401 exclu, adresses privées et « sans limite » exclues, hôte inventé absent de la sortie, `ready` faux.
- Central, avec un faux agent et un faux webhook locaux : un seul message pour deux règles, échec puis nouvel essai, agent en 404, URL absente des réponses et des erreurs, redirection non suivie, URL Slack d'un autre hôte et chemin Home Assistant invalide refusés, changement de format avec l'ancienne URL refusé, agent incompatible puis mis à jour, essai avec l'URL enregistrée, jeton refusé sur `/api/alerts` quand une connexion est réglée.
- Alertes désactivées et onglet fermé : aucun appel à l'agent. Activées : `in_use()` reste faux.

## Livraison

1. Agent : `Agg.minutes` (et `/api/status` dessus), `/api/attack`, compte par site partagé.
2. Central : décision, boucle, envoi, routes.
3. Page, puis README (« caddy-sites-ui sends no alerts » et « Nothing runs while nobody looks » à corriger ; exemple d'automatisation Home Assistant vers Telegram).
4. `cargo clippy`, `cargo test`, `scripts/css.sh`, relecture du code par agy, publication.
5. Déploiement : **agents d'abord**, puis le central. Ensuite, webhook et automatisation côté Home Assistant, et webhook entrant côté Slack.

## Hors périmètre

Plusieurs destinations, seuils par serveur, message de fin, historique des alertes, Telegram en direct, alertes de panne ou de certificat, blocage automatique (c'est le rôle de CrowdSec). Le format enregistré permet d'ajouter des seuils par serveur plus tard sans migration.
