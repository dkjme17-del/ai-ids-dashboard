# AI-IDS Dashboard

Dashboard de détection d'intrusion réseau : interface React/Vite modulaire, moteur hybride **XGBoost + IsolationForest** entraîné sur **CICIDS2017** et baseline réelle, mémoire comportementale **60 s par IP**, boucle d'**Active Learning** analyste, explications **SHAP** et analyse en français par **Gemini** (optionnel) ou **Ollama local** (repli).

![Aperçu AI-IDS Dashboard](screenshots/linkedin_2_dos_shap_resolution.png)

**État actuel : pilote hybride (rejeu CICIDS2017 + écoute temps réel `--live-wifi` / PCAP).** Par défaut, le flux rejoue le jeu de test CICIDS2017 avec IP **synthétiques** et actions **simulées**. Vous pouvez également **écouter votre interface réseau en direct** (`python backend/live_sniff.py --live-wifi`), **uploader une capture Wireshark/tcpdump (`.pcap`, jusqu'à 25 Mo)** depuis l'interface, corriger les faux positifs en un clic (*Active Learning*), puis **ré-entraîner le double moteur** adapté à votre réseau (`profile_and_retrain.py`). Aucune action système (iptables/kill) n'est exécutée automatiquement sur l'hôte.

## Architecture

```
MachineLearningCVE/*.csv               Captures réseau (.pcap / live_sniff.py)
        │  prepare_data.py                             │  flow_meter.py (69 features)
        ▼                                              ▼
backend/artifacts/dataset.npz ──► train.py / profile_and_retrain.py ──► model.joblib + metrics.json
                                                                               │
                                                                               ▼
Navigateur ──► nginx (React modulaire + proxy /api, token injecté) ──► FastAPI ──► ids_core.py
                                                                                   │
                                                                   Gemini (opt.) ──┤
                                                                   Ollama local ───┤
                                                                   template SHAP ──┘
```

En local, Vite proxyfie `/api` vers le backend et lit `API_TOKEN` côté serveur Node : le token n'est jamais inclus dans le bundle.

## Données

- Source : **CICIDS2017** (`MachineLearningCVE/`, 8 CSV, 2 830 743 flux, 78 variables).
- Lecture en `latin-1`, colonnes nettoyées, `inf`/`NaN` supprimés, `Fwd Header Length.1` retiré, colonnes constantes retirées.
- Mapping des 15 libellés d'origine vers 5 classes :

| Classe | Libellés CICIDS |
| --- | --- |
| Normal | BENIGN |
| DoS | DDoS, DoS Hulk, DoS GoldenEye, DoS slowloris, DoS Slowhttptest, Heartbleed |
| Probe | PortScan |
| R2L | FTP-Patator, SSH-Patator, Bot, Web Attack Brute Force, Web Attack XSS |
| U2R | Infiltration, Web Attack Sql Injection |

- Échantillonnage : 180 k Normal, 80 k DoS, 30 k Probe, **tous** les R2L et U2R.
- Résultat : **307 344 flux × 69 variables**, split stratifié 70/15/15 (215 140 / 46 102 / 46 102).

## Performances du modèle (jeu de test)

Mesures réelles dans `backend/artifacts/metrics.json` :

| Métrique | Valeur |
| --- | --- |
| Accuracy | 0,999 |
| Balanced accuracy | 0,949 |
| F1 macro | 0,949 |
| F1 pondéré | 0,999 |
| Attaque vs normal (F1) | 0,999 |
| ROC AUC (attaque) | 1,000 |

Par classe (split test) : Normal F1 0,999 · DoS 1,000 · Probe 0,998 · R2L 0,996 · **U2R 0,750 (8 flux en test)**.
Sur les **57 flux U2R complets en validation croisée stratifiée 5-fold**, le modèle atteint **Précision 0,920 · Rappel 0,807 · F1 0,860**.

### Calibration & garde-fous opérationnels

Pour limiter les faux positifs hors laboratoire :
- **Seuils de confiance calibrés (F0.5 sur validation)** : `DoS 0,92` · `Probe 0,84` · `R2L 0,85` · `U2R 0,86`. Toute détection sous son seuil est marquée **« À vérifier »** (`low_confidence: true`), rétrogradée en sévérité `LOW`, et ses actions automatiques sont suspendues.
- **Human-in-the-loop sur U2R** : en raison de la rareté de la classe (57 flux dans CICIDS2017) et de l'impact des actions hôtes (isolation machine), toutes les actions `U2R` exigent une validation manuelle de l'analyste (`auto: false`).

Ces scores de laboratoire ne dispensent pas d'un profilage sur le réseau cible via `profile_and_retrain.py` (voir « Trafic réel & Ré-entraînement »).

## Déploiement Docker (pilote on-prem)

Prérequis : Docker + Docker Compose, les artefacts `backend/artifacts/` présents (`dataset.npz`, `model.joblib`, `model_meta.json`, `meta.json`). Si `dataset.npz` manque, lancer d'abord la préparation (section « Développement local »). Le moteur charge ces fichiers au démarrage : s'il en manque un, le backend s'arrête et `depends_on` empêche le frontend de démarrer.

```powershell
Copy-Item .env.example .env
# Générer un token solide et le placer dans API_TOKEN :
[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLower()
notepad .env

docker compose up -d --build
docker compose ps
docker compose logs -f backend
```

Compose refuse de démarrer si `API_TOKEN` est vide. Ouvrir **http://localhost:8080**. Le port du backend n'est **pas publié** : seul nginx est accessible, et il injecte `X-API-Token` vers l'API. Pour exposer le dashboard hors du poste, le placer derrière un VPN ou un reverse proxy authentifiant (voir « Sécurité »).

Ollama doit tourner sur l'hôte (`ollama serve`, `ollama pull qwen3:8b`). Depuis le conteneur, il est joint via `http://host.docker.internal:11434` (configuré par Compose, y compris sous Linux). Sans Ollama ni clé Gemini, l'explication de secours SHAP + règles reste disponible.

## Développement local

### Backend

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt

Copy-Item .env.example .env
# Éditer .env : API_TOKEN, et GEMINI_API_KEY seulement si nécessaire.

.\.venv\Scripts\python prepare_data.py   # ~3 min, écrit artifacts/dataset.npz
.\.venv\Scripts\python train.py          # ~40 s, écrit model.joblib + metrics.json
.\.venv\Scripts\python -m uvicorn api:app --host 127.0.0.1 --port 8000
```

### Frontend

```powershell
npm install
npm run dev
```

Ouvrir http://localhost:5173. Vite lit `backend/.env` pour ajouter le token au proxy ; si le token est absent, l'authentification est désactivée côté backend (mode développement uniquement).

### Tests

```powershell
cd backend
.\.venv\Scripts\pip install -r requirements-dev.txt
.\.venv\Scripts\python -m pytest
cd ..
npm test
npm run lint
npm run build
```

- **Backend (`pytest`, 20 tests)** : authentification, 401/413/429, `/ready`, contrat `/explain`, ingestion binaire `.pcap` / rejet `.pcapng`, filtre anti-fragments TCP `FIN/ACK`, corrélation de scan lent 60 s, feedback analyste (`/feedback`), historique complet (`limit=0` & `since_id`), calibration des seuils & garde-fou U2R, validation de configuration et logs JSON structurés.
- **Frontend (`node --test`, 10 tests)** : client HTTP (`ApiError`, `X-Request-ID`, upload PCAP), invariants de seuils/actions et rendu des composants React modulaires (`HeaderBar`, `StatsStrip`, `AlertTable` avec filtres/CSV, `AlertInspector` avec contexte 60 s / `IForest` / feedback, `ResolutionPanel`, `App`).

## API

Toutes les routes `/api/*` exigent `X-API-Token: <token>` ou `Authorization: Bearer <token>` **quand `API_TOKEN` est défini**. `API_TOKEN` est obligatoire avec `APP_ENV=production`. `/healthz` et `/ready` restent publics pour les sondes.

| Méthode | Route | Auth | Rôle |
| --- | --- | --- | --- |
| GET | `/healthz` | non | liveness (processus vivant) |
| GET | `/ready` | non | readiness (modèle chargé) |
| GET | `/api/health` | oui | état des modèles (`XGBoost` + `IsolationForest`), du flux, de Gemini et d'Ollama |
| GET | `/api/alerts?limit=0&since_id=...` | oui | historique complet des alertes (jusqu'à 10 000, ou delta incrémental) |
| GET | `/api/alerts/{id}` | oui | détail d'une alerte |
| POST | `/api/alerts/{id}/explain` | oui | explication LLM (cache par alerte) |
| POST | `/api/alerts/{id}/feedback` | oui | boucle *Active Learning* (`false_positive` ou `confirmed_threat`) |
| GET | `/api/stats` | oui | compteurs globaux et par type |
| POST | `/api/actions` | oui | exécute une action (simulée) |
| POST | `/api/control` | oui | pause / reprise du flux |
| POST | `/api/reset` | oui | remet compteurs et alertes à zéro |
| POST | `/api/pcap` | oui | analyse une capture `.pcap` binaire (max `MAX_PCAP_MB`, 25 Mo par défaut) |
| GET | `/api/pcap/export` | oui | exporte les flux réels capturés (JSON) pour le profilage Phase 2 |

Exemple :

```powershell
curl.exe -H "X-API-Token: $env:API_TOKEN" http://127.0.0.1:8000/api/alerts?limit=5
```

Le flux rejoue le jeu de test dans un ordre aléatoire, une alerte toutes les 1,2 s. Chaque alerte contient le type prédit, la confiance, les 8 contributions SHAP principales (calculées avec `pred_contribs` de XGBoost, sans la librairie `shap`) et les actions proposées.

## Configuration

| Variable | Défaut | Rôle |
| --- | --- | --- |
| `APP_ENV` | `development` | `production` impose un token fort et désactive `/docs` |
| `API_TOKEN` | vide | token partagé ; vide = auth désactivée (interdit en production) |
| `CORS_ORIGINS` | localhost 5173/4173 | origines autorisées, séparées par des virgules ; vide en Docker (même origine) |
| `RATE_LIMIT_PER_MINUTE` | `300` | requêtes par client et par minute |
| `EXPLAIN_RATE_LIMIT_PER_MINUTE` | `6` | limite spécifique aux explications LLM |
| `MAX_PCAP_MB` | `25` | taille maximale d'un fichier `.pcap` uploadé (1–100 Mo, aligné avec Nginx) |
| `TRUST_PROXY` | `false` | lire `X-Forwarded-For` (activé par Compose, backend non publié) |
| `GEMINI_API_KEY` | vide | active Gemini ; **vide = 100 % local** |
| `GEMINI_MODEL` | `gemini-3.8-flash` | modèle Gemini |
| `GEMINI_TIMEOUT` | `60` | timeout de l'appel Gemini (5–300 s) |
| `OLLAMA_URL` | `http://127.0.0.1:11434` | endpoint Ollama (Docker : `host.docker.internal`) |
| `OLLAMA_TIMEOUT` | `120` | timeout Ollama (5–600 s) |
| `LOG_LEVEL` | `INFO` | niveau des logs JSON applicatifs |
| `DASHBOARD_PORT` | `8080` | port publié par Compose |

## Sécurité du pilote

- **Token de service**, pas une authentification utilisateur : pas de comptes, pas de RBAC, pas d'audit persistant. En Docker, nginx injecte le token ; toute personne qui atteint le dashboard peut donc utiliser l'API. À placer derrière un VPN / reverse proxy SSO.
- **Pas de TLS** dans Compose : terminer TLS au reverse proxy.
- Rate limiting en mémoire (un seul processus) ; redémarrage = remise à zéro.
- Logs JSON sur stdout (méthode, chemin, statut, durée, client, request ID), sans token ni corps de requête. `X-Request-ID` est renvoyé au client.
- Backend en utilisateur non-root, système de fichiers read-only, `cap_drop: ALL`, aucune publication de port.
- Documentation OpenAPI désactivée en production.
- **Confidentialité LLM** : sans `GEMINI_API_KEY`, rien ne sort du réseau (Ollama local). Avec Gemini, les indicateurs SHAP, le type, le port et une IP **synthétique** partent chez Google ; à valider avant tout usage sur des données réelles. Le token et la clé ne sont jamais renvoyés au frontend.
- Le frontend charge les polices Google Fonts : à remplacer par des polices locales si le pilote est totalement isolé d'Internet.

## LLM : Gemini optionnel, Ollama en repli

Ordre : **Gemini (si clé) → Ollama → template SHAP + règles**. Le champ `llm_source` renvoyé par `/explain` indique le fournisseur et la durée (ex. `Gemini gemini-3.8-flash (2.1s)`).

- **Gemini** : REST `generateContent`, timeout 60 s par défaut. La clé part dans `x-goog-api-key` et n'est jamais loguée. `thinkingBudget: 0` est demandé pour les modèles Flash ; en cas de refus, l'appel est retenté sans ce paramètre. Sortie plafonnée à 400 tokens.
- **Ollama** : modèles préférés `qwen3:8b` puis `qwen2.5-coder:7b`. `think: false` est envoyé à qwen3 (sinon le raisonnement vide la réponse).
- Sur ce poste (12 vCPU, sans GPU), la première explication Ollama prend **~90 s**, puis ~0,01 s grâce au cache. Gemini répond en 18–45 s selon la génération. C'est pourquoi l'explication SHAP + règles s'affiche immédiatement et que le LLM est déclenché par un **bouton**, jamais automatiquement.
- En cas d'échec des deux fournisseurs, un texte de secours en français est renvoyé.

## Limites à assumer

- CICIDS2017 est une capture de laboratoire de 2017 : les scores proches de 100 % sont attendus et **ne garantissent pas** les performances en production.
- Dataset **anonymisé** : aucune IP réelle. Les adresses affichées sont synthétiques (plages documentaires `10.x`, `203.0.113.x`, `198.51.100.x`, `192.0.2.x`).
- Mapping 5 classes simplifié (Web Attack classé R2L sauf injection SQL, Heartbleed classé DoS).
- **U2R** ne compte que 57 flux (8 en test) : métrique non fiable, à exclure des actions automatiques.
- Le rejeu est un flux de test, pas une capture live. Une mise en production exigerait extraction de features type CICFlowMeter/Zeek/Suricata et une validation sur le réseau cible.
- Les actions (iptables, kill, honeypot…) sont **simulées** : aucune commande n'est exécutée.
- Alertes en mémoire : pas de persistance, pas de cycle de vie (acquittement, clôture), pas de sauvegarde.
- Un seul worker uvicorn : un appel `/explain` long sérialise les suivants (`llm_lock`) ; prévoir une file asynchrone avant montée en charge.
- Les explications LLM peuvent contenir des approximations ; le fallback SHAP + règles reste la référence.

## Avant un pilote sur trafic réel

1. Brancher une source réelle (pcap, Zeek, Suricata) et valider le mapping des 69 features.
2. Mesurer les faux positifs/jour et calibrer les seuils par classe.
3. Ajouter SSO/RBAC, audit, TLS et un reverse proxy authentifiant.
4. Persister alertes et actions (Postgres) et journaliser les décisions.
5. Remplacer le token injecté par une authentification utilisateur.
6. Valider confidentialité (Gemini), rétention, DPIA/RGPD et licence CICIDS.

## Trafic réel & Ré-entraînement hybride (Phase 1 → Phase 2)

1. **Analyse PCAP à la demande** : cliquez sur **« 📁 Analyser PCAP réel »** dans le dashboard (ou utilisez `python backend/live_sniff.py --pcap capture.pcap`) pour extraire les flux bidirectionnels et leurs 69 variables statistiques via `flow_meter.py` (zéro dépendance externe).
2. **Capture passive locale** : `python backend/live_sniff.py --duration-hours 24` journalise les flux réels du poste en JSONL quotidien (`backend/artifacts/live-features/`).
3. **Profilage & ré-entraînement hybride** : exportez les flux capturés depuis le bouton **« 📥 Exporter »** puis lancez :
   ```powershell
   cd backend
   .\.venv\Scripts\python profile_and_retrain.py --baseline captured_flows_*.json --keep-attacks
   ```
   Ce script remplace le trafic `Normal` de laboratoire par la baseline réelle de votre réseau tout en conservant les signatures d'attaques CICIDS2017.

## Fichiers utiles

- `backend/prepare_data.py` — préparation CICIDS2017.
- `backend/train.py` — entraînement XGBoost, calibration F0.5 des seuils, validation croisée 5-fold U2R.
- `backend/flow_meter.py` — parseur `.pcap` et extracteur des 69 features réseau sans dépendance tierce.
- `backend/live_sniff.py` — sniffer passif multi-OS et client CLI d'envoi PCAP.
- `backend/profile_and_retrain.py` — profilage statistique d'un réseau réel et ré-entraînement hybride.
- `backend/ids_core.py` — moteur : alertes, seuils calibrés, SHAP natif (`pred_contribs`), actions, LLM.
- `backend/api.py` — API FastAPI, auth, rate-limit, ingestion PCAP (`/tmp`), logs JSON.
- `backend/tests/` & `tests/` — suites de tests automatisés backend (`pytest`) et frontend (`node --test`).
- `src/App.jsx`, `src/components/`, `src/constants.js`, `src/api.js` — interface React modulaire et client HTTP.
- `docker/` + `docker-compose.yml` — déploiement on-prem durci (`read_only`, `cap_drop: ALL`).
- `backend/artifacts/` — dataset, modèle, seuils calibrés et métriques générés.
