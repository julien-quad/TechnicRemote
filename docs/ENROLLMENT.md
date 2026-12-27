# TechnicRemote — Enrôlement Tailscale automatique

Ce fork de TailRemote ajoute un module d'enrôlement : **installer l'application
sur un PC suffit pour qu'il rejoigne le tailnet Tailscale**, sans installer ni
configurer Tailscale à la main, sans identifiant. Désinstaller l'application
retire automatiquement la machine du tailnet.

## Vue d'ensemble

| Composant | Rôle | Code |
|---|---|---|
| Client d'enrôlement (Windows / Linux / macOS) | s'inscrit au serveur, exécute `tailscale up` avec une clé à usage unique, envoie un heartbeat, se retire à la désinstallation | `windows/host/Enroll.cpp`, `linux/src/tr_enroll.c`, `macos/Sources/TailRemote/Enrollment.swift` |
| Serveur d'enrôlement (Go) | détient le token API Tailscale, crée les clés d'auth à usage unique, tient le registre des machines, purge les machines disparues | `server/` |
| Heartbeat | preuve de vie toutes les 15 min ; sans nouvelles pendant 24 h, la machine est retirée du tailnet | par OS (tâche planifiée / timer systemd / LaunchDaemon) |

## Cycle de vie d'une machine

1. **Installation** : le programme d'installation appelle `enroll` avec l'URL du
   serveur et la clé maîtresse. Le module installe le client Tailscale s'il
   manque, obtient une clé à usage unique du serveur d'enrôlement, exécute
   `tailscale up --authkey=... --hostname=<pc>` et enregistre son identité de
   device localement.
2. **Fonctionnement** : tant que l'application est installée, un heartbeat part
   toutes les 15 minutes — la machine reste dans le tailnet sans limite de
   durée. Elle est joignable par son adresse Tailscale (`100.x.y.z` ou son nom
   MagicDNS), et visible depuis toute autre machine du même tailnet — donc de
   tout PC où TechnicRemote est installé.
3. **Désinstallation** : le désinstallateur appelle `leave` (le serveur supprime
   immédiatement l'entrée Tailscale) et supprime la tâche de heartbeat.
4. **Double filet** : si la désinstallation n'a pas pu appeler le serveur (PC
   éteint, VM détruite...), le reaper du serveur retire la machine après 24 h
   sans heartbeat (configurable, `TRS_TTL`).

## Clés et secrets

| Secret | Où il vit | Note |
|---|---|---|
| Token API Tailscale (`tskey-api-...`) | serveur d'enrôlement uniquement | jamais envoyé aux clients |
| Clé maîtresse d'enrôlement (`TRS_ENROLL_KEY`) | serveur + installateurs | à révoquer/rotater sur le serveur si fuite |
| Clé d'auth Tailscale à usage unique | éphémère (1 h, single-use) | consommée par `tailscale up` |
| `device_id` / `device_secret` | machine + serveur (hashé côté serveur) | authentifie heartbeat/leave |
| Clé admin (`TRS_ADMIN_KEY`) | vous uniquement | liste et révocation manuelle |

## CLI (les trois OS)

```
tailremote enroll --server https://assistance.technic-informatique.fr:8446 --key TR-xxxx [--hostname NOM]
tailremote heartbeat     # silencieux, code retour 0/1
tailremote leave         # retire la machine du tailnet et déconnecte Tailscale
```

## Provisionnement de la clé maîtresse

- **Windows** : switches de l'installateur `/enroll-server=URL /enroll-key=CLE`.
- **Linux (deb)** : fichier `/etc/default/technicremote` avec
  `ENROLL_SERVER=...` et `ENROLL_KEY=...` avant l'installation du paquet.
- **macOS** : variables d'environnement `ENROLL_SERVER` et `ENROLL_KEY` au
  moment de `install.sh`.

Sans clé ni serveur configuré, l'application se comporte exactement comme
TailRemote d'origine (modes Tailscale manuel et réseau direct).

## Tests

- `server/` : `go test ./...` (workflow CI `server.yml`).
- Linux : `test_enroll` (CTest), parsing/construction du protocole mockés.
- Windows : `test_enroll` (CTest, fonctions pures).
- macOS : `EnrollmentTests` (SwiftPM, `swift test --filter EnrollmentTests`).

## Déploiement du serveur

Voir `docs/VPS-DEPLOY.md` (à exécuter plus tard, quand vous donnerez l'accès
au VPS).
