# TechnicRemote — Déploiement du serveur d'enrôlement sur le VPS

> **Statut : guide préparé, PAS encore exécuté.** Le VPS
> (`assistance.technic-informatique.fr`) n'a pas été touché : tout ceci est à
> dérouler plus tard, en une dizaine de minutes.

Rôles prévus sur le VPS :

| Port | Service | Description |
|---|---|---|
| `8446` | Serveur d'enrôlement (Go) | API d'inscription/heartbeat/révocation des PC |
| `8447` | Relais DERP Tailscale (optionnel) | Relais du trafic P2P quand le direct échoue |

## 1. Serveur d'enrôlement (port 8446)

### 1.1 Préparer les identifiants Tailscale (recommandé : client OAuth)

**Option recommandée — client OAuth (n'expire jamais).** Les tokens API
classiques expirent au maximum après 90 jours ; un client OAuth n'expire pas
tant qu'il n'est pas révoqué, et le serveur obtient lui-même des jetons
courts via le flux `client_credentials`.

1. Ouvrir https://login.tailscale.com/admin/settings/oauth → *Generate OAuth
   client* (scope : **Devices — Core**, c'est suffisant pour créer des clés
   d'auth et supprimer des machines).
2. Noter le `client id` (`k...` ; 18+ caractères) et le `client secret`
   (`tskey-client-...`) : ils vont dans la config du serveur (jamais côté
   PC clients).

**Option classique — token API** (à renouveler tous les 90 jours) :

1. Ouvrir https://login.tailscale.com/admin/settings/keys → *Generate API
   access token* (scope : devices — core).
2. Noter la valeur `tskey-api-...` : elle va dans la config du serveur.

### 1.2 Générer le binaire

La CI GitHub (workflow `server.yml`) build le serveur. Pour builder à la main :

```sh
cd server
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o technicremote-enrollment .
```

### 1.3 Déployer

```sh
# utilisateur dédié
sudo useradd --system --home /var/lib/technicremote-enrollment --shell /usr/sbin/nologin technic-enroll
sudo mkdir -p /var/lib/technicremote-enrollment && sudo chown technic-enroll: /var/lib/technicremote-enrollment

# binaire + unité systemd (fournis dans server/)
sudo install -m 0755 technicremote-enrollment /usr/local/bin/
sudo install -m 0644 technicremote-enrollment.service /etc/systemd/system/

# secrets
sudo tee /etc/default/technicremote-enrollment >/dev/null <<'EOF'
TRS_LISTEN=127.0.0.1:8446
TRS_ENROLL_KEY=TR-CHANGEZ-MOI
TRS_ADMIN_KEY=CHANGEZ-MOI-AUSSI
# Option OAuth (recommandé, n'expire pas) :
TRS_TS_OAUTH_CLIENT_ID=k1234567890abcdef
TRS_TS_OAUTH_CLIENT_SECRET=tskey-client-...
# ...ou option token API (à renouveler tous les 90 jours) :
# TRS_TS_API_TOKEN=tskey-api-...
TRS_TAILNET=VOTRE-TAILNET.ts.net
TRS_DB_PATH=/var/lib/technicremote-enrollment/devices.json
EOF
sudo chmod 0600 /etc/default/technicremote-enrollment

sudo systemctl daemon-reload
sudo systemctl enable --now technicremote-enrollment
```

> Le service écoute sur `127.0.0.1:8446` ; le TLS public est terminé par le
> reverse proxy existant du VPS (cf. 1.4). Pour que le serveur fasse TLS
> lui-même, mettre `TRS_LISTEN=0.0.0.0:8446` + `TRS_TLS_CERT`/`TRS_TLS_KEY`.

### 1.4 Exposer en HTTPS

Derrière le reverse proxy du VPS, ajouter un vhost qui route
`https://assistance.technic-informatique.fr:8446` vers `127.0.0.1:8446`
(proxy pass HTTP), avec le certificat déjà utilisé pour ce domaine.
Penser à passer `X-Forwarded-For` (le rate-limit d'enrôlement l'utilise).

### 1.5 Vérifier

```sh
curl -s https://assistance.technic-informatique.fr:8446/healthz
curl -s -X POST https://assistance.technic-informatique.fr:8446/v1/enroll \
     -H 'X-Enroll-Key: TR-...' -H 'Content-Type: application/json' \
     -d '{"hostname":"test-pc","os":"linux","arch":"amd64","app_version":"0.0.0"}'
```

Lister/révoquer les machines :

```sh
curl -s -H 'X-Admin-Key: ...' https://assistance.technic-informatique.fr:8446/v1/admin/devices
```

## 2. Clé maîtresse dans les installateurs

Une fois la clé `TR-...` choisie :

- Windows : passer `/enroll-server=https://assistance.technic-informatique.fr:8446 /enroll-key=TR-...` à l'installateur (ou les injecter au build CI plus tard).
- Linux : créer `/etc/default/technicremote` (`ENROLL_SERVER=...`, `ENROLL_KEY=...`) avant d'installer le `.deb`.
- macOS : `ENROLL_SERVER=... ENROLL_KEY=... ./macos/install.sh`.

## 3. Relais DERP (port 8447, optionnel)

Utile seulement si deux machines n'arrivent pas à établir le P2P direct
(derrière des NAT très contraignants). Tailscale relaie alors via ce serveur
au lieu des DERP officiels — toujours chiffré de bout en bout.

1. Installer le paquet tailscale sur le VPS (fournit `derper` via
   `tailscale derp` / paquet `tailscale` + `derper` selon distro) et lancer :

   ```sh
   derper --hostname=assistance.technic-informatique.fr \
          --certmode=acme --a=false --http-port=-1 --https-port=8447 \
          --verify-clients=false
   ```

   (unité systemd recommandée, même schéma que celle du serveur d'enrôlement)

2. Déclarer le relais dans la politique ACL du tailnet
   (https://login.tailscale.com/admin/acls), section `derpMap` :

   ```jsonc
   "derpMap": {
     "Regions": {
       "910": {
         "RegionID": 910,
         "RegionCode": "tivps",
         "RegionName": "TechnicInformatique VPS",
         "Nodes": [{
           "Name": "tivps1",
           "RegionID": 910,
           "HostName": "assistance.technic-informatique.fr",
           "DERPPort": 8447,
           "InsecureForTests": false
         }]
       }
     }
   }
   ```

   Tailscale continue d'utiliser ses DERP officiels en secours.

## 4. Rotation des secrets

- Clé maîtresse fuite → changer `TRS_ENROLL_KEY` sur le VPS
  (`systemctl restart technicremote-enrollment`) et redistribuer les
  installateurs. Les machines déjà enrôlées ne dépendent **pas** de cette clé.
- Identifiants Tailscale → changer `TRS_TS_API_TOKEN` ou les variables OAuth (`TRS_TS_OAUTH_CLIENT_ID`/`TRS_TS_OAUTH_CLIENT_SECRET`, jamais expirées) et redémarrer.
- Une machine peut être révoquée immédiatement :
  `POST /v1/admin/devices/<id>/revoke` (ou supprimer l'entrée dans
  https://login.tailscale.com/admin/machines).
