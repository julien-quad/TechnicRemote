# TechnicRemote Enrollment Server

Small Go service that lets a newly installed TechnicRemote host join a
Tailscale tailnet **without any manual login**. It holds the Tailscale API
token server-side and hands out short-lived, single-use auth keys.

- One static binary, zero runtime dependencies, one JSON file as storage.
- Designed to run on the TechnicRemote VPS (`assistance.technic-informatique.fr`,
  port `8446`), but works anywhere.

## How it fits together

```
PC installe TechnicRemote
        |
        | 1. POST /v1/enroll  (X-Enroll-Key: <master key>)
        v
Enrollment server --- 2. create 1-use preauth key ---> api.tailscale.com
        |
        | 3. {device_id, device_secret, auth_key}
        v
PC: tailscale up --authkey=<auth_key> --hostname=<name>   ->  joins the tailnet
PC: POST /v1/heartbeat every 15 min (scheduled task / timer / LaunchDaemon)
PC desinstalle: POST /v1/leave  -> server deletes the Tailscale device
PC mort / VM supprimee: pas de heartbeat -> reaper supprime apres TTL (24h)
```

## Endpoints

| Endpoint | Auth | Description |
|---|---|---|
| `POST /v1/enroll` | `X-Enroll-Key` | Registers a new machine, returns device credentials + Tailscale auth key |
| `POST /v1/heartbeat` | `X-Device-Id` / `X-Device-Secret` | Refreshes last-seen; registers the Tailscale device id |
| `POST /v1/leave` | `X-Device-Id` / `X-Device-Secret` | Removes the machine from the tailnet (uninstall) |
| `GET /v1/admin/devices` | `X-Admin-Key` | Lists all machines (never exposes secrets) |
| `POST /v1/admin/devices/{id}/revoke` | `X-Admin-Key` | Revokes one machine immediately |
| `GET /healthz` | none | Health check |

## Configuration (environment variables)

| Variable | Default | Description |
|---|---|---|
| `TRS_LISTEN` | `:8446` | Listen address |
| `TRS_TLS_CERT` / `TRS_TLS_KEY` | empty | Serve HTTPS directly (optional if a reverse proxy terminates TLS) |
| `TRS_ENROLL_KEY` | required | Master enrollment key embedded in installers |
| `TRS_ADMIN_KEY` | required | Admin API key (list / revoke machines) |
| `TRS_TS_API_TOKEN` | required | Tailscale API token (`tskey-api-...`) |
| `TRS_TAILNET` | `-` | Tailnet identifier on the Tailscale API |
| `TRS_DB_PATH` | `data/devices.json` | Device store (created with mode 0600) |
| `TRS_TTL` | `24h` | Max age without heartbeat before the reaper removes a machine |
| `TRS_AUTHKEY_TTL` | `1h` | Validity of generated Tailscale auth keys |
| `TRS_DRY_RUN` | `false` | Skip real Tailscale API calls (tests) |

## Run locally

```sh
go test ./...
TRS_ENROLL_KEY=test TRS_ADMIN_KEY=test TRS_DRY_RUN=1 go run .
```

## Run on the VPS (production)

See `docs/VPS-DEPLOY.md` for the full step-by-step. Quick version:

```sh
sudo install -m 0755 technicremote-enrollment /usr/local/bin/
sudo install -m 0644 technicremote-enrollment.service /etc/systemd/system/
sudo systemctl edit technicremote-enrollment   # set the env secrets
sudo systemctl enable --now technicremote-enrollment
```

## Security notes

- The Tailscale API token never leaves the server; clients only receive a
  single-use pre-authorized key that expires in 1 hour.
- Device secrets are stored hashed (SHA-256) and compared in constant time.
- `/v1/enroll` is rate limited per source IP (30/hour by default).
- The enrollment key is compiled into installers: if it leaks, rotate
  `TRS_ENROLL_KEY` on the server and rebuild/redeploy installers.
- Admin endpoints are the fastest way to revoke a machine manually.
