package main

import (
        "context"
        "crypto/rand"
        "crypto/sha256"
        "crypto/subtle"
        "encoding/hex"
        "encoding/json"
        "fmt"
        "log"
        "net"
        "net/http"
        "strings"
        "sync"
        "time"
)

// API holds all dependencies and implements the HTTP handlers.
type API struct {
        cfg     *Config
        store   *Store
        ts      *TSClient
        limiter enrollLimiter
}

// NewRouter builds the HTTP mux with all endpoints.
func NewRouter(api *API) *http.ServeMux {
        if api.limiter.max <= 0 {
                api.limiter.max = 30
        }
        if api.limiter.window <= 0 {
                api.limiter.window = time.Hour
        }
        mux := http.NewServeMux()
        mux.HandleFunc("POST /v1/enroll", api.handleEnroll)
        mux.HandleFunc("POST /v1/heartbeat", api.handleHeartbeat)
        mux.HandleFunc("POST /v1/leave", api.handleLeave)
        mux.HandleFunc("GET /v1/admin/devices", api.handleAdminList)
        mux.HandleFunc("POST /v1/admin/devices/{id}/revoke", api.handleAdminRevoke)
        mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
                w.WriteHeader(http.StatusOK)
                _, _ = w.Write([]byte("ok"))
        })
        return mux
}

// --- shared helpers -------------------------------------------------------

func writeJSON(w http.ResponseWriter, status int, v any) {
        w.Header().Set("Content-Type", "application/json")
        w.WriteHeader(status)
        _ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
        writeJSON(w, status, map[string]string{"error": msg})
}

func readJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
        body := http.MaxBytesReader(w, r.Body, 1<<20)
        dec := json.NewDecoder(body)
        if err := dec.Decode(dst); err != nil {
                writeErr(w, http.StatusBadRequest, "invalid JSON body")
                return false
        }
        return true
}

// constantTimeEqual compares two secrets without timing leaks.
func constantTimeEqual(a, b string) bool {
        hA := sha256.Sum256([]byte(a))
        hB := sha256.Sum256([]byte(b))
        return subtle.ConstantTimeCompare(hA[:], hB[:]) == 1
}

func randomHex(nBytes int) (string, error) {
        buf := make([]byte, nBytes)
        if _, err := rand.Read(buf); err != nil {
                return "", err
        }
        return hex.EncodeToString(buf), nil
}

func hashSecret(secret string) string {
        h := sha256.Sum256([]byte(secret))
        return hex.EncodeToString(h[:])
}

// sanitizeHostname keeps only DNS-safe characters and trims length.
func sanitizeHostname(s string) string {
        s = strings.TrimSpace(s)
        var b strings.Builder
        for _, r := range s {
                switch {
                case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '.':
                        b.WriteRune(r)
                default:
                        b.WriteRune('-')
                }
        }
        out := b.String()
        if len(out) > 63 {
                out = out[:63]
        }
        return strings.Trim(out, "-.")
}

// checkDeviceAuth authenticates /v1/heartbeat and /v1/leave requests.
// On failure it writes the error response and returns false.
func (a *API) checkDeviceAuth(w http.ResponseWriter, r *http.Request) (Device, bool) {
        id := strings.TrimSpace(r.Header.Get("X-Device-Id"))
        secret := strings.TrimSpace(r.Header.Get("X-Device-Secret"))
        if id == "" || secret == "" {
                writeErr(w, http.StatusUnauthorized, "missing device credentials")
                return Device{}, false
        }
        d, ok := a.store.Get(id)
        if !ok || d.Deleted || !constantTimeEqual(d.SecretHash, hashSecret(secret)) {
                writeErr(w, http.StatusUnauthorized, "unknown device or bad credentials")
                return Device{}, false
        }
        return d, true
}

// --- rate limiting for /v1/enroll ----------------------------------------

type enrollLimiter struct {
        mu      sync.Mutex
        perIP   map[string][]time.Time
        max     int
        window  time.Duration
}

func (l *enrollLimiter) allow(ip string) bool {
        now := time.Now()
        l.mu.Lock()
        defer l.mu.Unlock()
        if l.perIP == nil {
                l.perIP = map[string][]time.Time{}
        }
        timestamps := l.perIP[ip][:0]
        for _, t := range l.perIP[ip] {
                if now.Sub(t) < l.window {
                        timestamps = append(timestamps, t)
                }
        }
        if len(timestamps) >= l.max {
                l.perIP[ip] = timestamps
                return false
        }
        l.perIP[ip] = append(timestamps, now)
        return true
}

func clientIP(r *http.Request) string {
        // Behind a reverse proxy, trust X-Forwarded-For set by our own proxy.
        if xf := r.Header.Get("X-Forwarded-For"); xf != "" {
                parts := strings.Split(xf, ",")
                return strings.TrimSpace(parts[0])
        }
        host, _, err := net.SplitHostPort(r.RemoteAddr)
        if err != nil {
                return r.RemoteAddr
        }
        return host
}

// --- handlers -------------------------------------------------------------

type enrollRequest struct {
        Hostname   string `json:"hostname"`
        OS         string `json:"os"`
        Arch       string `json:"arch"`
        AppVersion string `json:"app_version"`
}

type enrollResponse struct {
        DeviceID            string `json:"device_id"`
        DeviceSecret        string `json:"device_secret"`
        AuthKey             string `json:"auth_key"`
        Tailnet             string `json:"tailnet"`
        HeartbeatTTLSeconds int64  `json:"heartbeat_ttl_seconds"`
}

func (a *API) handleEnroll(w http.ResponseWriter, r *http.Request) {
        key := strings.TrimSpace(r.Header.Get("X-Enroll-Key"))
        if key == "" || subtle.ConstantTimeCompare([]byte(key), []byte(a.cfg.EnrollKey)) != 1 {
                writeErr(w, http.StatusUnauthorized, "invalid enrollment key")
                return
        }
        if !a.limiter.allow(clientIP(r)) {
                writeErr(w, http.StatusTooManyRequests, "too many enrollment attempts, retry later")
                return
        }

        var req enrollRequest
        if !readJSON(w, r, &req) {
                return
        }
        hostname := sanitizeHostname(req.Hostname)
        if hostname == "" {
                writeErr(w, http.StatusBadRequest, "hostname is required")
                return
        }

        authKey, err := a.ts.CreateAuthKey(r.Context())
        if err != nil {
                log.Printf("enroll %s: auth key error: %v", hostname, err)
                writeErr(w, http.StatusBadGateway, "could not create Tailscale auth key")
                return
        }

        deviceID, err := randomHex(16)
        if err != nil {
                writeErr(w, http.StatusInternalServerError, "internal error")
                return
        }
        deviceSecret, err := randomHex(32)
        if err != nil {
                writeErr(w, http.StatusInternalServerError, "internal error")
                return
        }

        now := time.Now().UTC()
        dev := Device{
                ID:         deviceID,
                SecretHash: hashSecret(deviceSecret),
                Hostname:   hostname,
                OS:         sanitizeHostname(req.OS),
                Arch:       sanitizeHostname(req.Arch),
                AppVersion: sanitizeHostname(req.AppVersion),
                CreatedAt:  now,
                LastSeen:   now,
        }
        if err := a.store.Put(dev); err != nil {
                writeErr(w, http.StatusInternalServerError, "internal error")
                return
        }

        log.Printf("enrolled device %s (hostname=%s os=%s)", deviceID, hostname, req.OS)
        writeJSON(w, http.StatusOK, enrollResponse{
                DeviceID:            deviceID,
                DeviceSecret:        deviceSecret,
                AuthKey:             authKey,
                Tailnet:             a.cfg.Tailnet,
                HeartbeatTTLSeconds: int64(a.cfg.TTL.Seconds()),
        })
}

func (a *API) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
        dev, ok := a.checkDeviceAuth(w, r)
        if !ok {
                return
        }

        var req struct {
                TailscaleDeviceID string `json:"tailscale_device_id"`
                Hostname          string `json:"hostname"`
                AppVersion        string `json:"app_version"`
        }
        if !readJSON(w, r, &req) {
                return
        }

        updated := dev
        updated.LastSeen = time.Now().UTC()
        if req.TailscaleDeviceID != "" && req.TailscaleDeviceID != dev.TSDeviceID {
                updated.TSDeviceID = strings.TrimSpace(req.TailscaleDeviceID)
        }
        if updated.TSDeviceID == "" {
                // Fallback: look the machine up on the Tailscale API once.
                ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
                defer cancel()
                if id, err := a.ts.FindDeviceByHostname(ctx, dev.Hostname); err == nil && id != "" {
                        updated.TSDeviceID = id
                }
        }
        if req.Hostname != "" {
                updated.Hostname = sanitizeHostname(req.Hostname)
        }
        if req.AppVersion != "" {
                updated.AppVersion = sanitizeHostname(req.AppVersion)
        }
        if err := a.store.Put(updated); err != nil {
                writeErr(w, http.StatusInternalServerError, "internal error")
                return
        }

        writeJSON(w, http.StatusOK, map[string]any{
                "ok":         true,
                "ttl_seconds": int64(a.cfg.TTL.Seconds()),
        })
}

func (a *API) handleLeave(w http.ResponseWriter, r *http.Request) {
        dev, ok := a.checkDeviceAuth(w, r)
        if !ok {
                return
        }

        // Best effort: resolve the Tailscale device id if we do not know it yet,
        // then delete the machine from the tailnet.
        if dev.TSDeviceID == "" && !a.ts.dryRun {
                ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
                if id, err := a.ts.FindDeviceByHostname(ctx, dev.Hostname); err == nil && id != "" {
                        dev.TSDeviceID = id
                }
                cancel()
        }
        ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
        defer cancel()
        if err := a.ts.DeleteDevice(ctx, dev.TSDeviceID); err != nil {
                log.Printf("leave %s: tailscale delete failed: %v", dev.ID, err)
        }

        _ = a.store.MarkDeleted(dev.ID, "leave")
        log.Printf("device %s left (hostname=%s)", dev.ID, dev.Hostname)
        writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- admin ---------------------------------------------------------------

func (a *API) checkAdminAuth(w http.ResponseWriter, r *http.Request) bool {
        key := strings.TrimSpace(r.Header.Get("X-Admin-Key"))
        if key == "" || subtle.ConstantTimeCompare([]byte(key), []byte(a.cfg.AdminKey)) != 1 {
                writeErr(w, http.StatusUnauthorized, "invalid admin key")
                return false
        }
        return true
}

func (a *API) handleAdminList(w http.ResponseWriter, r *http.Request) {
        if !a.checkAdminAuth(w, r) {
                return
        }
        devs := a.store.List()
        // Never expose secret hashes to the admin API: build an explicit
        // projection instead of marshaling Device directly.
        type adminDevice struct {
                ID           string    `json:"id"`
                Hostname     string    `json:"hostname"`
                OS           string    `json:"os"`
                Arch         string    `json:"arch"`
                AppVersion   string    `json:"app_version"`
                TSDeviceID   string    `json:"tailscale_device_id,omitempty"`
                CreatedAt    time.Time `json:"created_at"`
                LastSeen     time.Time `json:"last_seen"`
                Deleted      bool      `json:"deleted"`
                DeleteReason string    `json:"delete_reason,omitempty"`
        }
        out := make([]adminDevice, 0, len(devs))
        for _, d := range devs {
                out = append(out, adminDevice{
                        ID:           d.ID,
                        Hostname:     d.Hostname,
                        OS:           d.OS,
                        Arch:         d.Arch,
                        AppVersion:   d.AppVersion,
                        TSDeviceID:   d.TSDeviceID,
                        CreatedAt:    d.CreatedAt,
                        LastSeen:     d.LastSeen,
                        Deleted:      d.Deleted,
                        DeleteReason: d.DeleteReason,
                })
        }
        writeJSON(w, http.StatusOK, map[string]any{"devices": out})
}

func (a *API) handleAdminRevoke(w http.ResponseWriter, r *http.Request) {
        if !a.checkAdminAuth(w, r) {
                return
        }
        id := r.PathValue("id")
        dev, ok := a.store.Get(id)
        if !ok {
                writeErr(w, http.StatusNotFound, "unknown device")
                return
        }
        if dev.Deleted {
                writeJSON(w, http.StatusOK, map[string]any{"ok": true, "already_deleted": true})
                return
        }
        ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
        defer cancel()
        if err := a.ts.DeleteDevice(ctx, dev.TSDeviceID); err != nil {
                log.Printf("admin revoke %s: tailscale delete failed: %v", id, err)
                writeErr(w, http.StatusBadGateway, fmt.Sprintf("tailscale delete failed: %v", err))
                return
        }
        _ = a.store.MarkDeleted(id, "admin-revoked")
        log.Printf("admin revoked device %s (hostname=%s)", id, dev.Hostname)
        writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- reaper --------------------------------------------------------------

// runReaper removes machines from the tailnet when their heartbeat has been
// silent for longer than the configured TTL (app uninstalled / machine dead).
func (a *API) runReaper(ctx context.Context) {
        ticker := time.NewTicker(5 * time.Minute)
        defer ticker.Stop()

        a.reapOnce(ctx)
        for {
                select {
                case <-ctx.Done():
                        return
                case <-ticker.C:
                        a.reapOnce(ctx)
                }
        }
}

func (a *API) reapOnce(ctx context.Context) {
        stale := a.store.Stale(a.cfg.TTL, time.Now().UTC())
        for _, id := range stale {
                dev, ok := a.store.Get(id)
                if !ok {
                        continue
                }
                if dev.TSDeviceID == "" && !a.ts.dryRun {
                        if found, err := a.ts.FindDeviceByHostname(ctx, dev.Hostname); err == nil && found != "" {
                                dev.TSDeviceID = found
                        }
                }
                delCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
                if err := a.ts.DeleteDevice(delCtx, dev.TSDeviceID); err != nil {
                        log.Printf("reap %s: tailscale delete failed: %v", id, err)
                }
                cancel()
                _ = a.store.MarkDeleted(id, "stale-reaped")
                log.Printf("reaped device %s (hostname=%s, last seen %s)",
                        id, dev.Hostname, dev.LastSeen.Format(time.RFC3339))
        }
}
