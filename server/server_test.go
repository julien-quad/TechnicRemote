package main

import (
        "bytes"
        "context"
        "encoding/json"
        "fmt"
        "net/http"
        "net/http/httptest"
        "os"
        "path/filepath"
        "strings"
        "testing"
        "time"
)

func testAPI(t *testing.T) (*API, *http.ServeMux) {
        t.Helper()
        store, err := NewStore(filepath.Join(t.TempDir(), "devices.json"))
        if err != nil {
                t.Fatalf("store: %v", err)
        }
        cfg := &Config{
                EnrollKey:  "master-key",
                AdminKey:   "admin-key",
                Tailnet:    "example.ts.net",
                TTL:        time.Hour,
                AuthKeyTTL: time.Hour,
                DryRun:     true,
        }
        ts := NewTSClient("", "", "", cfg.Tailnet, cfg.AuthKeyTTL, true)
        api := &API{cfg: cfg, store: store, ts: ts}
        return api, NewRouter(api)
}

func doJSON(t *testing.T, mux *http.ServeMux, method, path string, headers map[string]string, body any) *httptest.ResponseRecorder {
        t.Helper()
        var buf bytes.Buffer
        if body != nil {
                if err := json.NewEncoder(&buf).Encode(body); err != nil {
                        t.Fatalf("encode body: %v", err)
                }
        }
        req := httptest.NewRequest(method, path, &buf)
        for k, v := range headers {
                req.Header.Set(k, v)
        }
        rec := httptest.NewRecorder()
        mux.ServeHTTP(rec, req)
        return rec
}

func TestEnrollHeartbeatLeaveFlow(t *testing.T) {
        api, mux := testAPI(t)

        rec := doJSON(t, mux, "POST", "/v1/enroll",
                map[string]string{"X-Enroll-Key": "master-key"},
                enrollRequest{Hostname: "office-pc", OS: "linux", Arch: "amd64", AppVersion: "1.0.0"})
        if rec.Code != http.StatusOK {
                t.Fatalf("enroll: got %d want 200: %s", rec.Code, rec.Body.String())
        }
        var er enrollResponse
        if err := json.Unmarshal(rec.Body.Bytes(), &er); err != nil {
                t.Fatalf("enroll response: %v", err)
        }
        if er.DeviceID == "" || er.DeviceSecret == "" {
                t.Fatal("enroll response missing device credentials")
        }
        if !strings.HasPrefix(er.AuthKey, "tskey-auth-") {
                t.Fatalf("auth key unexpected: %q", er.AuthKey)
        }
        if er.Tailnet != "example.ts.net" {
                t.Fatalf("tailnet unexpected: %q", er.Tailnet)
        }
        if er.HeartbeatTTLSeconds != 3600 {
                t.Fatalf("ttl unexpected: %d", er.HeartbeatTTLSeconds)
        }

        // Heartbeat with the right credentials.
        rec = doJSON(t, mux, "POST", "/v1/heartbeat",
                map[string]string{"X-Device-Id": er.DeviceID, "X-Device-Secret": er.DeviceSecret},
                map[string]string{"tailscale_device_id": "12345", "hostname": "office-pc"})
        if rec.Code != http.StatusOK {
                t.Fatalf("heartbeat: got %d want 200: %s", rec.Code, rec.Body.String())
        }

        dev, ok := api.store.Get(er.DeviceID)
        if !ok || dev.TSDeviceID != "12345" {
                t.Fatalf("heartbeat did not persist tailscale device id: %+v", dev)
        }

        // Leave removes the machine.
        rec = doJSON(t, mux, "POST", "/v1/leave",
                map[string]string{"X-Device-Id": er.DeviceID, "X-Device-Secret": er.DeviceSecret},
                map[string]string{"reason": "uninstall"})
        if rec.Code != http.StatusOK {
                t.Fatalf("leave: got %d want 200: %s", rec.Code, rec.Body.String())
        }

        dev, _ = api.store.Get(er.DeviceID)
        if !dev.Deleted {
                t.Fatal("leave did not mark device deleted")
        }

        // Heartbeat after leave must be rejected.
        rec = doJSON(t, mux, "POST", "/v1/heartbeat",
                map[string]string{"X-Device-Id": er.DeviceID, "X-Device-Secret": er.DeviceSecret},
                map[string]string{})
        if rec.Code != http.StatusUnauthorized {
                t.Fatalf("heartbeat after leave: got %d want 401", rec.Code)
        }
}

func TestEnrollBadKey(t *testing.T) {
        _, mux := testAPI(t)
        rec := doJSON(t, mux, "POST", "/v1/enroll",
                map[string]string{"X-Enroll-Key": "wrong"}, enrollRequest{Hostname: "x"})
        if rec.Code != http.StatusUnauthorized {
                t.Fatalf("got %d want 401", rec.Code)
        }
        rec = doJSON(t, mux, "POST", "/v1/enroll", nil, enrollRequest{Hostname: "x"})
        if rec.Code != http.StatusUnauthorized {
                t.Fatalf("no key: got %d want 401", rec.Code)
        }
}

func TestEnrollMissingHostname(t *testing.T) {
        _, mux := testAPI(t)
        rec := doJSON(t, mux, "POST", "/v1/enroll",
                map[string]string{"X-Enroll-Key": "master-key"}, enrollRequest{Hostname: "   "})
        if rec.Code != http.StatusBadRequest {
                t.Fatalf("got %d want 400", rec.Code)
        }
}

func TestHeartbeatBadCredentials(t *testing.T) {
        _, mux := testAPI(t)

        rec := doJSON(t, mux, "POST", "/v1/enroll",
                map[string]string{"X-Enroll-Key": "master-key"},
                enrollRequest{Hostname: "pc1"})
        var er enrollResponse
        _ = json.Unmarshal(rec.Body.Bytes(), &er)

        rec = doJSON(t, mux, "POST", "/v1/heartbeat",
                map[string]string{"X-Device-Id": er.DeviceID, "X-Device-Secret": "wrong-secret"},
                map[string]string{})
        if rec.Code != http.StatusUnauthorized {
                t.Fatalf("bad secret: got %d want 401", rec.Code)
        }

        rec = doJSON(t, mux, "POST", "/v1/heartbeat",
                map[string]string{"X-Device-Id": "does-not-exist", "X-Device-Secret": "whatever"},
                map[string]string{})
        if rec.Code != http.StatusUnauthorized {
                t.Fatalf("unknown device: got %d want 401", rec.Code)
        }

        // Sanity: correct credentials still pass.
        rec = doJSON(t, mux, "POST", "/v1/heartbeat",
                map[string]string{"X-Device-Id": er.DeviceID, "X-Device-Secret": er.DeviceSecret},
                map[string]string{})
        if rec.Code != http.StatusOK {
                t.Fatalf("good credentials: got %d want 200: %s", rec.Code, rec.Body.String())
        }
}

func TestAdminListAndRevoke(t *testing.T) {
        api, mux := testAPI(t)

        rec := doJSON(t, mux, "POST", "/v1/enroll",
                map[string]string{"X-Enroll-Key": "master-key"}, enrollRequest{Hostname: "laptop"})
        var er enrollResponse
        _ = json.Unmarshal(rec.Body.Bytes(), &er)

        rec = doJSON(t, mux, "GET", "/v1/admin/devices",
                map[string]string{"X-Admin-Key": "admin-key"}, nil)
        if rec.Code != http.StatusOK {
                t.Fatalf("admin list: got %d", rec.Code)
        }
        body := rec.Body.String()
        if strings.Contains(body, "secret_hash") {
                t.Fatal("admin list leaked secret hash")
        }
        if !strings.Contains(body, "laptop") {
                t.Fatal("admin list missing enrolled device")
        }

        // Wrong admin key.
        rec = doJSON(t, mux, "GET", "/v1/admin/devices",
                map[string]string{"X-Admin-Key": "nope"}, nil)
        if rec.Code != http.StatusUnauthorized {
                t.Fatalf("admin bad key: got %d want 401", rec.Code)
        }

        // Revoke.
        rec = doJSON(t, mux, "POST", "/v1/admin/devices/"+er.DeviceID+"/revoke",
                map[string]string{"X-Admin-Key": "admin-key"}, nil)
        if rec.Code != http.StatusOK {
                t.Fatalf("revoke: got %d: %s", rec.Code, rec.Body.String())
        }
        dev, _ := api.store.Get(er.DeviceID)
        if !dev.Deleted || dev.DeleteReason != "admin-revoked" {
                t.Fatalf("revoke did not mark device: %+v", dev)
        }

        // Unknown device.
        rec = doJSON(t, mux, "POST", "/v1/admin/devices/unknown/revoke",
                map[string]string{"X-Admin-Key": "admin-key"}, nil)
        if rec.Code != http.StatusNotFound {
                t.Fatalf("revoke unknown: got %d want 404", rec.Code)
        }
}

func TestReaper(t *testing.T) {
        api, mux := testAPI(t)
        api.cfg.TTL = time.Hour

        rec := doJSON(t, mux, "POST", "/v1/enroll",
                map[string]string{"X-Enroll-Key": "master-key"}, enrollRequest{Hostname: "stale-pc"})
        var er enrollResponse
        _ = json.Unmarshal(rec.Body.Bytes(), &er)

        // Fresh device must survive the reaper.
        api.reapOnce(context.Background())
        if dev, _ := api.store.Get(er.DeviceID); dev.Deleted {
                t.Fatal("fresh device was reaped")
        }

        // Make the device stale.
        dev, _ := api.store.Get(er.DeviceID)
        dev.LastSeen = time.Now().UTC().Add(-2 * time.Hour)
        if err := api.store.Put(dev); err != nil {
                t.Fatal(err)
        }
        api.reapOnce(context.Background())
        dev, _ = api.store.Get(er.DeviceID)
        if !dev.Deleted || dev.DeleteReason != "stale-reaped" {
                t.Fatalf("stale device was not reaped: %+v", dev)
        }
}

func TestEnrollRateLimit(t *testing.T) {
        api, mux := testAPI(t)
        api.limiter.max = 2
        api.limiter.window = time.Hour

        for i := 0; i < 2; i++ {
                rec := doJSON(t, mux, "POST", "/v1/enroll",
                        map[string]string{"X-Enroll-Key": "master-key"},
                        enrollRequest{Hostname: "pc"})
                if rec.Code != http.StatusOK {
                        t.Fatalf("request %d: got %d want 200", i, rec.Code)
                }
        }
        rec := doJSON(t, mux, "POST", "/v1/enroll",
                map[string]string{"X-Enroll-Key": "master-key"}, enrollRequest{Hostname: "pc"})
        if rec.Code != http.StatusTooManyRequests {
                t.Fatalf("got %d want 429", rec.Code)
        }
}

func TestSanitizeHostname(t *testing.T) {
        cases := map[string]string{
                "office-pc":  "office-pc",
                "DESKTOP 01": "DESKTOP-01",
                "caf\u00e9":  "caf",
                "":           "",
        }
        for in, want := range cases {
                if got := sanitizeHostname(in); got != want {
                        t.Errorf("sanitizeHostname(%q) = %q, want %q", in, got, want)
                }
        }
}

func TestStorePersistence(t *testing.T) {
        path := filepath.Join(t.TempDir(), "devices.json")
        s1, err := NewStore(path)
        if err != nil {
                t.Fatal(err)
        }
        if err := s1.Put(Device{ID: "d1", Hostname: "h", LastSeen: time.Now()}); err != nil {
                t.Fatal(err)
        }
        s2, err := NewStore(path)
        if err != nil {
                t.Fatal(err)
        }
        d, ok := s2.Get("d1")
        if !ok || d.Hostname != "h" {
                t.Fatalf("persistence failed: %+v ok=%v", d, ok)
        }
}

func TestOAuthClientCredentials(t *testing.T) {
        // Fake Tailscale API: /oauth/token issues bearer tokens, /keys and
        // /devices verify the Authorization header is a Bearer token.
        var tokenCalls int
        var gotAuth []string
        mux := http.NewServeMux()
        mux.HandleFunc("POST /api/v2/oauth/token", func(w http.ResponseWriter, r *http.Request) {
                tokenCalls++
                user, pass, ok := r.BasicAuth()
                if !ok || user != "k1234567890abcdef" || pass != "supersecret" {
                        w.WriteHeader(http.StatusUnauthorized)
                        return
                }
                if err := r.ParseForm(); err != nil || r.Form.Get("grant_type") != "client_credentials" {
                        w.WriteHeader(http.StatusBadRequest)
                        return
                }
                w.Header().Set("Content-Type", "application/json")
                fmt.Fprintf(w, `{"access_token":"bearer-token-%d","token_type":"Bearer","expires_in":3600}`, tokenCalls)
        })
        mux.HandleFunc("POST /api/v2/tailnet/example.ts.net/keys", func(w http.ResponseWriter, r *http.Request) {
                gotAuth = append(gotAuth, r.Header.Get("Authorization"))
                w.Header().Set("Content-Type", "application/json")
                fmt.Fprint(w, `{"key":"tskey-auth-real-ABC"}`)
        })

        srv := httptest.NewServer(mux)
        defer srv.Close()

        ts := NewTSClient("", "k1234567890abcdef", "supersecret", "example.ts.net", time.Hour, false)
        ts.baseURL = srv.URL

        key1, err := ts.CreateAuthKey(context.Background())
        if err != nil {
                t.Fatalf("create key: %v", err)
        }
        if key1 != "tskey-auth-real-ABC" {
                t.Fatalf("unexpected key %q", key1)
        }
        // Second call must reuse the cached bearer token (no new token request).
        if _, err := ts.CreateAuthKey(context.Background()); err != nil {
                t.Fatalf("create key 2: %v", err)
        }
        if tokenCalls != 1 {
                t.Fatalf("token endpoint called %d times, want 1 (cache miss)", tokenCalls)
        }
        for _, a := range gotAuth {
                if a != "Bearer bearer-token-1" {
                        t.Fatalf("unexpected Authorization header: %q", a)
                }
        }

        // Wrong client secret is rejected.
        bad := NewTSClient("", "k1234567890abcdef", "wrong", "example.ts.net", time.Hour, false)
        bad.baseURL = srv.URL
        if _, err := bad.CreateAuthKey(context.Background()); err == nil {
                t.Fatal("wrong client secret accepted")
        }
}

func TestConfigRequiresTailscaleCredentials(t *testing.T) {
        t.Setenv("TRS_ENROLL_KEY", "k")
        t.Setenv("TRS_ADMIN_KEY", "a")
        t.Setenv("TRS_DRY_RUN", "false")
        os.Unsetenv("TRS_TS_API_TOKEN")
        os.Unsetenv("TRS_TS_OAUTH_CLIENT_ID")
        os.Unsetenv("TRS_TS_OAUTH_CLIENT_SECRET")
        if _, err := LoadConfig(); err == nil {
                t.Fatal("expected error without Tailscale credentials")
        }
        t.Setenv("TRS_TS_OAUTH_CLIENT_ID", "k123")
        t.Setenv("TRS_TS_OAUTH_CLIENT_SECRET", "s456")
        if _, err := LoadConfig(); err != nil {
                t.Fatalf("OAuth credentials should be sufficient: %v", err)
        }
}
