// Package main implements the TechnicRemote enrollment server.
//
// It is the small HTTP service that lets a newly-installed TechnicRemote host
// join a Tailscale tailnet without any manual login:
//
//   POST /v1/enroll    (X-Enroll-Key)  -> returns a short-lived Tailscale auth key
//   POST /v1/heartbeat (device creds)  -> keeps the machine registered
//   POST /v1/leave     (device creds)  -> removes the machine from the tailnet
//   GET  /v1/admin/devices             (X-Admin-Key) -> list registered machines
//   POST /v1/admin/devices/{id}/revoke (X-Admin-Key) -> revoke one machine
//
// The server keeps the Tailscale API token on the server side only. Clients
// never see it: they only receive a single-use, pre-authorized auth key that
// expires quickly. Devices that stop sending heartbeats are reaped
// automatically, so uninstalling the app removes the machine from the
// tailnet even if the uninstaller could not call /v1/leave.
package main

import (
        "context"
        "errors"
        "log"
        "net/http"
        "os"
        "os/signal"
        "sync"
        "syscall"
        "time"
)

func main() {
        cfg, err := LoadConfig()
        if err != nil {
                log.Fatalf("config: %v", err)
        }

        store, err := NewStore(cfg.DBPath)
        if err != nil {
                log.Fatalf("store: %v", err)
        }

        ts := NewTSClient(cfg.TSAPIToken, cfg.Tailnet, cfg.AuthKeyTTL, cfg.DryRun)

        api := &API{
                cfg:   cfg,
                store: store,
                ts:    ts,
        }

        mux := NewRouter(api)

        // Background reaper: remove tailnet machines whose host stopped
        // sending heartbeats (app uninstalled, VM deleted, PC dead...).
        ctx, cancel := context.WithCancel(context.Background())
        defer cancel()

        var wg sync.WaitGroup
        wg.Add(1)
        go func() {
                defer wg.Done()
                api.runReaper(ctx)
        }()

        srv := &http.Server{
                Addr:              cfg.Listen,
                Handler:           logRequests(mux),
                ReadHeaderTimeout: 10 * time.Second,
        }

        go func() {
                log.Printf("TechnicRemote enrollment server listening on %s (tailnet=%s dry-run=%v)",
                        cfg.Listen, cfg.Tailnet, cfg.DryRun)
                var err error
                if cfg.TLSCert != "" && cfg.TLSKey != "" {
                        err = srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
                } else {
                        err = srv.ListenAndServe()
                }
                if err != nil && !errors.Is(err, http.ErrServerClosed) {
                        log.Fatalf("http: %v", err)
                }
        }()

        // Wait for SIGINT/SIGTERM.
        stop := make(chan os.Signal, 1)
        signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
        <-stop

        log.Println("shutting down")
        cancel()
        shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
        defer shutdownCancel()
        _ = srv.Shutdown(shutdownCtx)
        wg.Wait()
}

func logRequests(next http.Handler) http.Handler {
        return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
                start := time.Now()
                next.ServeHTTP(w, r)
                log.Printf("%s %s %s", r.Method, r.URL.Path, time.Since(start).Round(time.Millisecond))
        })
}
