package main

import (
        "errors"
        "fmt"
        "os"
        "strings"
        "time"
)

// Config is the full server configuration, loaded from environment
// variables (all optional fields have sane defaults).
type Config struct {
        // Listen is the host:port the HTTP server binds to. Default ":8446".
        Listen string
        // TLSCert / TLSKey: serve HTTPS directly when both are set. When the
        // VPS terminates TLS with a reverse proxy, leave both empty.
        TLSCert string
        TLSKey  string

        // EnrollKey is the master key embedded in installers. Required.
        EnrollKey string
        // AdminKey protects the admin endpoints. Required (unless dry-run).
        AdminKey string

        // TSAPIToken is the Tailscale API token (tskey-api-...). Required
        // unless DryRun is set.
        TSAPIToken string
        // Tailnet identifies the tailnet on the Tailscale API (the org name,
        // e.g. "example.ts.net" or the special value "-").
        Tailnet string

        // DBPath is the JSON file where device records are stored.
        DBPath string
        // TTL is how long a machine may go without a heartbeat before it is
        // removed from the tailnet. Default 24h.
        TTL time.Duration
        // AuthKeyTTL is the validity of generated Tailscale auth keys. The
        // client uses them within minutes, so 1h is plenty. Default 1h.
        AuthKeyTTL time.Duration

        // DryRun skips real Tailscale API calls (testing / first boot before
        // the token is provisioned).
        DryRun bool
}

// LoadConfig reads the configuration from the environment.
func LoadConfig() (*Config, error) {
        cfg := &Config{
                Listen:     envStr("TRS_LISTEN", ":8446"),
                TLSCert:    envStr("TRS_TLS_CERT", ""),
                TLSKey:     envStr("TRS_TLS_KEY", ""),
                EnrollKey:  envStr("TRS_ENROLL_KEY", ""),
                AdminKey:   envStr("TRS_ADMIN_KEY", ""),
                TSAPIToken: envStr("TRS_TS_API_TOKEN", ""),
                Tailnet:    envStr("TRS_TAILNET", "-"),
                DBPath:     envStr("TRS_DB_PATH", "data/devices.json"),
                DryRun:     envBool("TRS_DRY_RUN", false),
        }

        var err error
        if cfg.TTL, err = envDuration("TRS_TTL", 24*time.Hour); err != nil {
                return nil, err
        }
        if cfg.AuthKeyTTL, err = envDuration("TRS_AUTHKEY_TTL", time.Hour); err != nil {
                return nil, err
        }

        if cfg.EnrollKey == "" {
                return nil, errors.New("TRS_ENROLL_KEY is required (master enrollment key)")
        }
        if !cfg.DryRun {
                if cfg.AdminKey == "" {
                        return nil, errors.New("TRS_ADMIN_KEY is required (admin endpoints)")
                }
                if cfg.TSAPIToken == "" {
                        return nil, errors.New("TRS_TS_API_TOKEN is required (Tailscale API token)")
                }
        }
        return cfg, nil
}

func envStr(name, def string) string {
        v := strings.TrimSpace(os.Getenv(name))
        if v == "" {
                return def
        }
        return v
}

func envBool(name string, def bool) bool {
        v := strings.ToLower(strings.TrimSpace(os.Getenv(name)))
        switch v {
        case "1", "true", "yes", "on":
                return true
        case "0", "false", "no", "off", "":
                return def
        }
        return def
}

func envDuration(name string, def time.Duration) (time.Duration, error) {
        v := strings.TrimSpace(os.Getenv(name))
        if v == "" {
                return def, nil
        }
        d, err := time.ParseDuration(v)
        if err != nil || d <= 0 {
                return 0, fmt.Errorf("%s: invalid duration %q", name, v)
        }
        return d, nil
}

