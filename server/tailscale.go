package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// TSClient talks to the Tailscale HTTP API (https://api.tailscale.com/api/v2).
//
// Authentication supports two modes:
//   - a static API token (tskey-api-...) which expires after at most 90 days;
//   - an OAuth client (client id + client secret) which does not expire: the
//     client fetches short-lived bearer tokens via the client_credentials
//     grant and caches them until shortly before expiry. This is the
//     recommended mode so the operator never has to rotate a key.
type TSClient struct {
	token             string // static API token (legacy mode)
	oauthClientID     string
	oauthClientSecret string
	tailnet           string
	authKeyTTL        time.Duration
	dryRun            bool
	baseURL           string // overridable for tests
	hc                *http.Client
	nextDryKey        int // deterministic keys in dry-run mode

	oauthMu       sync.Mutex
	oauthToken    string
	oauthExpiryAt time.Time
}

// NewTSClient builds a Tailscale API client. Either token or both OAuth
// fields must be non-empty (unless dryRun is set).
func NewTSClient(token, oauthClientID, oauthClientSecret, tailnet string, authKeyTTL time.Duration, dryRun bool) *TSClient {
	return &TSClient{
		token:             token,
		oauthClientID:     oauthClientID,
		oauthClientSecret: oauthClientSecret,
		tailnet:           tailnet,
		authKeyTTL:        authKeyTTL,
		dryRun:            dryRun,
		baseURL:           "https://api.tailscale.com",
		hc:                &http.Client{Timeout: 20 * time.Second},
	}
}

// setAuth attaches credentials to an API request. With an OAuth client it
// fetches (and caches) a bearer token via the client_credentials grant.
func (c *TSClient) setAuth(ctx context.Context, req *http.Request) error {
	if c.oauthClientID == "" || c.oauthClientSecret == "" {
		req.SetBasicAuth(c.token, "")
		return nil
	}
	tok, err := c.oauthAccessToken(ctx)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	return nil
}

// oauthAccessToken returns a cached bearer token, refreshing it when it is
// about to expire. Token responses carry expires_in (seconds); we refresh 60
// seconds early to avoid races during in-flight requests.
func (c *TSClient) oauthAccessToken(ctx context.Context) (string, error) {
	c.oauthMu.Lock()
	defer c.oauthMu.Unlock()

	if c.oauthToken != "" && time.Now().Before(c.oauthExpiryAt) {
		return c.oauthToken, nil
	}

	form := url.Values{"grant_type": {"client_credentials"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.baseURL+"/api/v2/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.SetBasicAuth(c.oauthClientID, c.oauthClientSecret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("tailscale oauth token: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("tailscale oauth token: HTTP %d: %s", resp.StatusCode, truncate(string(data), 300))
	}

	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return "", err
	}
	if out.AccessToken == "" {
		return "", fmt.Errorf("tailscale oauth token: empty access_token in response")
	}
	exp := time.Duration(out.ExpiresIn) * time.Second
	if exp <= 0 || exp > time.Hour {
		exp = time.Hour
	}
	c.oauthToken = out.AccessToken
	c.oauthExpiryAt = time.Now().Add(exp - 60*time.Second)
	return c.oauthToken, nil
}

// CreateAuthKey generates a single-use, pre-authorized auth key with a short
// expiry. The new host redeems it immediately via `tailscale up --authkey=`.
func (c *TSClient) CreateAuthKey(ctx context.Context) (string, error) {
	if c.dryRun {
		c.nextDryKey++
		return fmt.Sprintf("tskey-auth-dryrun%d-TEST", c.nextDryKey), nil
	}

	capabilities := map[string]any{
		"devices": map[string]any{
			"create": map[string]any{
				"preauthorized": true,
				"reusable":      false,
				"ephemeral":     false,
				"expirySeconds": int(c.authKeyTTL.Seconds()),
			},
		},
	}
	body, err := json.Marshal(map[string]any{"capabilities": capabilities})
	if err != nil {
		return "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.baseURL+"/api/v2/tailnet/"+c.tailnet+"/keys", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	if err := c.setAuth(ctx, req); err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("tailscale api: %w", err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("tailscale api create key: HTTP %d: %s", resp.StatusCode, truncate(string(data), 300))
	}

	var out struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return "", err
	}
	if out.Key == "" {
		return "", fmt.Errorf("tailscale api create key: empty key in response")
	}
	return out.Key, nil
}

// DeleteDevice removes a machine from the tailnet.
func (c *TSClient) DeleteDevice(ctx context.Context, deviceID string) error {
	if deviceID == "" {
		return nil
	}
	if c.dryRun {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete,
		c.baseURL+"/api/v2/device/"+deviceID, nil)
	if err != nil {
		return err
	}
	if err := c.setAuth(ctx, req); err != nil {
		return err
	}

	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("tailscale api: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))

	// 404 just means the device is already gone - treat as success.
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusOK {
		return nil
	}
	return fmt.Errorf("tailscale api delete device: HTTP %d", resp.StatusCode)
}

// FindDeviceByHostname lists tailnet devices and returns the Tailscale device
// id whose hostname matches (used as a fallback when the client did not send
// its own device id).
func (c *TSClient) FindDeviceByHostname(ctx context.Context, hostname string) (string, error) {
	if c.dryRun || hostname == "" {
		return "", nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.baseURL+"/api/v2/tailnet/"+c.tailnet+"/devices", nil)
	if err != nil {
		return "", err
	}
	if err := c.setAuth(ctx, req); err != nil {
		return "", err
	}

	resp, err := c.hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("tailscale api: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("tailscale api list devices: HTTP %d", resp.StatusCode)
	}

	var out struct {
		Devices []struct {
			ID       string `json:"id"`
			Hostname string `json:"hostname"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return "", err
	}
	for _, d := range out.Devices {
		if strings.EqualFold(d.Hostname, hostname) {
			return d.ID, nil
		}
	}
	return "", nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
