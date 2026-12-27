package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// TSClient talks to the Tailscale HTTP API (https://api.tailscale.com/api/v2).
type TSClient struct {
	token       string
	tailnet     string
	authKeyTTL  time.Duration
	dryRun      bool
	baseURL     string // overridable for tests
	hc          *http.Client
	nextDryKey  int // deterministic keys in dry-run mode
}

// NewTSClient builds a Tailscale API client.
func NewTSClient(token, tailnet string, authKeyTTL time.Duration, dryRun bool) *TSClient {
	return &TSClient{
		token:      token,
		tailnet:    tailnet,
		authKeyTTL: authKeyTTL,
		dryRun:     dryRun,
		baseURL:    "https://api.tailscale.com",
		hc:         &http.Client{Timeout: 20 * time.Second},
	}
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
	req.SetBasicAuth(c.token, "")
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
	req.SetBasicAuth(c.token, "")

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
	req.SetBasicAuth(c.token, "")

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
