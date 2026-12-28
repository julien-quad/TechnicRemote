package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Device is one enrolled machine. The record survives deletion (Deleted=true)
// so the admin can audit what happened; reaped records keep their reason.
type Device struct {
	ID           string    `json:"id"`
	SecretHash   string    `json:"secret_hash"` // sha256 hex of device_secret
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

// Store is a tiny JSON-file backed device store, protected by a mutex.
// The scale is a personal fleet, so a flat file is enough (and keeps the
// deployment story: one binary + one file, no database).
type Store struct {
	mu      sync.Mutex
	path    string
	devices map[string]*Device
}

// NewStore loads the store from path, creating an empty one if the file
// does not exist yet.
func NewStore(path string) (*Store, error) {
	s := &Store{
		path:    path,
		devices: map[string]*Device{},
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(data, &s.devices); err != nil {
		return nil, fmt.Errorf("corrupt store %s: %w", path, err)
	}
	return s, nil
}

// saveLocked writes the store atomically (temp file + rename, 0600).
func (s *Store) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s.devices, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// Get returns a copy of the device with the given id.
func (s *Store) Get(id string) (Device, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.devices[id]
	if !ok {
		return Device{}, false
	}
	return *d, true
}

// Put inserts or replaces a device record.
func (s *Store) Put(d Device) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := d
	s.devices[d.ID] = &cp
	return s.saveLocked()
}

// MarkDeleted marks the device deleted (keeping the record for audit).
func (s *Store) MarkDeleted(id, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.devices[id]
	if !ok {
		return nil
	}
	d.Deleted = true
	d.DeleteReason = reason
	return s.saveLocked()
}

// List returns every device record (copies).
func (s *Store) List() []Device {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Device, 0, len(s.devices))
	for _, d := range s.devices {
		out = append(out, *d)
	}
	return out
}

// Stale returns the ids of devices whose last heartbeat is older than ttl
// and which are not deleted yet.
func (s *Store) Stale(ttl time.Duration, now time.Time) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for id, d := range s.devices {
		if !d.Deleted && now.Sub(d.LastSeen) > ttl {
			out = append(out, id)
		}
	}
	return out
}
