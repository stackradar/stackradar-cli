// Package auth signs a person in to StackRadar with OAuth and keeps their
// credentials between runs.
package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// Credentials are the tokens of one sign-in.
type Credentials struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// Store keeps credentials in a JSON file, keyed by API URL. The file is only
// readable by its owner.
type Store struct {
	Path string
}

// DefaultCredentialsPath is credentials.json in the stackradar folder of the
// user's config directory.
func DefaultCredentialsPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("find the config directory: %w", err)
	}

	return filepath.Join(dir, "stackradar", "credentials.json"), nil
}

// Get returns the credentials stored for apiURL, and whether there are any.
func (store Store) Get(apiURL string) (Credentials, bool, error) {
	entries, err := store.load()
	if err != nil {
		return Credentials{}, false, err
	}

	credentials, ok := entries[apiURL]

	return credentials, ok, nil
}

// Put stores credentials for apiURL, keeping those of other API URLs.
func (store Store) Put(apiURL string, credentials Credentials) error {
	entries, err := store.load()
	if err != nil {
		return err
	}
	entries[apiURL] = credentials

	return store.save(entries)
}

// Delete removes the credentials of apiURL. It reports whether there were any.
func (store Store) Delete(apiURL string) (bool, error) {
	entries, err := store.load()
	if err != nil {
		return false, err
	}
	if _, ok := entries[apiURL]; !ok {
		return false, nil
	}
	delete(entries, apiURL)

	return true, store.save(entries)
}

func (store Store) load() (map[string]Credentials, error) {
	data, err := os.ReadFile(store.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]Credentials{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read credentials: %w", err)
	}

	entries := map[string]Credentials{}
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("read credentials from %s: %w", store.Path, err)
	}

	return entries, nil
}

// save writes through a temporary file and a rename, so a crash never leaves
// a half-written file behind.
func (store Store) save(entries map[string]Credentials) error {
	dir := filepath.Dir(store.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("restrict %s: %w", dir, err)
	}

	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}

	file, err := os.CreateTemp(dir, ".credentials-*.json")
	if err != nil {
		return fmt.Errorf("write credentials: %w", err)
	}
	tempPath := file.Name()
	defer func() {
		_ = os.Remove(tempPath)
	}()

	// CreateTemp already makes the file 0600; Chmod keeps that explicit.
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return fmt.Errorf("write credentials: %w", err)
	}
	if _, err := file.Write(append(data, '\n')); err != nil {
		_ = file.Close()
		return fmt.Errorf("write credentials: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("write credentials: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("write credentials: %w", err)
	}
	if err := os.Rename(tempPath, store.Path); err != nil {
		return fmt.Errorf("write credentials: %w", err)
	}

	return nil
}
