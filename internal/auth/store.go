// Package auth signs a person in to StackRadar with OAuth and keeps their
// credentials between runs.
package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// lockWait bounds how long a change waits for another process's change,
// which may include a token refresh.
const lockWait = 45 * time.Second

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
func (store Store) Put(ctx context.Context, apiURL string, credentials Credentials) error {
	unlock, err := store.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()

	return store.put(apiURL, credentials)
}

// Delete removes the credentials of apiURL. It reports whether there were any.
func (store Store) Delete(ctx context.Context, apiURL string) (bool, error) {
	unlock, err := store.lock(ctx)
	if err != nil {
		return false, err
	}
	defer unlock()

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

// DeleteIf removes the credentials of apiURL when remove reports true for
// them. It reports whether it removed them.
func (store Store) DeleteIf(ctx context.Context, apiURL string, remove func(Credentials) bool) (bool, error) {
	unlock, err := store.lock(ctx)
	if err != nil {
		return false, err
	}
	defer unlock()

	entries, err := store.load()
	if err != nil {
		return false, err
	}
	credentials, ok := entries[apiURL]
	if !ok || !remove(credentials) {
		return false, nil
	}
	delete(entries, apiURL)

	return true, store.save(entries)
}

// put changes the file; the caller holds the lock.
func (store Store) put(apiURL string, credentials Credentials) error {
	entries, err := store.load()
	if err != nil {
		return err
	}
	entries[apiURL] = credentials

	return store.save(entries)
}

// lock takes an exclusive lock on a file beside the credentials, so changes
// and refreshes from processes running at once do not undo each other. The
// operating system releases it if the process dies.
func (store Store) lock(ctx context.Context) (func(), error) {
	if err := store.ensureDir(); err != nil {
		return nil, err
	}

	file, err := os.OpenFile(store.Path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("lock credentials: %w", err)
	}

	deadline := time.Now().Add(lockWait)
	for {
		locked, err := tryLockFile(file)
		if err != nil {
			_ = file.Close()
			return nil, fmt.Errorf("lock credentials: %w", err)
		}
		if locked {
			return func() {
				_ = unlockFile(file)
				_ = file.Close()
			}, nil
		}
		if time.Now().After(deadline) {
			_ = file.Close()
			return nil, errors.New("lock credentials: another stackradar process is still changing them")
		}

		select {
		case <-ctx.Done():
			_ = file.Close()
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (store Store) ensureDir() error {
	dir := filepath.Dir(store.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("restrict %s: %w", dir, err)
	}

	return nil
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
	if entries == nil {
		return nil, fmt.Errorf("read credentials from %s: the file holds no credentials object", store.Path)
	}

	return entries, nil
}

// save writes through a temporary file and a rename, so a crash never leaves
// a half-written file behind.
func (store Store) save(entries map[string]Credentials) error {
	if err := store.ensureDir(); err != nil {
		return err
	}
	dir := filepath.Dir(store.Path)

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
	if err := renameWithRetry(tempPath, store.Path); err != nil {
		return fmt.Errorf("write credentials: %w", err)
	}

	return nil
}

// renameWithRetry retries briefly because Windows refuses to replace a file
// that another process is reading at that moment.
func renameWithRetry(from string, to string) error {
	var err error
	for attempt := range 20 {
		if err = os.Rename(from, to); err == nil {
			return nil
		}
		time.Sleep(time.Duration(attempt+1) * 10 * time.Millisecond)
	}

	return err
}
