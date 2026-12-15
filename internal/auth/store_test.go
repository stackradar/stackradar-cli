package auth

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestStoreKeepsCredentialsPerAPIURL(t *testing.T) {
	store := Store{Path: filepath.Join(t.TempDir(), "stackradar", "credentials.json")}
	production := Credentials{AccessToken: "a1", RefreshToken: "r1", ExpiresAt: time.Date(2026, 12, 15, 20, 0, 0, 0, time.UTC)}
	local := Credentials{AccessToken: "a2", RefreshToken: "r2", ExpiresAt: time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)}

	if _, ok, err := store.Get("https://stackradar.com"); err != nil || ok {
		t.Fatalf("expected no credentials before the first sign-in, got ok=%v err=%v", ok, err)
	}
	if err := store.Put(t.Context(), "https://stackradar.com", production); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(t.Context(), "http://127.0.0.1:8000", local); err != nil {
		t.Fatal(err)
	}

	got, ok, err := store.Get("https://stackradar.com")
	if err != nil || !ok || got != production {
		t.Fatalf("expected %+v, got %+v ok=%v err=%v", production, got, ok, err)
	}

	deleted, err := store.Delete(t.Context(), "https://stackradar.com")
	if err != nil || !deleted {
		t.Fatalf("expected the entry to be deleted, got %v %v", deleted, err)
	}
	if _, ok, _ := store.Get("https://stackradar.com"); ok {
		t.Fatal("expected the deleted entry to be gone")
	}
	if got, ok, _ := store.Get("http://127.0.0.1:8000"); !ok || got != local {
		t.Fatalf("expected the other entry to stay, got %+v", got)
	}

	entries, err := os.ReadDir(filepath.Dir(store.Path))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() != "credentials.json" && entry.Name() != "credentials.json.lock" {
			t.Fatalf("expected no temporary file to be left, got %v", entries)
		}
	}
}

func TestStoreRestrictsTheFileAndFolderToTheOwner(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permissions")
	}

	dir := filepath.Join(t.TempDir(), "stackradar")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	store := Store{Path: filepath.Join(dir, "credentials.json")}
	if err := store.Put(t.Context(), "https://stackradar.com", Credentials{AccessToken: "a", RefreshToken: "r"}); err != nil {
		t.Fatal(err)
	}

	assertMode(t, store.Path, 0o600)
	assertMode(t, dir, 0o700)
}

func TestStoreRefusesAMalformedFile(t *testing.T) {
	for _, content := range []string{"{", "null", "[]"} {
		store := Store{Path: filepath.Join(t.TempDir(), "credentials.json")}
		if err := os.WriteFile(store.Path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}

		if _, _, err := store.Get("https://stackradar.com"); err == nil {
			t.Fatalf("expected an error for %q", content)
		}
		if err := store.Put(t.Context(), "https://stackradar.com", Credentials{AccessToken: "a"}); err == nil {
			t.Fatalf("expected Put to refuse %q rather than replace it", content)
		}
	}
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("expected %s to have mode %o, got %o", path, want, got)
	}
}
