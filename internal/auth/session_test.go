package auth

import (
	"errors"
	"net/http"
	"net/url"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

const sessionAPIURL = "https://stackradar.example"

func newTestSession(t *testing.T, server *oauthServer, now time.Time) Session {
	t.Helper()

	clock := func() time.Time { return now }

	return Session{
		APIURL: sessionAPIURL,
		Store:  Store{Path: filepath.Join(t.TempDir(), "credentials.json")},
		OAuth:  OAuthClient{BaseURL: server.URL, HTTPClient: server.Client(), Now: clock},
		Now:    clock,
	}
}

func rotatingRefresh(t *testing.T, accepted string, next string) func(url.Values) (int, any) {
	t.Helper()

	return func(form url.Values) (int, any) {
		if form.Get("refresh_token") != accepted || form.Get("scope") != Scope {
			return http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "Token has been revoked"}
		}
		return http.StatusOK, map[string]any{"access_token": "access-" + next, "refresh_token": "refresh-" + next, "expires_in": 28800}
	}
}

func TestSessionUsesAValidTokenWithoutRefreshing(t *testing.T) {
	server := newOAuthServer(t)
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	session := newTestSession(t, server, now)
	if err := session.Store.Put(t.Context(), sessionAPIURL, Credentials{AccessToken: "access-1", RefreshToken: "refresh-1", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}

	token, err := session.Token(t.Context(), time.Minute)
	if err != nil || token != "access-1" {
		t.Fatalf("expected access-1, got %q %v", token, err)
	}
	if server.lastForm() != nil {
		t.Fatal("expected no refresh")
	}
}

func TestSessionRefreshesNearExpiryAndStoresTheRotatedToken(t *testing.T) {
	server := newOAuthServer(t)
	server.refresh = rotatingRefresh(t, "refresh-1", "2")
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	session := newTestSession(t, server, now)
	if err := session.Store.Put(t.Context(), sessionAPIURL, Credentials{AccessToken: "access-1", RefreshToken: "refresh-1", ExpiresAt: now.Add(30 * time.Second)}); err != nil {
		t.Fatal(err)
	}

	token, err := session.Token(t.Context(), time.Minute)
	if err != nil || token != "access-2" {
		t.Fatalf("expected access-2, got %q %v", token, err)
	}

	stored, _, err := session.Store.Get(sessionAPIURL)
	if err != nil {
		t.Fatal(err)
	}
	want := Credentials{AccessToken: "access-2", RefreshToken: "refresh-2", ExpiresAt: now.Add(8 * time.Hour)}
	if stored != want {
		t.Fatalf("expected %+v to be stored, got %+v", want, stored)
	}
	if form := server.lastForm(); form.Get("grant_type") != "refresh_token" || form.Get("client_id") != ClientID {
		t.Fatalf("unexpected refresh request %v", form)
	}
}

func TestSessionUsesTheTokenAnotherProcessRefreshed(t *testing.T) {
	server := newOAuthServer(t)
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	session := newTestSession(t, server, now)
	// Another process refreshed after this one read access-1.
	if err := session.Store.Put(t.Context(), sessionAPIURL, Credentials{AccessToken: "access-2", RefreshToken: "refresh-2", ExpiresAt: now.Add(8 * time.Hour)}); err != nil {
		t.Fatal(err)
	}

	token, err := session.refresh(t.Context(), Credentials{AccessToken: "access-1", RefreshToken: "refresh-1", ExpiresAt: now}, time.Minute)
	if err != nil || token != "access-2" {
		t.Fatalf("expected the other process's access-2, got %q %v", token, err)
	}
	if server.lastForm() != nil {
		t.Fatal("expected no refresh request")
	}
}

func TestSessionRefreshesWithTheRefreshTokenAnotherProcessStored(t *testing.T) {
	server := newOAuthServer(t)
	server.refresh = rotatingRefresh(t, "refresh-2", "3")
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	session := newTestSession(t, server, now)
	// Stored by another process, with an access token already expired.
	if err := session.Store.Put(t.Context(), sessionAPIURL, Credentials{AccessToken: "access-2", RefreshToken: "refresh-2", ExpiresAt: now}); err != nil {
		t.Fatal(err)
	}

	token, err := session.refresh(t.Context(), Credentials{AccessToken: "access-1", RefreshToken: "refresh-1", ExpiresAt: now}, time.Minute)
	if err != nil || token != "access-3" {
		t.Fatalf("expected access-3, got %q %v", token, err)
	}
	if stored, _, _ := session.Store.Get(sessionAPIURL); stored.RefreshToken != "refresh-3" {
		t.Fatalf("expected refresh-3 to be stored, got %+v", stored)
	}
}

func TestSessionRefreshAfterARefusalUsesATokenRefreshedMeanwhile(t *testing.T) {
	server := newOAuthServer(t)
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	session := newTestSession(t, server, now)
	// The API refused access-1, but another process has already replaced it.
	if err := session.Store.Put(t.Context(), sessionAPIURL, Credentials{AccessToken: "access-2", RefreshToken: "refresh-2", ExpiresAt: now.Add(8 * time.Hour)}); err != nil {
		t.Fatal(err)
	}

	token, err := session.Refresh(t.Context(), "access-1")
	if err != nil || token != "access-2" {
		t.Fatalf("expected access-2 without a refresh, got %q %v", token, err)
	}
	if server.lastForm() != nil {
		t.Fatal("expected no refresh request")
	}

	server.refresh = rotatingRefresh(t, "refresh-2", "3")
	if token, err := session.Refresh(t.Context(), "access-2"); err != nil || token != "access-3" {
		t.Fatalf("expected a refusal of the stored token to refresh it, got %q %v", token, err)
	}
}

func TestSessionDoesNotRestoreASignInDeletedMeanwhile(t *testing.T) {
	server := newOAuthServer(t)
	server.refresh = rotatingRefresh(t, "refresh-1", "2")
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	session := newTestSession(t, server, now)

	_, err := session.refresh(t.Context(), Credentials{AccessToken: "access-1", RefreshToken: "refresh-1", ExpiresAt: now}, time.Minute)
	if !errors.Is(err, ErrNotSignedIn) {
		t.Fatalf("expected ErrNotSignedIn, got %v", err)
	}
	if _, ok, _ := session.Store.Get(sessionAPIURL); ok {
		t.Fatal("expected the sign-in to stay deleted")
	}
}

func TestParallelRefreshesUseOneRefreshToken(t *testing.T) {
	server := newOAuthServer(t)
	var mu sync.Mutex
	used := map[string]int{}
	server.refresh = func(form url.Values) (int, any) {
		mu.Lock()
		defer mu.Unlock()
		used[form.Get("refresh_token")]++
		if form.Get("refresh_token") != "refresh-1" || used["refresh-1"] > 1 {
			return http.StatusBadRequest, map[string]string{"error": "invalid_grant"}
		}
		time.Sleep(20 * time.Millisecond)
		return http.StatusOK, map[string]any{"access_token": "access-2", "refresh_token": "refresh-2", "expires_in": 28800}
	}
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	session := newTestSession(t, server, now)
	if err := session.Store.Put(t.Context(), sessionAPIURL, Credentials{AccessToken: "access-1", RefreshToken: "refresh-1", ExpiresAt: now}); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	tokens := make([]string, 5)
	errs := make([]error, 5)
	for index := range 5 {
		wg.Go(func() {
			// Each one reads the expired token before any refresh, as parallel processes would.
			tokens[index], errs[index] = session.refresh(t.Context(), Credentials{AccessToken: "access-1", RefreshToken: "refresh-1", ExpiresAt: now}, time.Minute)
		})
	}
	wg.Wait()

	for index := range 5 {
		if errs[index] != nil || tokens[index] != "access-2" {
			t.Fatalf("expected every caller to get access-2, got %q %v", tokens[index], errs[index])
		}
	}
	if used["refresh-1"] != 1 || len(used) != 1 {
		t.Fatalf("expected a single refresh, got %v", used)
	}
}

func TestSessionReportsAnExpiredSignIn(t *testing.T) {
	server := newOAuthServer(t)
	server.refresh = rotatingRefresh(t, "someone-else", "2")
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	session := newTestSession(t, server, now)
	if err := session.Store.Put(t.Context(), sessionAPIURL, Credentials{AccessToken: "access-1", RefreshToken: "refresh-1", ExpiresAt: now}); err != nil {
		t.Fatal(err)
	}

	if _, err := session.Token(t.Context(), time.Minute); !errors.Is(err, ErrSignInExpired) {
		t.Fatalf("expected ErrSignInExpired, got %v", err)
	}
	if _, err := session.Refresh(t.Context(), "access-1"); !errors.Is(err, ErrSignInExpired) {
		t.Fatalf("expected ErrSignInExpired, got %v", err)
	}
}

func TestSessionWithoutCredentials(t *testing.T) {
	server := newOAuthServer(t)
	session := newTestSession(t, server, time.Now())

	if _, err := session.Token(t.Context(), time.Minute); !errors.Is(err, ErrNotSignedIn) {
		t.Fatalf("expected ErrNotSignedIn, got %v", err)
	}
}
