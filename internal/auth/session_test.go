package auth

import (
	"errors"
	"net/http"
	"net/url"
	"path/filepath"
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
	if err := session.Store.Put(sessionAPIURL, Credentials{AccessToken: "access-1", RefreshToken: "refresh-1", ExpiresAt: now.Add(time.Hour)}); err != nil {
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
	if err := session.Store.Put(sessionAPIURL, Credentials{AccessToken: "access-1", RefreshToken: "refresh-1", ExpiresAt: now.Add(30 * time.Second)}); err != nil {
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
	if err := session.Store.Put(sessionAPIURL, Credentials{AccessToken: "access-1", RefreshToken: "refresh-1", ExpiresAt: now}); err != nil {
		t.Fatal(err)
	}
	// Another process refreshes first: refresh-1 is spent and its successor stored.
	server.refresh = func(url.Values) (int, any) {
		if err := session.Store.Put(sessionAPIURL, Credentials{AccessToken: "access-2", RefreshToken: "refresh-2", ExpiresAt: now.Add(8 * time.Hour)}); err != nil {
			t.Error(err)
		}
		return http.StatusBadRequest, map[string]string{"error": "invalid_grant"}
	}

	token, err := session.Token(t.Context(), time.Minute)
	if err != nil || token != "access-2" {
		t.Fatalf("expected the other process's access-2, got %q %v", token, err)
	}
}

func TestSessionRefreshesWithTheRefreshTokenAnotherProcessStored(t *testing.T) {
	server := newOAuthServer(t)
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	session := newTestSession(t, server, now)
	if err := session.Store.Put(sessionAPIURL, Credentials{AccessToken: "access-1", RefreshToken: "refresh-1", ExpiresAt: now}); err != nil {
		t.Fatal(err)
	}
	server.refresh = func(form url.Values) (int, any) {
		if form.Get("refresh_token") == "refresh-1" {
			// Stored by another process, with an access token already expired.
			if err := session.Store.Put(sessionAPIURL, Credentials{AccessToken: "access-2", RefreshToken: "refresh-2", ExpiresAt: now}); err != nil {
				t.Error(err)
			}
			return http.StatusBadRequest, map[string]string{"error": "invalid_grant"}
		}
		return rotatingRefresh(t, "refresh-2", "3")(form)
	}

	token, err := session.Token(t.Context(), time.Minute)
	if err != nil || token != "access-3" {
		t.Fatalf("expected access-3, got %q %v", token, err)
	}
	if stored, _, _ := session.Store.Get(sessionAPIURL); stored.RefreshToken != "refresh-3" {
		t.Fatalf("expected refresh-3 to be stored, got %+v", stored)
	}
}

func TestSessionReportsAnExpiredSignIn(t *testing.T) {
	server := newOAuthServer(t)
	server.refresh = rotatingRefresh(t, "someone-else", "2")
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	session := newTestSession(t, server, now)
	if err := session.Store.Put(sessionAPIURL, Credentials{AccessToken: "access-1", RefreshToken: "refresh-1", ExpiresAt: now}); err != nil {
		t.Fatal(err)
	}

	if _, err := session.Token(t.Context(), time.Minute); !errors.Is(err, ErrSignInExpired) {
		t.Fatalf("expected ErrSignInExpired, got %v", err)
	}
	if _, err := session.Refresh(t.Context()); !errors.Is(err, ErrSignInExpired) {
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
