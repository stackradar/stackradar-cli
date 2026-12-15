package auth

import (
	"context"
	"errors"
	"time"
)

var (
	// ErrNotSignedIn means there are no credentials for the API URL.
	ErrNotSignedIn = errors.New("not signed in")
	// ErrSignInExpired means the stored sign-in can no longer be refreshed.
	ErrSignInExpired = errors.New("the sign-in expired")
)

// Session hands out access tokens for one API URL, refreshing stored
// credentials when they are about to expire.
type Session struct {
	APIURL string
	Store  Store
	OAuth  OAuthClient
	Now    func() time.Time
}

// Token returns a stored access token that is valid for at least
// minValidity, refreshing it first when it is not.
func (session Session) Token(ctx context.Context, minValidity time.Duration) (string, error) {
	credentials, ok, err := session.Store.Get(session.APIURL)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", ErrNotSignedIn
	}
	if session.now().Add(minValidity).Before(credentials.ExpiresAt) {
		return credentials.AccessToken, nil
	}

	return session.refresh(ctx, credentials, minValidity)
}

// Refresh refreshes the stored credentials, as after the API refused their
// access token, and returns the new access token.
func (session Session) Refresh(ctx context.Context) (string, error) {
	credentials, ok, err := session.Store.Get(session.APIURL)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", ErrNotSignedIn
	}

	return session.refresh(ctx, credentials, 0)
}

func (session Session) refresh(ctx context.Context, credentials Credentials, minValidity time.Duration) (string, error) {
	unlock, err := session.Store.lock(ctx)
	if err != nil {
		return "", err
	}
	defer unlock()

	// Read again under the lock: another process may have refreshed, or signed
	// out, while this one waited.
	latest, ok, err := session.Store.Get(session.APIURL)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", ErrNotSignedIn
	}
	if latest.AccessToken != credentials.AccessToken && session.now().Add(minValidity).Before(latest.ExpiresAt) {
		return latest.AccessToken, nil
	}
	if latest.RefreshToken == "" {
		return "", ErrSignInExpired
	}

	refreshed, err := session.OAuth.Refresh(ctx, latest.RefreshToken)
	if IsInvalidGrant(err) {
		return "", ErrSignInExpired
	}
	if err != nil {
		return "", err
	}
	if refreshed.RefreshToken == "" {
		refreshed.RefreshToken = latest.RefreshToken
	}

	if err := session.Store.put(session.APIURL, refreshed); err != nil {
		return "", err
	}

	return refreshed.AccessToken, nil
}

func (session Session) now() time.Time {
	if session.Now != nil {
		return session.Now()
	}

	return time.Now()
}
