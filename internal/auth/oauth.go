package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// ClientID identifies the StackRadar CLI to the StackRadar OAuth server.
	ClientID = "01a27973-ca7f-708b-b4e6-488998f54eec"
	// Scope is the access the CLI asks for: read what the person can see.
	Scope = "api:read"

	authorizePath = "/oauth/authorize"
	tokenPath     = "/oauth/token"
)

// OAuthClient talks to the StackRadar OAuth server at BaseURL.
type OAuthClient struct {
	BaseURL    string
	HTTPClient *http.Client
	UserAgent  string
	Now        func() time.Time
}

// TokenError is an error the token endpoint answered with.
type TokenError struct {
	Status      int
	Code        string
	Description string
}

func (err *TokenError) Error() string {
	switch {
	case err.Code != "" && err.Description != "":
		return fmt.Sprintf("token request failed with HTTP %d: %s: %s", err.Status, err.Code, err.Description)
	case err.Code != "":
		return fmt.Sprintf("token request failed with HTTP %d: %s", err.Status, err.Code)
	default:
		return fmt.Sprintf("token request failed with HTTP %d", err.Status)
	}
}

// IsInvalidGrant reports whether err says the code or refresh token was
// refused, for example because it was already used or revoked.
func IsInvalidGrant(err error) bool {
	var tokenErr *TokenError

	return errors.As(err, &tokenErr) && tokenErr.Code == "invalid_grant"
}

// NewVerifier returns a PKCE code verifier: 32 random bytes, base64url.
func NewVerifier() (string, error) {
	return randomString(32)
}

// NewState returns a random OAuth state.
func NewState() (string, error) {
	return randomString(32)
}

// Challenge is the S256 PKCE challenge of verifier.
func Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))

	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func randomString(size int) (string, error) {
	buffer := make([]byte, size)
	if _, err := rand.Read(buffer); err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(buffer), nil
}

// AuthorizeURL is the page where the person approves the sign-in.
func (client OAuthClient) AuthorizeURL(redirectURI string, state string, challenge string) string {
	query := url.Values{
		"response_type":         {"code"},
		"client_id":             {ClientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {Scope},
		"state":                 {state},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}

	return client.BaseURL + authorizePath + "?" + query.Encode()
}

// ExchangeCode trades an authorization code for credentials.
func (client OAuthClient) ExchangeCode(ctx context.Context, code string, verifier string, redirectURI string) (Credentials, error) {
	return client.requestToken(ctx, url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {ClientID},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
		"code":          {code},
	})
}

// Refresh trades a refresh token for new credentials. The server revokes the
// refresh token it was given.
func (client OAuthClient) Refresh(ctx context.Context, refreshToken string) (Credentials, error) {
	return client.requestToken(ctx, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {ClientID},
		"refresh_token": {refreshToken},
		"scope":         {Scope},
	})
}

func (client OAuthClient) requestToken(ctx context.Context, form url.Values) (Credentials, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, client.BaseURL+tokenPath, strings.NewReader(form.Encode()))
	if err != nil {
		return Credentials{}, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", client.UserAgent)

	response, err := client.httpClient().Do(request)
	if err != nil {
		return Credentials{}, fmt.Errorf("token request: %w", err)
	}
	defer func() {
		_ = response.Body.Close()
	}()

	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return Credentials{}, fmt.Errorf("token request: %w", err)
	}

	if response.StatusCode != http.StatusOK {
		var payload struct {
			Error            string `json:"error"`
			ErrorDescription string `json:"error_description"`
		}
		_ = json.Unmarshal(body, &payload)

		return Credentials{}, &TokenError{
			Status:      response.StatusCode,
			Code:        sanitize(payload.Error),
			Description: redact(sanitize(payload.ErrorDescription), form),
		}
	}

	var token struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &token); err != nil {
		return Credentials{}, fmt.Errorf("token request: decode response: %w", err)
	}
	if token.AccessToken == "" {
		return Credentials{}, errors.New("token request: the response has no access token")
	}
	if token.ExpiresIn <= 0 {
		return Credentials{}, errors.New("token request: the response has no expiry")
	}

	return Credentials{
		AccessToken:  token.AccessToken,
		RefreshToken: token.RefreshToken,
		ExpiresAt:    client.now().Add(time.Duration(token.ExpiresIn) * time.Second).UTC(),
	}, nil
}

// redact removes the secrets this request sent from text the server returned.
func redact(text string, form url.Values) string {
	for _, name := range []string{"code", "code_verifier", "refresh_token"} {
		if secret := form.Get(name); secret != "" {
			text = strings.ReplaceAll(text, secret, "[redacted]")
		}
	}

	return text
}

func (client OAuthClient) httpClient() *http.Client {
	if client.HTTPClient != nil {
		return client.HTTPClient
	}

	return http.DefaultClient
}

func (client OAuthClient) now() time.Time {
	if client.Now != nil {
		return client.Now()
	}

	return time.Now()
}
