// Package api reads the StackRadar API.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"unicode"
)

const (
	pageSize = 100
	// maxPages stops a list that never ends, such as one whose cursor repeats.
	maxPages = 10000
)

// ErrUnauthorized means the API refused the access token, even after a refresh.
var ErrUnauthorized = errors.New("the API refused the access token")

// TokenSource provides the access token sent with each request.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
	// Refresh returns a new access token after the API refused rejected.
	Refresh(ctx context.Context, rejected string) (string, error)
}

// Client sends requests to the StackRadar API at BaseURL.
type Client struct {
	BaseURL    string
	HTTPClient *http.Client
	UserAgent  string
	Tokens     TokenSource
}

// Error is a non-2xx answer from the API.
type Error struct {
	Status     int
	Message    string
	RetryAfter string
}

func (err *Error) Error() string {
	if err.Status == http.StatusTooManyRequests {
		if err.RetryAfter != "" {
			return fmt.Sprintf("too many requests; retry after %s seconds", err.RetryAfter)
		}
		return "too many requests; retry in a minute"
	}
	if err.Message != "" {
		return fmt.Sprintf("the API answered HTTP %d: %s", err.Status, err.Message)
	}

	return fmt.Sprintf("the API answered HTTP %d", err.Status)
}

// Organization is one organization the caller belongs to.
type Organization struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
	Role string `json:"role"`
}

// Member is one member of an organization.
type Member struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Email      string  `json:"email"`
	Role       string  `json:"role"`
	MFAEnabled bool    `json:"mfa_enabled"`
	JoinedAt   *string `json:"joined_at"`
}

// Organizations lists every organization the caller belongs to, as the raw
// objects the API returned.
func (client Client) Organizations(ctx context.Context) ([]json.RawMessage, error) {
	return client.list(ctx, "/api/v1/organizations")
}

// Members lists every member of the organization with slug.
func (client Client) Members(ctx context.Context, slug string) ([]json.RawMessage, error) {
	return client.list(ctx, "/api/v1/organizations/"+url.PathEscape(slug)+"/members")
}

// Logout revokes the access token and its refresh token on the server.
func (client Client) Logout(ctx context.Context, accessToken string) error {
	response, err := client.send(ctx, http.MethodPost, client.BaseURL+"/api/v1/auth/logout", accessToken)
	if err != nil {
		return err
	}
	defer closeBody(response)

	if response.StatusCode/100 != 2 {
		return responseError(response)
	}

	return nil
}

type page struct {
	Data []json.RawMessage `json:"data"`
	Meta struct {
		NextCursor *string `json:"next_cursor"`
	} `json:"meta"`
}

// list reads every page of a cursor-paginated list. It builds each page's
// address from the next cursor on BaseURL, so the token never goes to an
// address taken from a response.
func (client Client) list(ctx context.Context, path string) ([]json.RawMessage, error) {
	items := []json.RawMessage{}
	seen := map[string]bool{}
	cursor := ""

	for range maxPages {
		query := url.Values{"per_page": {fmt.Sprint(pageSize)}}
		if cursor != "" {
			query.Set("cursor", cursor)
		}

		var decoded page
		if err := client.getJSON(ctx, client.BaseURL+path+"?"+query.Encode(), &decoded); err != nil {
			return nil, err
		}
		if decoded.Data == nil {
			return nil, errors.New("decode the API response: it has no data list")
		}
		items = append(items, decoded.Data...)

		if decoded.Meta.NextCursor == nil || *decoded.Meta.NextCursor == "" {
			return items, nil
		}
		cursor = *decoded.Meta.NextCursor
		if seen[cursor] {
			return nil, errors.New("the API repeated a page cursor")
		}
		seen[cursor] = true
	}

	return nil, fmt.Errorf("the list has more than %d pages", maxPages)
}

func (client Client) getJSON(ctx context.Context, target string, decoded any) error {
	token, err := client.Tokens.Token(ctx)
	if err != nil {
		return err
	}

	response, err := client.send(ctx, http.MethodGet, target, token)
	if err != nil {
		return err
	}
	if response.StatusCode == http.StatusUnauthorized {
		closeBody(response)

		token, err = client.Tokens.Refresh(ctx, token)
		if err != nil {
			return err
		}
		response, err = client.send(ctx, http.MethodGet, target, token)
		if err != nil {
			return err
		}
		if response.StatusCode == http.StatusUnauthorized {
			closeBody(response)
			return ErrUnauthorized
		}
	}
	defer closeBody(response)

	if response.StatusCode != http.StatusOK {
		return responseError(response)
	}
	if err := json.NewDecoder(response.Body).Decode(decoded); err != nil {
		return fmt.Errorf("decode the API response: %w", err)
	}

	return nil
}

func (client Client) send(ctx context.Context, method string, target string, token string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, method, target, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", client.UserAgent)

	response, err := client.httpClient().Do(request)
	if err != nil {
		return nil, fmt.Errorf("request the StackRadar API: %w", err)
	}

	return response, nil
}

func (client Client) httpClient() *http.Client {
	if client.HTTPClient != nil {
		return client.HTTPClient
	}

	return http.DefaultClient
}

func responseError(response *http.Response) error {
	apiErr := &Error{
		Status:     response.StatusCode,
		RetryAfter: sanitize(strings.TrimSpace(response.Header.Get("Retry-After"))),
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err == nil {
		var payload struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(bytes.TrimSpace(body), &payload) == nil {
			apiErr.Message = sanitize(payload.Message)
		}
	}

	return apiErr
}

func closeBody(response *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
	_ = response.Body.Close()
}

func sanitize(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, text)
}
