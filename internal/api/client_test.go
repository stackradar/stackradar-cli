package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type fakeTokens struct {
	mu        sync.Mutex
	token     string
	refreshed string
	refreshes int
}

func (tokens *fakeTokens) Token(context.Context) (string, error) {
	tokens.mu.Lock()
	defer tokens.mu.Unlock()

	return tokens.token, nil
}

func (tokens *fakeTokens) Refresh(context.Context, string) (string, error) {
	tokens.mu.Lock()
	defer tokens.mu.Unlock()

	tokens.refreshes++
	tokens.token = tokens.refreshed

	return tokens.token, nil
}

func newTestClient(t *testing.T, handler http.HandlerFunc) (Client, *fakeTokens) {
	t.Helper()

	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	tokens := &fakeTokens{token: "access-1", refreshed: "access-2"}

	return Client{BaseURL: server.URL, HTTPClient: server.Client(), UserAgent: "stackradar-cli/test", Tokens: tokens}, tokens
}

func TestOrganizationsFollowsTheCursorAcrossPages(t *testing.T) {
	var requests []string
	client, _ := newTestClient(t, func(writer http.ResponseWriter, request *http.Request) {
		requests = append(requests, request.URL.RequestURI())
		if request.Header.Get("Authorization") != "Bearer access-1" || request.Header.Get("User-Agent") != "stackradar-cli/test" {
			t.Errorf("unexpected headers %v", request.Header)
		}
		writer.Header().Set("Content-Type", "application/json")
		if request.URL.Query().Get("cursor") == "" {
			_, _ = writer.Write([]byte(`{"data":[{"id":"o1","slug":"acme","name":"Acme","role":"owner"}],"links":{"next":"https://elsewhere.example/api/v1/organizations?cursor=abc"},"meta":{"next_cursor":"abc"}}`))
			return
		}
		_, _ = writer.Write([]byte(`{"data":[{"id":"o2","slug":"globex","name":"Globex","role":"reader"}],"links":{"next":null},"meta":{"next_cursor":null}}`))
	})

	items, err := client.Organizations(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	want := []string{"/api/v1/organizations?per_page=100", "/api/v1/organizations?cursor=abc&per_page=100"}
	if strings.Join(requests, " ") != strings.Join(want, " ") {
		t.Fatalf("expected requests %v on the API URL, got %v", want, requests)
	}
	if len(items) != 2 || !strings.Contains(string(items[1]), `"globex"`) {
		t.Fatalf("expected both pages' items, got %s", items)
	}
}

func TestListRefusesARepeatedCursor(t *testing.T) {
	client, _ := newTestClient(t, func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte(`{"data":[],"meta":{"next_cursor":"same"}}`))
	})

	if _, err := client.Organizations(t.Context()); err == nil || !strings.Contains(err.Error(), "repeated") {
		t.Fatalf("expected a repeated cursor to be refused, got %v", err)
	}
}

func TestMembersEscapesTheSlug(t *testing.T) {
	var path string
	client, _ := newTestClient(t, func(writer http.ResponseWriter, request *http.Request) {
		path = request.URL.EscapedPath()
		_, _ = writer.Write([]byte(`{"data":[],"meta":{"next_cursor":null}}`))
	})

	if _, err := client.Members(t.Context(), "../acme"); err != nil {
		t.Fatal(err)
	}
	if path != "/api/v1/organizations/..%2Facme/members" {
		t.Fatalf("expected the slug to stay one path segment, got %q", path)
	}
}

func TestARefusedTokenIsRefreshedOnce(t *testing.T) {
	client, tokens := newTestClient(t, func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer access-2" {
			writer.WriteHeader(http.StatusUnauthorized)
			_, _ = writer.Write([]byte(`{"message":"Unauthenticated."}`))
			return
		}
		_, _ = writer.Write([]byte(`{"data":[{"id":"o1"}],"meta":{"next_cursor":null}}`))
	})

	items, err := client.Organizations(t.Context())
	if err != nil || len(items) != 1 {
		t.Fatalf("expected the retry to succeed, got %v %v", items, err)
	}
	if tokens.refreshes != 1 {
		t.Fatalf("expected one refresh, got %d", tokens.refreshes)
	}
}

func TestATokenRefusedAfterRefreshIsUnauthorized(t *testing.T) {
	client, tokens := newTestClient(t, func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusUnauthorized)
	})

	if _, err := client.Organizations(t.Context()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized, got %v", err)
	}
	if tokens.refreshes != 1 {
		t.Fatalf("expected one refresh, got %d", tokens.refreshes)
	}
}

func TestErrorsCarryTheAPIMessage(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		header  map[string]string
		body    string
		message string
	}{
		{name: "forbidden", status: http.StatusForbidden, body: `{"message":"This action is unauthorized."}`, message: "the API answered HTTP 403: This action is unauthorized."},
		{name: "rate limited", status: http.StatusTooManyRequests, header: map[string]string{"Retry-After": "42"}, body: `{"message":"Too Many Attempts."}`, message: "too many requests; retry after 42 seconds"},
		{name: "control characters", status: http.StatusInternalServerError, body: `{"message":"Server \u001b[31merror"}`, message: "the API answered HTTP 500: Server [31merror"},
		{name: "not json", status: http.StatusBadGateway, body: `<html>`, message: "the API answered HTTP 502"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client, _ := newTestClient(t, func(writer http.ResponseWriter, request *http.Request) {
				for name, value := range test.header {
					writer.Header().Set(name, value)
				}
				writer.WriteHeader(test.status)
				_, _ = writer.Write([]byte(test.body))
			})

			_, err := client.Organizations(t.Context())
			var apiErr *Error
			if !errors.As(err, &apiErr) || apiErr.Status != test.status {
				t.Fatalf("expected an API error with HTTP %d, got %v", test.status, err)
			}
			if err.Error() != test.message {
				t.Fatalf("expected %q, got %q", test.message, err.Error())
			}
		})
	}
}

func TestLogoutPostsWithTheGivenToken(t *testing.T) {
	var method, path, authorization string
	client, _ := newTestClient(t, func(writer http.ResponseWriter, request *http.Request) {
		method, path, authorization = request.Method, request.URL.Path, request.Header.Get("Authorization")
		writer.WriteHeader(http.StatusNoContent)
	})

	if err := client.Logout(t.Context(), "access-9"); err != nil {
		t.Fatal(err)
	}
	if method != http.MethodPost || path != "/api/v1/auth/logout" || authorization != "Bearer access-9" {
		t.Fatalf("unexpected logout request %s %s %q", method, path, authorization)
	}
}

func TestMemberDecodesTheAPIFields(t *testing.T) {
	var member Member
	if err := json.Unmarshal([]byte(`{"id":"u1","name":"Ada","email":"ada@example.com","role":"owner","mfa_enabled":true,"joined_at":null}`), &member); err != nil {
		t.Fatal(err)
	}
	if member.Name != "Ada" || !member.MFAEnabled || member.JoinedAt != nil {
		t.Fatalf("unexpected member %+v", member)
	}
}

func TestListRefusesAResponseWithoutData(t *testing.T) {
	for _, body := range []string{`{}`, `null`, `{"data":null}`} {
		client, _ := newTestClient(t, func(writer http.ResponseWriter, request *http.Request) {
			_, _ = writer.Write([]byte(body))
		})

		if _, err := client.Organizations(t.Context()); err == nil {
			t.Fatalf("expected %s to be refused", body)
		}
	}
}
