package auth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

const goodCode = "def502good"

// oauthServer fakes the StackRadar token endpoint. It accepts goodCode only
// with the verifier of the challenge and the redirect URI the test registers.
type oauthServer struct {
	*httptest.Server

	mu          sync.Mutex
	challenge   string
	redirectURI string
	forms       []url.Values
	refresh     func(form url.Values) (int, any)
}

func newOAuthServer(t *testing.T) *oauthServer {
	t.Helper()

	server := &oauthServer{}
	server.Server = httptest.NewServer(http.HandlerFunc(server.handle))
	t.Cleanup(server.Close)

	return server
}

func (server *oauthServer) handle(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost || request.URL.Path != "/oauth/token" {
		http.NotFound(writer, request)
		return
	}
	if err := request.ParseForm(); err != nil {
		writer.WriteHeader(http.StatusBadRequest)
		return
	}

	server.mu.Lock()
	server.forms = append(server.forms, request.PostForm)
	challenge, redirectURI, refresh := server.challenge, server.redirectURI, server.refresh
	server.mu.Unlock()

	form := request.PostForm
	if form.Get("client_id") != ClientID {
		writeJSON(writer, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}

	switch form.Get("grant_type") {
	case "authorization_code":
		if form.Get("code") != goodCode || Challenge(form.Get("code_verifier")) != challenge || form.Get("redirect_uri") != redirectURI {
			writeJSON(writer, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "The provided authorization grant is invalid"})
			return
		}
		writeJSON(writer, http.StatusOK, map[string]any{"token_type": "Bearer", "access_token": "access-1", "refresh_token": "refresh-1", "expires_in": 28800})
	case "refresh_token":
		if refresh == nil {
			writeJSON(writer, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			return
		}
		status, body := refresh(form)
		writeJSON(writer, status, body)
	default:
		writeJSON(writer, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
	}
}

func (server *oauthServer) lastForm() url.Values {
	server.mu.Lock()
	defer server.mu.Unlock()

	if len(server.forms) == 0 {
		return nil
	}

	return server.forms[len(server.forms)-1]
}

func writeJSON(writer http.ResponseWriter, status int, body any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(body)
}

type loginOutcome struct {
	credentials Credentials
	err         error
}

type loginRun struct {
	authorize *url.URL
	state     string
	redirect  string
	done      chan loginOutcome
}

// startLogin starts a sign-in and waits until it has opened its address.
func startLogin(t *testing.T, server *oauthServer, input io.Reader, prompt io.Writer) loginRun {
	t.Helper()

	opened := make(chan string, 1)
	run := loginRun{done: make(chan loginOutcome, 1)}
	go func() {
		credentials, err := Login(t.Context(), LoginOptions{
			OAuth: OAuthClient{BaseURL: server.URL, HTTPClient: server.Client(), UserAgent: "stackradar-cli/test"},
			Open: func(target string) error {
				opened <- target
				return nil
			},
			Input:   input,
			Prompt:  prompt,
			Timeout: 5 * time.Second,
		})
		run.done <- loginOutcome{credentials: credentials, err: err}
	}()

	select {
	case target := <-opened:
		authorize, err := url.Parse(target)
		if err != nil {
			t.Fatal(err)
		}
		run.authorize = authorize
	case outcome := <-run.done:
		t.Fatalf("login ended before opening the browser: %v", outcome.err)
	}

	query := run.authorize.Query()
	run.state = query.Get("state")
	run.redirect = query.Get("redirect_uri")

	server.mu.Lock()
	server.challenge = query.Get("code_challenge")
	server.redirectURI = run.redirect
	server.mu.Unlock()

	return run
}

func (run loginRun) wait(t *testing.T) loginOutcome {
	t.Helper()

	select {
	case outcome := <-run.done:
		return outcome
	case <-time.After(10 * time.Second):
		t.Fatal("login did not finish")
		return loginOutcome{}
	}
}

func (run loginRun) callback(t *testing.T, query url.Values) int {
	t.Helper()

	response, err := http.Get(run.redirect + "?" + query.Encode())
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()

	return response.StatusCode
}

func assertSignedIn(t *testing.T, outcome loginOutcome) {
	t.Helper()

	if outcome.err != nil {
		t.Fatalf("expected the sign-in to succeed, got %v", outcome.err)
	}
	if outcome.credentials.AccessToken != "access-1" || outcome.credentials.RefreshToken != "refresh-1" {
		t.Fatalf("unexpected credentials %+v", outcome.credentials)
	}
	if remaining := time.Until(outcome.credentials.ExpiresAt); remaining < 7*time.Hour || remaining > 9*time.Hour {
		t.Fatalf("expected the token to expire in about 8 hours, got %s", remaining)
	}
}

func TestLoginAuthorizeURLAsksForReadScopeWithPKCE(t *testing.T) {
	server := newOAuthServer(t)
	input, _ := io.Pipe()
	run := startLogin(t, server, input, io.Discard)

	query := run.authorize.Query()
	if run.authorize.Path != "/oauth/authorize" || !strings.HasPrefix(server.URL+"/oauth/authorize", run.authorize.Scheme+"://"+run.authorize.Host) {
		t.Fatalf("unexpected authorize address %s", run.authorize)
	}
	for name, want := range map[string]string{
		"response_type":         "code",
		"client_id":             ClientID,
		"scope":                 "api:read",
		"code_challenge_method": "S256",
	} {
		if got := query.Get(name); got != want {
			t.Fatalf("expected %s=%q, got %q", name, want, got)
		}
	}
	if len(query.Get("state")) < 32 || len(query.Get("code_challenge")) != 43 {
		t.Fatalf("expected a random state and an S256 challenge, got %q and %q", query.Get("state"), query.Get("code_challenge"))
	}
	if query.Has("resource") || query.Has("prompt") {
		t.Fatalf("expected no resource or prompt parameter, got %s", query.Encode())
	}
	redirect, err := url.Parse(run.redirect)
	if err != nil || redirect.Scheme != "http" || redirect.Hostname() != "127.0.0.1" || redirect.Port() == "" || redirect.Path != "/callback" {
		t.Fatalf("expected a loopback redirect with a port, got %q", run.redirect)
	}

	run.callback(t, url.Values{"code": {goodCode}, "state": {run.state}})
	assertSignedIn(t, run.wait(t))
}

func TestLoginCompletesByCallbackWhileInputStaysOpen(t *testing.T) {
	server := newOAuthServer(t)
	input, writer := io.Pipe()
	defer func() {
		_ = writer.Close()
	}()
	run := startLogin(t, server, input, io.Discard)

	if status := run.callback(t, url.Values{"code": {goodCode}, "state": {run.state}}); status != http.StatusOK {
		t.Fatalf("expected the callback page, got HTTP %d", status)
	}
	assertSignedIn(t, run.wait(t))

	form := server.lastForm()
	if form.Get("grant_type") != "authorization_code" || form.Get("redirect_uri") != run.redirect {
		t.Fatalf("expected the code exchange to repeat the redirect URI %q, got %v", run.redirect, form)
	}
	if Challenge(form.Get("code_verifier")) != run.authorize.Query().Get("code_challenge") {
		t.Fatal("expected the verifier to match the challenge")
	}
}

func TestLoginRefusesACallbackWithAnotherState(t *testing.T) {
	server := newOAuthServer(t)
	run := startLogin(t, server, strings.NewReader(""), io.Discard)

	if status := run.callback(t, url.Values{"code": {goodCode}, "state": {"forged"}}); status != http.StatusBadRequest {
		t.Fatalf("expected a forged state to be refused, got HTTP %d", status)
	}
	if status := run.callback(t, url.Values{"code": {goodCode}}); status != http.StatusBadRequest {
		t.Fatalf("expected a missing state to be refused, got HTTP %d", status)
	}
	select {
	case outcome := <-run.done:
		t.Fatalf("expected the sign-in to keep waiting, got %v", outcome.err)
	default:
	}

	run.callback(t, url.Values{"code": {goodCode}, "state": {run.state}})
	assertSignedIn(t, run.wait(t))
}

func TestCallbackTakesASingleCode(t *testing.T) {
	var once sync.Once
	delivered := 0
	handler := callbackHandler("state-1", func(authorizationResult) bool {
		first := false
		once.Do(func() {
			delivered++
			first = true
		})
		return first
	})

	statuses := []int{}
	for range 2 {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/callback?code=c&state=state-1", nil))
		statuses = append(statuses, recorder.Code)
	}

	if delivered != 1 || statuses[0] != http.StatusOK || statuses[1] != http.StatusConflict {
		t.Fatalf("expected one code to be taken, got %d deliveries and statuses %v", delivered, statuses)
	}
}

func TestLoginFailsOnAnErrorCallback(t *testing.T) {
	server := newOAuthServer(t)
	run := startLogin(t, server, strings.NewReader(""), io.Discard)

	run.callback(t, url.Values{"error": {"access_denied"}, "error_description": {"The resource owner denied the request.\x1b[2J"}, "state": {run.state}})

	outcome := run.wait(t)
	var authErr *AuthorizationError
	if !errors.As(outcome.err, &authErr) || authErr.Code != "access_denied" {
		t.Fatalf("expected access_denied, got %v", outcome.err)
	}
	if strings.Contains(outcome.err.Error(), "\x1b") {
		t.Fatalf("expected control characters to be removed, got %q", outcome.err.Error())
	}
	if server.lastForm() != nil {
		t.Fatal("expected no token request")
	}
}

func TestLoginCompletesWithAPastedAddress(t *testing.T) {
	server := newOAuthServer(t)
	input, writer := io.Pipe()
	run := startLogin(t, server, input, io.Discard)

	// The browser ran elsewhere, so the port in the pasted address does not matter.
	pasted := "http://127.0.0.1:1/callback?" + url.Values{"code": {goodCode}, "state": {run.state}}.Encode()
	if _, err := io.WriteString(writer, "  "+pasted+"  \n"); err != nil {
		t.Fatal(err)
	}

	assertSignedIn(t, run.wait(t))
	if got := server.lastForm().Get("redirect_uri"); got != run.redirect {
		t.Fatalf("expected the code exchange to send %q, got %q", run.redirect, got)
	}
}

func TestLoginCompletesWithAPastedQueryString(t *testing.T) {
	server := newOAuthServer(t)
	input, writer := io.Pipe()
	run := startLogin(t, server, input, io.Discard)

	if _, err := io.WriteString(writer, url.Values{"code": {goodCode}, "state": {run.state}}.Encode()+"\n"); err != nil {
		t.Fatal(err)
	}

	assertSignedIn(t, run.wait(t))
}

func TestLoginCompletesWithAPastedCode(t *testing.T) {
	server := newOAuthServer(t)
	input, writer := io.Pipe()
	run := startLogin(t, server, input, io.Discard)

	if _, err := io.WriteString(writer, goodCode+"\n"); err != nil {
		t.Fatal(err)
	}

	assertSignedIn(t, run.wait(t))
}

func TestLoginFailsWhenAPastedCodeBelongsToAnotherSignIn(t *testing.T) {
	server := newOAuthServer(t)
	input, writer := io.Pipe()
	run := startLogin(t, server, input, io.Discard)

	if _, err := io.WriteString(writer, "def502other\n"); err != nil {
		t.Fatal(err)
	}

	outcome := run.wait(t)
	if !IsInvalidGrant(outcome.err) {
		t.Fatalf("expected the code exchange to be refused, got %v", outcome.err)
	}
}

func TestLoginKeepsWaitingAfterAPasteWithAnotherState(t *testing.T) {
	server := newOAuthServer(t)
	input, writer := io.Pipe()
	prompt := &syncBuffer{}
	run := startLogin(t, server, input, prompt)

	for _, line := range []string{
		"http://127.0.0.1:1/callback?" + url.Values{"code": {goodCode}, "state": {"forged"}}.Encode(),
		"https://evil.example/callback?" + url.Values{"code": {goodCode}, "state": {run.state}}.Encode(),
		"not a code at all",
	} {
		if _, err := io.WriteString(writer, line+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, func() bool { return strings.Count(prompt.String(), "Paste the full address") == 3 })
	if !strings.Contains(prompt.String(), "belongs to another sign-in") {
		t.Fatalf("expected the wrong state to be named, got %q", prompt.String())
	}

	run.callback(t, url.Values{"code": {goodCode}, "state": {run.state}})
	assertSignedIn(t, run.wait(t))
}

func TestLoginFailsOnAPastedError(t *testing.T) {
	server := newOAuthServer(t)
	input, writer := io.Pipe()
	run := startLogin(t, server, input, io.Discard)

	if _, err := io.WriteString(writer, "http://127.0.0.1:1/callback?error=access_denied&state="+run.state+"\n"); err != nil {
		t.Fatal(err)
	}

	outcome := run.wait(t)
	var authErr *AuthorizationError
	if !errors.As(outcome.err, &authErr) || authErr.Code != "access_denied" {
		t.Fatalf("expected access_denied, got %v", outcome.err)
	}
}

func TestLoginWaitsForTheCallbackAfterInputEnds(t *testing.T) {
	server := newOAuthServer(t)
	run := startLogin(t, server, strings.NewReader(""), io.Discard)

	time.Sleep(50 * time.Millisecond)
	run.callback(t, url.Values{"code": {goodCode}, "state": {run.state}})

	assertSignedIn(t, run.wait(t))
}

func TestLoginTimesOut(t *testing.T) {
	server := newOAuthServer(t)

	_, err := Login(context.Background(), LoginOptions{
		OAuth:   OAuthClient{BaseURL: server.URL},
		Timeout: 50 * time.Millisecond,
	})
	if !errors.Is(err, ErrLoginTimedOut) {
		t.Fatalf("expected a timeout, got %v", err)
	}
}

func TestLoginPrintsTheAddressAndThePasteInstructions(t *testing.T) {
	server := newOAuthServer(t)
	prompt := &syncBuffer{}

	_, _ = Login(context.Background(), LoginOptions{
		OAuth:   OAuthClient{BaseURL: server.URL},
		Prompt:  prompt,
		Timeout: 50 * time.Millisecond,
	})

	output := prompt.String()
	if !strings.Contains(output, server.URL+"/oauth/authorize?") {
		t.Fatalf("expected the sign-in address, got %q", output)
	}
	if !strings.Contains(output, "copy the address from the browser's address bar") {
		t.Fatalf("expected the paste instructions, got %q", output)
	}
}

type syncBuffer struct {
	mu     sync.Mutex
	buffer strings.Builder
}

func (buffer *syncBuffer) Write(data []byte) (int, error) {
	buffer.mu.Lock()
	defer buffer.mu.Unlock()

	return buffer.buffer.Write(data)
}

func (buffer *syncBuffer) String() string {
	buffer.mu.Lock()
	defer buffer.mu.Unlock()

	return buffer.buffer.String()
}

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestParsePaste(t *testing.T) {
	const state = "state-1"
	tests := []struct {
		name  string
		line  string
		code  string
		error string
		fails bool
	}{
		{name: "address", line: "http://127.0.0.1:5/callback?code=c1&state=state-1", code: "c1"},
		{name: "ipv6 address", line: "http://[::1]:5/callback?code=c1&state=state-1", code: "c1"},
		{name: "query string", line: "?code=c1&state=state-1", code: "c1"},
		{name: "bare code", line: "def502abc", code: "def502abc"},
		{name: "escaped bare code", line: "def502%2Babc", code: "def502+abc"},
		{name: "bare code with a plus", line: "def502+abc", code: "def502+abc"},
		{name: "bare code with padding", line: "ZGVmNTAy==", code: "ZGVmNTAy=="},
		{name: "declined", line: "error=access_denied&state=state-1", error: "access_denied"},
		{name: "declined without state", line: "error=access_denied", error: "access_denied"},
		{name: "error beats code", line: "code=c1&error=server_error&state=state-1", error: "server_error"},
		{name: "address without state", line: "http://127.0.0.1:5/callback?code=c1", fails: true},
		{name: "query without state", line: "code=c1", fails: true},
		{name: "another state", line: "code=c1&state=other", fails: true},
		{name: "repeated state", line: "code=c1&state=other&state=state-1", fails: true},
		{name: "declined with another state", line: "error=access_denied&state=other", fails: true},
		{name: "remote host", line: "https://evil.example/callback?code=c1&state=state-1", fails: true},
		{name: "another path", line: "http://127.0.0.1:5/other?code=c1&state=state-1", fails: true},
		{name: "words", line: "not a code", fails: true},
		{name: "control characters", line: "def502\x1babc", fails: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result, err := parsePaste(test.line, state)
			if test.fails {
				if err == nil {
					t.Fatalf("expected %q to be refused, got %+v", test.line, result)
				}
				return
			}
			if err != nil {
				t.Fatalf("expected %q to be accepted, got %v", test.line, err)
			}

			var authErr *AuthorizationError
			switch {
			case test.error != "":
				if !errors.As(result.err, &authErr) || authErr.Code != test.error {
					t.Fatalf("expected error %q, got %+v", test.error, result)
				}
			case result.code != test.code || result.err != nil:
				t.Fatalf("expected code %q, got %+v", test.code, result)
			}
		})
	}
}

func TestTokenErrorsAreSanitized(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writeJSON(writer, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "bad\x1b]0;x\x07\x1b[2J"})
	}))
	defer server.Close()

	_, err := OAuthClient{BaseURL: server.URL}.Refresh(t.Context(), "def50200refresh")
	if !IsInvalidGrant(err) || strings.ContainsAny(err.Error(), "\x1b\x07") {
		t.Fatalf("expected a sanitized invalid_grant, got %q", err)
	}
}

func TestTokenErrorsDoNotRepeatTheSubmittedSecrets(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_ = request.ParseForm()
		writeJSON(writer, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "unknown token " + request.PostForm.Get("refresh_token")})
	}))
	defer server.Close()

	_, err := OAuthClient{BaseURL: server.URL}.Refresh(t.Context(), "def50200sekrit")
	if err == nil || strings.Contains(err.Error(), "sekrit") || !strings.Contains(err.Error(), "[redacted]") {
		t.Fatalf("expected the refresh token to be redacted, got %v", err)
	}
}

func TestTokenResponsesNeedAnExpiry(t *testing.T) {
	for _, body := range []map[string]any{
		{"access_token": "a", "refresh_token": "r"},
		{"access_token": "a", "refresh_token": "r", "expires_in": 0},
		{"access_token": "a", "refresh_token": "r", "expires_in": -5},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			writeJSON(writer, http.StatusOK, body)
		}))

		_, err := (OAuthClient{BaseURL: server.URL}).Refresh(t.Context(), "r")
		server.Close()
		if err == nil || !strings.Contains(err.Error(), "expiry") {
			t.Fatalf("expected %v to be refused, got %v", body, err)
		}
	}
}

type failingReader struct {
	data string
	sent bool
}

func (reader *failingReader) Read(buffer []byte) (int, error) {
	if !reader.sent {
		reader.sent = true
		return copy(buffer, reader.data), nil
	}

	return 0, errors.New("read failed")
}

func TestLoginIgnoresAPasteCutShortByAReadError(t *testing.T) {
	server := newOAuthServer(t)
	prompt := &syncBuffer{}
	run := startLogin(t, server, &failingReader{data: "def5"}, prompt)

	waitFor(t, func() bool { return strings.Contains(prompt.String(), "Could not read the pasted text") })
	if server.lastForm() != nil {
		t.Fatal("expected the cut-short paste not to be exchanged")
	}

	run.callback(t, url.Values{"code": {goodCode}, "state": {run.state}})
	assertSignedIn(t, run.wait(t))
}
