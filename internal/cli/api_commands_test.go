package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stackradar/stackradar-cli/internal/auth"
)

// fakeStackRadar serves the OAuth token endpoint and the API. Refresh tokens
// rotate: refresh-N gives access-N+1 and refresh-N+1, and is then spent.
type fakeStackRadar struct {
	*httptest.Server

	mu         sync.Mutex
	valid      map[string]bool
	refresh    map[string]int
	challenge  string
	redirect   string
	routes     map[string]http.HandlerFunc
	logouts    []string
	userAgents []string
}

func newFakeStackRadar(t *testing.T) *fakeStackRadar {
	t.Helper()

	fake := &fakeStackRadar{
		valid:   map[string]bool{},
		refresh: map[string]int{},
		routes:  map[string]http.HandlerFunc{},
	}
	fake.Server = httptest.NewServer(http.HandlerFunc(fake.handle))
	t.Cleanup(fake.Close)

	return fake
}

func (fake *fakeStackRadar) signIn(n int) {
	fake.mu.Lock()
	defer fake.mu.Unlock()

	fake.valid[accessToken(n)] = true
	fake.refresh[refreshToken(n)] = n
}

func (fake *fakeStackRadar) route(pattern string, handler http.HandlerFunc) {
	fake.mu.Lock()
	defer fake.mu.Unlock()

	fake.routes[pattern] = handler
}

func accessToken(n int) string  { return "access-" + string(rune('0'+n)) }
func refreshToken(n int) string { return "refresh-" + string(rune('0'+n)) }

func (fake *fakeStackRadar) handle(writer http.ResponseWriter, request *http.Request) {
	fake.mu.Lock()
	fake.userAgents = append(fake.userAgents, request.Header.Get("User-Agent"))
	fake.mu.Unlock()

	if request.URL.Path == "/oauth/token" {
		fake.token(writer, request)
		return
	}

	token := strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer ")
	fake.mu.Lock()
	valid := fake.valid[token]
	handler := fake.routes[request.Method+" "+request.URL.Path]
	fake.mu.Unlock()

	if !valid {
		writeTestJSON(writer, http.StatusUnauthorized, `{"message":"Unauthenticated."}`)
		return
	}
	if request.Method == http.MethodPost && request.URL.Path == "/api/v1/auth/logout" && handler == nil {
		fake.mu.Lock()
		fake.logouts = append(fake.logouts, token)
		delete(fake.valid, token)
		fake.mu.Unlock()
		writer.WriteHeader(http.StatusNoContent)
		return
	}
	if handler == nil {
		writeTestJSON(writer, http.StatusNotFound, `{"message":"Not Found"}`)
		return
	}

	handler(writer, request)
}

func (fake *fakeStackRadar) token(writer http.ResponseWriter, request *http.Request) {
	if err := request.ParseForm(); err != nil || request.PostForm.Get("client_id") != auth.ClientID {
		writeTestJSON(writer, http.StatusUnauthorized, `{"error":"invalid_client"}`)
		return
	}
	form := request.PostForm

	fake.mu.Lock()
	defer fake.mu.Unlock()

	next := 0
	switch form.Get("grant_type") {
	case "authorization_code":
		sum := sha256.Sum256([]byte(form.Get("code_verifier")))
		if form.Get("code") != "code-1" || base64.RawURLEncoding.EncodeToString(sum[:]) != fake.challenge || form.Get("redirect_uri") != fake.redirect {
			writeTestJSON(writer, http.StatusBadRequest, `{"error":"invalid_grant"}`)
			return
		}
		next = 1
	case "refresh_token":
		n, ok := fake.refresh[form.Get("refresh_token")]
		if !ok || form.Get("scope") != "api:read" {
			writeTestJSON(writer, http.StatusBadRequest, `{"error":"invalid_grant","error_description":"Token has been revoked"}`)
			return
		}
		delete(fake.refresh, form.Get("refresh_token"))
		next = n + 1
	}

	fake.valid[accessToken(next)] = true
	fake.refresh[refreshToken(next)] = next
	body, _ := json.Marshal(map[string]any{"access_token": accessToken(next), "refresh_token": refreshToken(next), "expires_in": 28800})
	writeTestJSON(writer, http.StatusOK, string(body))
}

func writeTestJSON(writer http.ResponseWriter, status int, body string) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_, _ = io.WriteString(writer, body)
}

type apiTest struct {
	t       *testing.T
	fake    *fakeStackRadar
	env     environment
	store   auth.Store
	opened  []string
	stdin   io.Reader
	stderrW io.Writer
}

func newAPITest(t *testing.T) *apiTest {
	t.Helper()

	t.Setenv(apiTokenEnv, "")
	t.Setenv(apiURLEnv, "")

	test := &apiTest{t: t, fake: newFakeStackRadar(t)}
	test.store = auth.Store{Path: filepath.Join(t.TempDir(), "stackradar", "credentials.json")}
	test.env = environment{
		now: time.Now,
		openBrowser: func(target string) error {
			test.opened = append(test.opened, target)
			return nil
		},
		credentialsPath: func() (string, error) { return test.store.Path, nil },
		httpClient:      test.fake.Client(),
		loginTimeout:    5 * time.Second,
	}

	return test
}

func (test *apiTest) run(args ...string) (string, string, error) {
	test.t.Helper()

	var stdout, stderr bytes.Buffer
	streams := Streams{In: test.stdin, Out: &stdout, Err: &stderr}
	if test.stdin == nil {
		streams.In = strings.NewReader("")
	}
	if test.stderrW != nil {
		streams.Err = test.stderrW
	}

	command := newRootCommand(streams, test.env)
	command.SetArgs(append(args, "--api-url", test.fake.URL))
	err := command.Execute()

	return stdout.String(), stderr.String(), err
}

// storeSignIn stores sign-in n, whose access token expires in expiresIn.
func (test *apiTest) storeSignIn(n int, expiresIn time.Duration) {
	test.t.Helper()

	test.fake.signIn(n)
	if err := test.store.Put(context.Background(), test.fake.URL, auth.Credentials{AccessToken: accessToken(n), RefreshToken: refreshToken(n), ExpiresAt: time.Now().Add(expiresIn)}); err != nil {
		test.t.Fatal(err)
	}
}

func (test *apiTest) stored() (auth.Credentials, bool) {
	test.t.Helper()

	credentials, ok, err := test.store.Get(test.fake.URL)
	if err != nil {
		test.t.Fatal(err)
	}

	return credentials, ok
}

type lockedBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (buffer *lockedBuffer) Write(data []byte) (int, error) {
	buffer.mu.Lock()
	defer buffer.mu.Unlock()

	return buffer.buffer.Write(data)
}

func (buffer *lockedBuffer) String() string {
	buffer.mu.Lock()
	defer buffer.mu.Unlock()

	return buffer.buffer.String()
}

func TestHelpListsTheAPICommands(t *testing.T) {
	stdout, _, err := executeForTest(t, "--help")
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"auth", "orgs", "members"} {
		if !strings.Contains(stdout, expected) {
			t.Fatalf("expected help to list %q, got %q", expected, stdout)
		}
	}

	stdout, _, err = executeForTest(t, "auth", "--help")
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"login", "logout", "status", "token", "--api-url", "STACKRADAR_API_TOKEN"} {
		if !strings.Contains(stdout, expected) {
			t.Fatalf("expected auth help to contain %q, got %q", expected, stdout)
		}
	}
}

func TestAuthLoginWithAPastedAddressAndNoBrowser(t *testing.T) {
	test := newAPITest(t)
	stdin, paste := io.Pipe()
	defer func() {
		_ = paste.Close()
	}()
	stderr := &lockedBuffer{}
	test.stdin = stdin
	test.stderrW = stderr

	type result struct {
		stdout string
		err    error
	}
	done := make(chan result, 1)
	go func() {
		stdout, _, err := test.run("auth", "login", "--no-browser")
		done <- result{stdout, err}
	}()

	var authorize *url.URL
	waitUntil(t, func() bool {
		for line := range strings.Lines(stderr.String()) {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, test.fake.URL+"/oauth/authorize?") {
				authorize, _ = url.Parse(line)
				return strings.Contains(stderr.String(), "paste it here")
			}
		}
		return false
	})
	query := authorize.Query()
	test.fake.mu.Lock()
	test.fake.challenge = query.Get("code_challenge")
	test.fake.redirect = query.Get("redirect_uri")
	test.fake.mu.Unlock()

	pasted := "http://127.0.0.1:9/callback?" + url.Values{"code": {"code-1"}, "state": {query.Get("state")}}.Encode()
	if _, err := io.WriteString(paste, pasted+"\n"); err != nil {
		t.Fatal(err)
	}

	var outcome result
	select {
	case outcome = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("login did not finish")
	}
	if outcome.err != nil {
		t.Fatalf("expected login to succeed, got %v (stderr %q)", outcome.err, stderr.String())
	}
	if outcome.stdout != "Signed in to "+test.fake.URL+".\n" {
		t.Fatalf("unexpected stdout %q", outcome.stdout)
	}
	if len(test.opened) != 0 {
		t.Fatalf("expected no browser with --no-browser, got %v", test.opened)
	}
	if credentials, ok := test.stored(); !ok || credentials.AccessToken != "access-1" || credentials.RefreshToken != "refresh-1" {
		t.Fatalf("expected the sign-in to be stored, got %+v", credentials)
	}
	if strings.Contains(stderr.String(), "access-1") {
		t.Fatal("expected the token not to be printed")
	}
}

func TestAuthLoginOpensTheBrowserAndWarnsAboutTheEnvToken(t *testing.T) {
	test := newAPITest(t)
	t.Setenv(apiTokenEnv, "env-token")
	test.env.loginTimeout = 50 * time.Millisecond

	_, stderr, err := test.run("auth", "login")
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected the login to time out, got %v", err)
	}
	if len(test.opened) != 1 || !strings.HasPrefix(test.opened[0], test.fake.URL+"/oauth/authorize?") {
		t.Fatalf("expected the browser to open the authorize address, got %v", test.opened)
	}
	if !strings.Contains(stderr, "STACKRADAR_API_TOKEN is set") {
		t.Fatalf("expected a warning about the env token, got %q", stderr)
	}
}

func TestAuthLoginContinuesWhenTheBrowserCannotOpen(t *testing.T) {
	test := newAPITest(t)
	test.env.loginTimeout = 50 * time.Millisecond
	test.env.openBrowser = func(string) error { return errors.New("no display") }

	_, stderr, err := test.run("auth", "login")
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected the login to wait and time out, got %v", err)
	}
	if !strings.Contains(stderr, "Could not open a browser") {
		t.Fatalf("expected a note about the browser, got %q", stderr)
	}
}

func TestAuthStatus(t *testing.T) {
	test := newAPITest(t)

	_, _, err := test.run("auth", "status")
	if err == nil || !strings.Contains(err.Error(), "not signed in to "+test.fake.URL) {
		t.Fatalf("expected not signed in, got %v", err)
	}

	test.storeSignIn(1, 2*time.Hour)
	stdout, _, err := test.run("auth", "status")
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"api_url: " + test.fake.URL, "source: " + test.store.Path, "(in 2h0m0s)"} {
		if !strings.Contains(stdout, expected) {
			t.Fatalf("expected status to contain %q, got %q", expected, stdout)
		}
	}
	if strings.Contains(stdout, "access-1") || strings.Contains(stdout, "refresh-1") {
		t.Fatalf("expected no token in the status, got %q", stdout)
	}

	t.Setenv(apiTokenEnv, "env-token")
	stdout, _, err = test.run("auth", "status")
	if err != nil || !strings.Contains(stdout, "source: STACKRADAR_API_TOKEN") || strings.Contains(stdout, "env-token") {
		t.Fatalf("expected the env token as the source, got %q %v", stdout, err)
	}

	test.fake.mu.Lock()
	requests := len(test.fake.userAgents)
	test.fake.mu.Unlock()
	if requests != 0 {
		t.Fatalf("expected status to make no request, got %d", requests)
	}
}

func TestAuthTokenRefreshesWhenAboutToExpire(t *testing.T) {
	test := newAPITest(t)
	test.storeSignIn(1, 30*time.Second)

	stdout, _, err := test.run("auth", "token")
	if err != nil || stdout != "access-2\n" {
		t.Fatalf("expected the refreshed token, got %q %v", stdout, err)
	}
	if credentials, _ := test.stored(); credentials.RefreshToken != "refresh-2" {
		t.Fatalf("expected the rotated refresh token to be stored, got %+v", credentials)
	}

	stdout, _, err = test.run("auth", "token")
	if err != nil || stdout != "access-2\n" {
		t.Fatalf("expected the stored token without a refresh, got %q %v", stdout, err)
	}
}

func TestAuthTokenPrefersTheEnvToken(t *testing.T) {
	test := newAPITest(t)
	test.storeSignIn(1, time.Hour)
	t.Setenv(apiTokenEnv, "env-token")

	stdout, _, err := test.run("auth", "token")
	if err != nil || stdout != "env-token\n" {
		t.Fatalf("expected the env token, got %q %v", stdout, err)
	}
}

func TestAuthTokenWhenTheSignInCannotBeRefreshed(t *testing.T) {
	test := newAPITest(t)
	test.storeSignIn(1, -time.Minute)
	test.fake.mu.Lock()
	delete(test.fake.refresh, refreshToken(1))
	test.fake.mu.Unlock()

	_, _, err := test.run("auth", "token")
	if err == nil || err.Error() != "not signed in or the sign-in expired; run `stackradar auth login`" {
		t.Fatalf("expected the sign-in to be reported expired, got %v", err)
	}
}

func TestAuthLogoutRevokesAndDeletes(t *testing.T) {
	test := newAPITest(t)
	test.storeSignIn(1, -time.Minute)

	stdout, stderr, err := test.run("auth", "logout")
	if err != nil || stdout != "Signed out of "+test.fake.URL+".\n" || stderr != "" {
		t.Fatalf("expected a clean logout, got %q %q %v", stdout, stderr, err)
	}
	if strings.Join(test.fake.logouts, ",") != "access-2" {
		t.Fatalf("expected the refreshed token to be revoked, got %v", test.fake.logouts)
	}
	if _, ok := test.stored(); ok {
		t.Fatal("expected the credentials to be deleted")
	}
}

func TestAuthLogoutDeletesEvenWhenTheServerFails(t *testing.T) {
	test := newAPITest(t)
	test.storeSignIn(1, time.Hour)
	test.fake.route("POST /api/v1/auth/logout", func(writer http.ResponseWriter, request *http.Request) {
		writeTestJSON(writer, http.StatusInternalServerError, `{"message":"Server Error"}`)
	})

	stdout, stderr, err := test.run("auth", "logout")
	if err != nil || !strings.HasPrefix(stdout, "Signed out of") {
		t.Fatalf("expected the logout to succeed locally, got %q %v", stdout, err)
	}
	if !strings.Contains(stderr, "could not revoke the sign-in on StackRadar") || !strings.Contains(stderr, "HTTP 500") {
		t.Fatalf("expected a warning, got %q", stderr)
	}
	if _, ok := test.stored(); ok {
		t.Fatal("expected the credentials to be deleted")
	}
}

func TestAuthLogoutWithOnlyTheEnvToken(t *testing.T) {
	test := newAPITest(t)
	t.Setenv(apiTokenEnv, "env-token")

	_, _, err := test.run("auth", "logout")
	if err == nil || !strings.Contains(err.Error(), "logout cannot remove it") {
		t.Fatalf("expected logout to explain the env token, got %v", err)
	}
	if len(test.fake.logouts) != 0 {
		t.Fatal("expected no revocation of the env token")
	}
}

func TestAPIURLFlagBeatsTheEnv(t *testing.T) {
	test := newAPITest(t)
	test.storeSignIn(1, time.Hour)
	t.Setenv(apiURLEnv, "https://elsewhere.example")

	stdout, _, err := test.run("auth", "status")
	if err != nil || !strings.Contains(stdout, "api_url: "+test.fake.URL) {
		t.Fatalf("expected --api-url to win, got %q %v", stdout, err)
	}
}

func TestAPIURLFromTheEnv(t *testing.T) {
	test := newAPITest(t)
	t.Setenv(apiURLEnv, "https://stackradar.example/")

	var stdout bytes.Buffer
	command := newRootCommand(Streams{Out: &stdout, Err: io.Discard}, test.env)
	command.SetArgs([]string{"auth", "status"})
	err := command.Execute()
	if err == nil || !strings.Contains(err.Error(), "not signed in to https://stackradar.example;") {
		t.Fatalf("expected the env URL, normalized, got %v", err)
	}
}

func TestNormalizeAPIURL(t *testing.T) {
	tests := map[string]string{
		"https://stackradar.com":         "https://stackradar.com",
		" https://StackRadar.com/ ":      "https://stackradar.com",
		"https://example.com/radar/":     "https://example.com/radar",
		"http://127.0.0.1:8000":          "http://127.0.0.1:8000",
		"http://localhost:8000/":         "http://localhost:8000",
		"http://[::1]:8000":              "http://[::1]:8000",
		"http://stackradar.com":          "",
		"ftp://stackradar.com":           "",
		"stackradar.com":                 "",
		"https://user:pw@stackradar.com": "",
		"https://stackradar.com/?a=b":    "",
	}

	for input, want := range tests {
		got, err := normalizeAPIURL(input)
		if want == "" {
			if err == nil {
				t.Errorf("expected %q to be refused, got %q", input, got)
			}
			continue
		}
		if err != nil || got != want {
			t.Errorf("expected %q to normalize to %q, got %q %v", input, want, got, err)
		}
	}
}

func TestPlainHTTPIsRefused(t *testing.T) {
	test := newAPITest(t)

	var stdout bytes.Buffer
	command := newRootCommand(Streams{Out: &stdout, Err: io.Discard}, test.env)
	command.SetArgs([]string{"orgs", "list", "--api-url", "http://stackradar.com"})
	err := command.Execute()
	if err == nil || !strings.Contains(err.Error(), "use https") {
		t.Fatalf("expected plain http to be refused, got %v", err)
	}
}

func organizationsRoute(writer http.ResponseWriter, request *http.Request) {
	if request.URL.Query().Get("per_page") != "100" {
		writeTestJSON(writer, http.StatusUnprocessableEntity, `{"message":"bad per_page"}`)
		return
	}
	if request.URL.Query().Get("cursor") == "" {
		writeTestJSON(writer, http.StatusOK, `{"data":[{"id":"o1","slug":"acme","name":"Acme \u001b[31mCorp","role":"owner"}],"links":{"first":null,"last":null,"prev":null,"next":"x"},"meta":{"path":"x","per_page":100,"next_cursor":"page-2","prev_cursor":null}}`)
		return
	}
	writeTestJSON(writer, http.StatusOK, `{"data":[{"id":"o2","slug":"globex","name":"Globex","role":"reader"}],"links":{"first":null,"last":null,"prev":"x","next":null},"meta":{"path":"x","per_page":100,"next_cursor":null,"prev_cursor":"page-1"}}`)
}

func TestOrgsListPrintsATable(t *testing.T) {
	test := newAPITest(t)
	test.storeSignIn(1, time.Hour)
	test.fake.route("GET /api/v1/organizations", organizationsRoute)

	stdout, _, err := test.run("orgs", "list")
	if err != nil {
		t.Fatal(err)
	}

	want := "SLUG    NAME           ROLE\n" +
		"acme    Acme [31mCorp  owner\n" +
		"globex  Globex         reader\n"
	if stdout != want {
		t.Fatalf("expected\n%s\ngot\n%s", want, stdout)
	}
	if strings.ContainsRune(stdout, '\x1b') {
		t.Fatal("expected control characters to be removed")
	}
	for _, agent := range test.fake.userAgents {
		if agent != "stackradar-cli/dev" {
			t.Fatalf("expected the CLI user agent, got %q", agent)
		}
	}
}

func TestOrgsListPrintsJSON(t *testing.T) {
	test := newAPITest(t)
	test.storeSignIn(1, time.Hour)
	test.fake.route("GET /api/v1/organizations", organizationsRoute)

	stdout, _, err := test.run("orgs", "list", "--json")
	if err != nil {
		t.Fatal(err)
	}

	var items []map[string]any
	if err := json.Unmarshal([]byte(stdout), &items); err != nil {
		t.Fatalf("expected a JSON array, got %q: %v", stdout, err)
	}
	if len(items) != 2 || items[0]["name"] != "Acme \x1b[31mCorp" || items[1]["slug"] != "globex" || items[1]["id"] != "o2" {
		t.Fatalf("expected the API's objects unchanged, got %v", items)
	}
}

func TestOrgsListWithTheEnvToken(t *testing.T) {
	test := newAPITest(t)
	test.fake.signIn(5)
	t.Setenv(apiTokenEnv, accessToken(5))
	test.fake.route("GET /api/v1/organizations", organizationsRoute)

	stdout, _, err := test.run("orgs", "list")
	if err != nil || !strings.Contains(stdout, "globex") {
		t.Fatalf("expected the env token to be used, got %q %v", stdout, err)
	}

	t.Setenv(apiTokenEnv, "revoked")
	_, _, err = test.run("orgs", "list")
	if err == nil || !strings.Contains(err.Error(), "refused the token in STACKRADAR_API_TOKEN") {
		t.Fatalf("expected the env token to be named, got %v", err)
	}
}

func TestOrgsListRefreshesARefusedToken(t *testing.T) {
	test := newAPITest(t)
	test.storeSignIn(1, time.Hour)
	test.fake.mu.Lock()
	delete(test.fake.valid, accessToken(1))
	test.fake.mu.Unlock()
	test.fake.route("GET /api/v1/organizations", organizationsRoute)

	stdout, _, err := test.run("orgs", "list")
	if err != nil || !strings.Contains(stdout, "acme") {
		t.Fatalf("expected a refresh and a retry, got %q %v", stdout, err)
	}
	if credentials, _ := test.stored(); credentials.AccessToken != "access-2" {
		t.Fatalf("expected the refreshed token to be stored, got %+v", credentials)
	}
}

func TestOrgsListWhenNotSignedIn(t *testing.T) {
	test := newAPITest(t)

	_, _, err := test.run("orgs", "list")
	if err == nil || err.Error() != "not signed in to "+test.fake.URL+"; run `stackradar auth login`" {
		t.Fatalf("expected not signed in, got %v", err)
	}
}

func TestOrgsListWhenTheRefreshedTokenIsRefusedToo(t *testing.T) {
	test := newAPITest(t)
	test.storeSignIn(1, time.Hour)
	test.fake.route("GET /api/v1/organizations", func(writer http.ResponseWriter, request *http.Request) {
		writeTestJSON(writer, http.StatusUnauthorized, `{"message":"Unauthenticated."}`)
	})

	_, _, err := test.run("orgs", "list")
	if err == nil || err.Error() != "not signed in or the sign-in expired; run `stackradar auth login`" {
		t.Fatalf("expected the sign-in message, got %v", err)
	}
}

func membersRoute(writer http.ResponseWriter, request *http.Request) {
	writeTestJSON(writer, http.StatusOK, `{"data":[`+
		`{"id":"u1","name":"Ada Lovelace","email":"ada@example.com","role":"owner","mfa_enabled":true,"joined_at":"2026-03-04T10:00:00+00:00"},`+
		`{"id":"u2","name":"Bob\r\nEvil","email":"bob@example.com","role":"reader","mfa_enabled":false,"joined_at":null}`+
		`],"links":{"first":null,"last":null,"prev":null,"next":null},"meta":{"path":"x","per_page":100,"next_cursor":null,"prev_cursor":null}}`)
}

func TestMembersListPrintsATable(t *testing.T) {
	test := newAPITest(t)
	test.storeSignIn(1, time.Hour)
	test.fake.route("GET /api/v1/organizations/acme/members", membersRoute)

	stdout, _, err := test.run("members", "list", "--org", "acme")
	if err != nil {
		t.Fatal(err)
	}

	want := "NAME          EMAIL            ROLE    MFA  JOINED\n" +
		"Ada Lovelace  ada@example.com  owner   yes  2026-03-04\n" +
		"BobEvil       bob@example.com  reader  no   -\n"
	if stdout != want {
		t.Fatalf("expected\n%s\ngot\n%s", want, stdout)
	}
}

func TestMembersListPrintsJSON(t *testing.T) {
	test := newAPITest(t)
	test.storeSignIn(1, time.Hour)
	test.fake.route("GET /api/v1/organizations/acme/members", membersRoute)

	stdout, _, err := test.run("members", "list", "--org", "acme", "--json")
	if err != nil {
		t.Fatal(err)
	}

	var items []map[string]any
	if err := json.Unmarshal([]byte(stdout), &items); err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 || items[0]["mfa_enabled"] != true || items[1]["joined_at"] != nil || items[1]["name"] != "Bob\r\nEvil" {
		t.Fatalf("expected the API's objects unchanged, got %v", items)
	}
}

func TestMembersListRequiresAnOrganization(t *testing.T) {
	test := newAPITest(t)

	_, _, err := test.run("members", "list")
	if err == nil || !strings.Contains(err.Error(), `"org" not set`) {
		t.Fatalf("expected --org to be required, got %v", err)
	}
}

func TestMembersListErrors(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		header  map[string]string
		body    string
		message string
	}{
		{name: "forbidden", status: http.StatusForbidden, body: `{"message":"This action is unauthorized."}`, message: "not allowed to list the members of acme; only Owners can: This action is unauthorized."},
		{name: "not found", status: http.StatusNotFound, body: `{"message":"Not Found"}`, message: "organization acme not found, or the API is not enabled for it"},
		{name: "rate limited", status: http.StatusTooManyRequests, header: map[string]string{"Retry-After": "17"}, body: `{"message":"Too Many Attempts."}`, message: "too many requests; retry after 17 seconds"},
		{name: "other", status: http.StatusUnprocessableEntity, body: `{"message":"The cursor is invalid.","errors":{"cursor":["The cursor is invalid."]}}`, message: "the API answered HTTP 422: The cursor is invalid."},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			apiTest := newAPITest(t)
			apiTest.storeSignIn(1, time.Hour)
			apiTest.fake.route("GET /api/v1/organizations/acme/members", func(writer http.ResponseWriter, request *http.Request) {
				for name, value := range test.header {
					writer.Header().Set(name, value)
				}
				writeTestJSON(writer, test.status, test.body)
			})

			_, _, err := apiTest.run("members", "list", "--org", "acme")
			if err == nil || err.Error() != test.message {
				t.Fatalf("expected %q, got %v", test.message, err)
			}
		})
	}
}

func TestCredentialsFileIsOwnerOnly(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("Unix permissions")
	}

	test := newAPITest(t)
	test.storeSignIn(1, 30*time.Second)
	if _, _, err := test.run("auth", "token"); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(test.store.Path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected mode 0600, got %o", info.Mode().Perm())
	}
}

func waitUntil(t *testing.T, condition func() bool) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestAPIURLErrorsDoNotRepeatSecrets(t *testing.T) {
	test := newAPITest(t)

	for _, value := range []string{
		"https://user:sekrit-pass@stackradar.com",
		"https://stackradar.com/?token=sekrit-query",
		"https://stackradar.com/#sekrit-fragment",
		"http://sekrit-user:pw@stackradar.com",
	} {
		var stderr bytes.Buffer
		command := newRootCommand(Streams{Out: io.Discard, Err: &stderr}, test.env)
		command.SetArgs([]string{"orgs", "list", "--api-url", value})
		err := command.Execute()
		if err == nil {
			t.Fatalf("expected %q to be refused", value)
		}
		if strings.Contains(err.Error()+stderr.String(), "sekrit") {
			t.Fatalf("expected no secret in the error for %q, got %q", value, err.Error()+stderr.String())
		}
	}
}

func TestEnvTokenWorksWithoutAConfigDirectory(t *testing.T) {
	test := newAPITest(t)
	test.env.credentialsPath = func() (string, error) { return "", errors.New("neither $XDG_CONFIG_HOME nor $HOME are defined") }
	test.fake.signIn(5)
	test.fake.route("GET /api/v1/organizations", organizationsRoute)

	if _, _, err := test.run("orgs", "list"); err == nil || !strings.Contains(err.Error(), "HOME") {
		t.Fatalf("expected the config directory error without an env token, got %v", err)
	}

	t.Setenv(apiTokenEnv, accessToken(5))
	stdout, _, err := test.run("orgs", "list")
	if err != nil || !strings.Contains(stdout, "acme") {
		t.Fatalf("expected the env token to work, got %q %v", stdout, err)
	}
	if stdout, _, err := test.run("auth", "token"); err != nil || stdout != accessToken(5)+"\n" {
		t.Fatalf("expected auth token to print the env token, got %q %v", stdout, err)
	}
}

func TestAPIRequestsDoNotFollowRedirects(t *testing.T) {
	var elsewhere []string
	other := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		elsewhere = append(elsewhere, request.Header.Get("Authorization")+request.FormValue("refresh_token"))
		writeTestJSON(writer, http.StatusOK, `{"data":[],"meta":{"next_cursor":null}}`)
	}))
	defer other.Close()

	test := newAPITest(t)
	test.env.httpClient = defaultEnvironment().httpClient
	test.storeSignIn(1, time.Hour)
	test.fake.route("GET /api/v1/organizations", func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, other.URL+"/api/v1/organizations", http.StatusTemporaryRedirect)
	})

	_, _, err := test.run("orgs", "list")
	if err == nil || !strings.Contains(err.Error(), "HTTP 307") {
		t.Fatalf("expected the redirect to be refused, got %v", err)
	}
	if len(elsewhere) != 0 {
		t.Fatalf("expected nothing to reach the other server, got %v", elsewhere)
	}
}

func TestAuthLogoutWithStoredAndEnvTokens(t *testing.T) {
	test := newAPITest(t)
	test.storeSignIn(1, time.Hour)
	t.Setenv(apiTokenEnv, "env-token")

	stdout, stderr, err := test.run("auth", "logout")
	if err != nil || !strings.HasPrefix(stdout, "Signed out of") {
		t.Fatalf("expected the stored sign-in to be signed out, got %q %v", stdout, err)
	}
	if strings.Join(test.fake.logouts, ",") != "access-1" {
		t.Fatalf("expected the stored token, not the env token, to be revoked, got %v", test.fake.logouts)
	}
	if !strings.Contains(stderr, "STACKRADAR_API_TOKEN is still set") {
		t.Fatalf("expected a note about the env token, got %q", stderr)
	}
	if _, ok := test.stored(); ok {
		t.Fatal("expected the credentials to be deleted")
	}
}

func TestAuthLogoutKeepsASignInStoredMeanwhile(t *testing.T) {
	test := newAPITest(t)
	test.storeSignIn(1, time.Hour)
	test.fake.route("POST /api/v1/auth/logout", func(writer http.ResponseWriter, request *http.Request) {
		// Another terminal signs in while this logout waits for the server.
		test.fake.signIn(7)
		if err := test.store.Put(context.Background(), test.fake.URL, auth.Credentials{AccessToken: accessToken(7), RefreshToken: refreshToken(7), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Error(err)
		}
		writer.WriteHeader(http.StatusNoContent)
	})

	_, stderr, err := test.run("auth", "logout")
	if err != nil {
		t.Fatal(err)
	}
	if credentials, ok := test.stored(); !ok || credentials.AccessToken != accessToken(7) {
		t.Fatalf("expected the newer sign-in to be kept, got %+v", credentials)
	}
	if !strings.Contains(stderr, "A newer sign-in was stored") {
		t.Fatalf("expected a note about the kept sign-in, got %q", stderr)
	}
}

func TestAuthStatusWithoutARefreshToken(t *testing.T) {
	test := newAPITest(t)
	if err := test.store.Put(context.Background(), test.fake.URL, auth.Credentials{AccessToken: "a", ExpiresAt: time.Now().Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}

	stdout, _, err := test.run("auth", "status")
	if err != nil || !strings.Contains(stdout, "(expired; run `stackradar auth login`)") {
		t.Fatalf("expected status to ask for a new sign-in, got %q %v", stdout, err)
	}
}
