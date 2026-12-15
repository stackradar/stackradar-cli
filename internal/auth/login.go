package auth

import (
	"bufio"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"
)

const callbackPath = "/callback"

// ErrLoginTimedOut means no sign-in arrived in time.
var ErrLoginTimedOut = errors.New("timed out waiting for the sign-in")

// LoginOptions configure one interactive sign-in.
type LoginOptions struct {
	OAuth OAuthClient
	// Open opens url in a browser. Nil skips opening one.
	Open func(url string) error
	// Input is read line by line for a pasted redirect address or code.
	Input io.Reader
	// Prompt receives the sign-in address and instructions.
	Prompt  io.Writer
	Timeout time.Duration
}

// AuthorizationError is the error the authorization server redirected with,
// such as access_denied when the person declined.
type AuthorizationError struct {
	Code        string
	Description string
}

func (err *AuthorizationError) Error() string {
	if err.Description != "" {
		return fmt.Sprintf("sign-in failed: %s: %s", err.Code, err.Description)
	}

	return "sign-in failed: " + err.Code
}

type authorizationResult struct {
	code string
	err  error
}

// Login signs a person in through their browser. The authorization server
// redirects to a listener on 127.0.0.1; when the browser runs on another
// machine, the person pastes the redirect address, or only its code, instead.
func Login(ctx context.Context, options LoginOptions) (Credentials, error) {
	verifier, err := NewVerifier()
	if err != nil {
		return Credentials{}, err
	}
	state, err := NewState()
	if err != nil {
		return Credentials{}, err
	}

	// The port is chosen before the address is printed: the token request must
	// repeat the exact redirect URI, even when the code arrives by paste.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return Credentials{}, fmt.Errorf("listen for the sign-in: %w", err)
	}
	redirectURI := fmt.Sprintf("http://127.0.0.1:%d%s", listener.Addr().(*net.TCPAddr).Port, callbackPath)
	authorizeURL := options.OAuth.AuthorizeURL(redirectURI, state, Challenge(verifier))

	timeout := options.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	results := make(chan authorizationResult, 1)
	var once sync.Once
	deliver := func(result authorizationResult) bool {
		delivered := false
		once.Do(func() {
			results <- result
			delivered = true
		})

		return delivered
	}

	server := &http.Server{
		Handler:           callbackHandler(state, deliver),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = server.Serve(listener)
	}()
	defer func() {
		shutdownCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer stop()
		_ = server.Shutdown(shutdownCtx)
	}()

	prompt := options.Prompt
	if prompt == nil {
		prompt = io.Discard
	}
	_, _ = fmt.Fprintf(prompt, "Open this address in a browser to sign in to StackRadar:\n\n  %s\n\n", authorizeURL)
	if options.Open != nil {
		if err := options.Open(authorizeURL); err != nil {
			_, _ = fmt.Fprintln(prompt, "Could not open a browser; open the address above yourself.")
		}
	}
	_, _ = fmt.Fprintln(prompt, "If the browser cannot reach this machine, copy the address from the browser's address bar after you approve and paste it here:")

	if options.Input != nil {
		go readPastes(waitCtx, options.Input, state, prompt, deliver)
	}

	var result authorizationResult
	select {
	case result = <-results:
	case <-waitCtx.Done():
		if ctx.Err() != nil {
			return Credentials{}, ctx.Err()
		}
		return Credentials{}, ErrLoginTimedOut
	}
	if result.err != nil {
		return Credentials{}, result.err
	}

	credentials, err := options.OAuth.ExchangeCode(ctx, result.code, verifier, redirectURI)
	if err != nil {
		return Credentials{}, fmt.Errorf("finish the sign-in: %w", err)
	}

	return credentials, nil
}

func callbackHandler(state string, deliver func(authorizationResult) bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+callbackPath, func(writer http.ResponseWriter, request *http.Request) {
		query := request.URL.Query()
		if !sameState(query.Get("state"), state) {
			writeCallbackPage(writer, http.StatusBadRequest, "This sign-in link does not match the one the StackRadar CLI is waiting for.")
			return
		}

		result := resultFromQuery(query)
		if result.err == nil && result.code == "" {
			writeCallbackPage(writer, http.StatusBadRequest, "The sign-in response has no code.")
			return
		}
		if !deliver(result) {
			writeCallbackPage(writer, http.StatusConflict, "The StackRadar CLI has already received a sign-in.")
			return
		}
		if result.err != nil {
			writeCallbackPage(writer, http.StatusOK, "The sign-in did not complete. You can close this tab.")
			return
		}

		writeCallbackPage(writer, http.StatusOK, "The StackRadar CLI received the sign-in. You can close this tab.")
	})

	return mux
}

func writeCallbackPage(writer http.ResponseWriter, status int, message string) {
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(status)
	_, _ = fmt.Fprintf(writer, "<!doctype html><html><head><meta charset=\"utf-8\"><title>StackRadar CLI</title></head><body><p>%s</p></body></html>\n", message)
}

// readPastes reads lines until one holds a usable code or error, or input ends.
// Input that ends, as when stdin is not a terminal, leaves the callback to finish.
func readPastes(ctx context.Context, input io.Reader, state string, prompt io.Writer, deliver func(authorizationResult) bool) {
	reader := bufio.NewReaderSize(input, 4096)
	for {
		line, err := reader.ReadString('\n')
		if ctx.Err() != nil {
			return
		}
		// A line cut short by a read error could be part of a code, so it is not used.
		if err != nil && !errors.Is(err, io.EOF) {
			_, _ = fmt.Fprintln(prompt, "Could not read the pasted text; waiting for the browser to finish instead.")
			return
		}
		if len(line) > maxPasteLength {
			_, _ = fmt.Fprintln(prompt, "The pasted text is too long. Paste the full address from the browser, or wait for the browser to finish.")
		} else if line = strings.TrimSpace(line); line != "" {
			result, parseErr := parsePaste(line, state)
			if parseErr == nil {
				deliver(result)
				return
			}
			message := parseErr.Error()
			_, _ = fmt.Fprintf(prompt, "%s%s. Paste the full address from the browser, or wait for the browser to finish.\n", strings.ToUpper(message[:1]), message[1:])
		}
		if err != nil {
			return
		}
	}
}

const maxPasteLength = 64 * 1024

var (
	errPasteUnrecognized = errors.New("that is not a sign-in address or code")
	errPasteState        = errors.New("that address belongs to another sign-in")
)

// parsePaste reads a pasted redirect address, its query string, or a bare code.
func parsePaste(line string, state string) (authorizationResult, error) {
	if strings.ContainsFunc(line, unicode.IsControl) {
		return authorizationResult{}, errPasteUnrecognized
	}

	var query url.Values
	switch {
	case strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://"):
		parsed, err := url.Parse(line)
		if err != nil || parsed.Path != callbackPath || !isLoopbackHost(parsed.Hostname()) {
			return authorizationResult{}, errPasteUnrecognized
		}
		query = parsed.Query()
	case strings.HasPrefix(line, "?") || hasOAuthParameter(line):
		parsed, err := url.ParseQuery(strings.TrimPrefix(line, "?"))
		if err != nil {
			return authorizationResult{}, errPasteUnrecognized
		}
		query = parsed
	default:
		// A bare code needs no state: PKCE binds it to this sign-in's verifier.
		if strings.ContainsFunc(line, unicode.IsSpace) || strings.ContainsAny(line, "/?&#") {
			return authorizationResult{}, errPasteUnrecognized
		}
		// A code copied from an address may be percent-encoded; a literal + stays.
		if unescaped, err := url.PathUnescape(line); err == nil {
			line = unescaped
		}

		return authorizationResult{code: line}, nil
	}

	if query.Get("code") == "" && query.Get("error") == "" {
		return authorizationResult{}, errPasteUnrecognized
	}
	// A declined sign-in may be pasted without its state; it only ends this one.
	declined := query.Get("error") != "" && query.Get("state") == ""
	if !declined && !sameState(query.Get("state"), state) {
		return authorizationResult{}, errPasteState
	}

	return resultFromQuery(query), nil
}

// hasOAuthParameter reports whether line is a query string of a redirect,
// rather than a code that happens to hold "=".
func hasOAuthParameter(line string) bool {
	for _, pair := range strings.Split(line, "&") {
		name, _, found := strings.Cut(pair, "=")
		if found && (name == "code" || name == "state" || name == "error") {
			return true
		}
	}

	return false
}

func resultFromQuery(query url.Values) authorizationResult {
	if code := query.Get("error"); code != "" {
		return authorizationResult{err: &AuthorizationError{
			Code:        sanitize(code),
			Description: sanitize(query.Get("error_description")),
		}}
	}

	return authorizationResult{code: query.Get("code")}
}

func sameState(got string, want string) bool {
	return got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)

	return ip != nil && ip.IsLoopback()
}

// sanitize keeps server-supplied text from moving the terminal cursor.
func sanitize(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, text)
}
