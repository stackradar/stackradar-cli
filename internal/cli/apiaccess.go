package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/stackradar/stackradar-cli/internal/api"
	"github.com/stackradar/stackradar-cli/internal/auth"
	"github.com/stackradar/stackradar-cli/internal/buildinfo"
)

const (
	apiURLEnv     = "STACKRADAR_API_URL"
	apiTokenEnv   = "STACKRADAR_API_TOKEN"
	defaultAPIURL = "https://stackradar.com"
	apiURLFlag    = "api-url"
	// tokenMinValidity is how long a token must stay valid to be used as is.
	tokenMinValidity = 60 * time.Second
)

var errSignInExpired = errors.New("not signed in or the sign-in expired; run `stackradar auth login`")

// environment holds what the API commands take from the machine, so tests
// can replace it.
type environment struct {
	now             func() time.Time
	openBrowser     func(url string) error
	credentialsPath func() (string, error)
	httpClient      *http.Client
	loginTimeout    time.Duration
}

func defaultEnvironment() environment {
	return environment{
		now:             time.Now,
		openBrowser:     openBrowser,
		credentialsPath: auth.DefaultCredentialsPath,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
			// A redirect could carry the token elsewhere; the API never needs one.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		loginTimeout: 10 * time.Minute,
	}
}

// apiAccess is everything a command needs to call one StackRadar API URL.
type apiAccess struct {
	apiURL   string
	envToken string
	// storeErr is why there is no credentials file, when an env token made it optional.
	storeErr error
	store    auth.Store
	oauth    auth.OAuthClient
	session  auth.Session
	client   api.Client
}

func addAPIURLFlag(command *cobra.Command) {
	command.PersistentFlags().String(apiURLFlag, defaultAPIURL, "StackRadar API base URL; defaults to STACKRADAR_API_URL when set")
}

func (env environment) apiAccess(command *cobra.Command) (apiAccess, error) {
	apiURL, err := resolveAPIURL(command)
	if err != nil {
		return apiAccess{}, err
	}
	envToken := strings.TrimSpace(os.Getenv(apiTokenEnv))
	// The env token needs no stored credentials, so it works without a config directory.
	path, pathErr := env.credentialsPath()
	if pathErr != nil && envToken == "" {
		return apiAccess{}, pathErr
	}

	userAgent := "stackradar-cli/" + buildinfo.Current().Version
	access := apiAccess{
		apiURL:   apiURL,
		envToken: envToken,
		storeErr: pathErr,
		store:    auth.Store{Path: path},
		oauth: auth.OAuthClient{
			BaseURL:    apiURL,
			HTTPClient: env.httpClient,
			UserAgent:  userAgent,
			Now:        env.now,
		},
	}
	access.session = auth.Session{APIURL: apiURL, Store: access.store, OAuth: access.oauth, Now: env.now}
	access.client = api.Client{
		BaseURL:    apiURL,
		HTTPClient: env.httpClient,
		UserAgent:  userAgent,
		Tokens:     tokenSource{access: access},
	}

	return access, nil
}

// resolveAPIURL takes --api-url, then STACKRADAR_API_URL, then the default.
func resolveAPIURL(command *cobra.Command) (string, error) {
	value, err := command.Flags().GetString(apiURLFlag)
	if err != nil {
		return "", err
	}
	if !command.Flags().Changed(apiURLFlag) {
		if fromEnv := strings.TrimSpace(os.Getenv(apiURLEnv)); fromEnv != "" {
			value = fromEnv
		}
	}

	return normalizeAPIURL(value)
}

// normalizeAPIURL also keys stored credentials, so equal URLs must normalize
// alike. Plain http is refused except on this machine, so tokens never cross a
// network in clear text. Errors never repeat the URL, which may hold a secret.
func normalizeAPIURL(value string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || parsed.Host == "" || parsed.Opaque != "" {
		return "", fmt.Errorf("invalid API URL: use an address such as %s", defaultAPIURL)
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return "", errors.New("invalid API URL: it must not hold credentials, a query or a fragment")
	}

	host := strings.ToLower(parsed.Host)
	switch parsed.Scheme {
	case "https":
	case "http":
		if !isLoopback(parsed.Hostname()) {
			return "", errors.New("refusing a plain http API URL: use https, since plain http is only allowed for this machine")
		}
	default:
		return "", errors.New("invalid API URL: use https")
	}

	return parsed.Scheme + "://" + host + strings.TrimRight(parsed.EscapedPath(), "/"), nil
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)

	return ip != nil && ip.IsLoopback()
}

// tokenSource prefers STACKRADAR_API_TOKEN over the stored sign-in.
type tokenSource struct {
	access apiAccess
}

func (source tokenSource) Token(ctx context.Context) (string, error) {
	if source.access.envToken != "" {
		return source.access.envToken, nil
	}

	token, err := source.access.session.Token(ctx, tokenMinValidity)

	return token, source.access.signInError(err)
}

func (source tokenSource) Refresh(ctx context.Context, rejected string) (string, error) {
	if source.access.envToken != "" {
		return "", errors.New("the API refused the token in STACKRADAR_API_TOKEN; it may have expired or been revoked")
	}

	token, err := source.access.session.Refresh(ctx, rejected)

	return token, source.access.signInError(err)
}

// signInError turns sign-in errors into what the person should do next.
func (access apiAccess) signInError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, auth.ErrNotSignedIn):
		return fmt.Errorf("not signed in to %s; run `stackradar auth login`", access.apiURL)
	case errors.Is(err, auth.ErrSignInExpired), errors.Is(err, api.ErrUnauthorized):
		return errSignInExpired
	default:
		return err
	}
}
