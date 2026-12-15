package cli

import (
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"
	"github.com/stackradar/stackradar-cli/internal/auth"
)

func newAuthCommand(streams Streams, env environment) *cobra.Command {
	command := &cobra.Command{
		Use:   "auth",
		Short: "Sign in to StackRadar",
		Long: `Sign in to StackRadar, so the CLI can read what your account can see.

Credentials are stored in credentials.json in the stackradar folder of your
user config directory, readable only by you, separately for each API URL.
STACKRADAR_API_TOKEN, when set, is used instead of them.`,
		Args: cobra.NoArgs,
	}
	addAPIURLFlag(command)

	command.AddCommand(newAuthLoginCommand(streams, env))
	command.AddCommand(newAuthLogoutCommand(streams, env))
	command.AddCommand(newAuthStatusCommand(streams, env))
	command.AddCommand(newAuthTokenCommand(streams, env))

	return command
}

func newAuthLoginCommand(streams Streams, env environment) *cobra.Command {
	var noBrowser bool

	command := &cobra.Command{
		Use:   "login",
		Short: "Sign in with your browser",
		Long: `Sign in with your browser.

The CLI opens a StackRadar page where you approve the sign-in, and waits for
the browser to return to it. When the browser runs on another machine, such as
when the CLI runs over SSH, the browser cannot reach the CLI: after you approve,
copy the address from the browser's address bar and paste it into the terminal.`,
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, args []string) error {
			access, err := env.apiAccess(command)
			if err != nil {
				return err
			}
			if access.storeErr != nil {
				return access.storeErr
			}
			if access.envToken != "" {
				_, _ = fmt.Fprintln(streams.Err, "Warning: STACKRADAR_API_TOKEN is set, and commands use it instead of this sign-in.")
			}

			options := auth.LoginOptions{
				OAuth:   access.oauth,
				Input:   streams.In,
				Prompt:  streams.Err,
				Timeout: env.loginTimeout,
			}
			if !noBrowser {
				options.Open = env.openBrowser
			}

			credentials, err := auth.Login(command.Context(), options)
			if err != nil {
				return err
			}
			if err := access.store.Put(command.Context(), access.apiURL, credentials); err != nil {
				return err
			}

			_, err = fmt.Fprintf(streams.Out, "Signed in to %s.\n", access.apiURL)

			return err
		},
	}
	command.Flags().BoolVar(&noBrowser, "no-browser", false, "Print the sign-in address without opening a browser")

	return command
}

func newAuthLogoutCommand(streams Streams, env environment) *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Sign out and revoke the sign-in",
		Long: `Sign out: revoke the sign-in on StackRadar and delete its stored credentials.

The credentials are deleted even when StackRadar cannot be reached.`,
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, args []string) error {
			access, err := env.apiAccess(command)
			if err != nil {
				return err
			}

			var original auth.Credentials
			stored := false
			if access.storeErr == nil {
				if original, stored, err = access.store.Get(access.apiURL); err != nil {
					return err
				}
			}
			if !stored {
				if access.envToken != "" {
					return errors.New("signed in with STACKRADAR_API_TOKEN, and logout cannot remove it; unset the variable instead")
				}
				return access.signInError(auth.ErrNotSignedIn)
			}

			ctx := command.Context()
			revoked := ""
			if token, err := access.session.Token(ctx, 0); err != nil {
				_, _ = fmt.Fprintf(streams.Err, "Warning: could not revoke the sign-in on StackRadar: %v\n", access.signInError(err))
			} else {
				revoked = token
				if err := access.client.Logout(ctx, token); err != nil {
					_, _ = fmt.Fprintf(streams.Err, "Warning: could not revoke the sign-in on StackRadar: %v\n", err)
				}
			}

			// A sign-in stored by another command meanwhile is not the one revoked, so it stays.
			deleted, err := access.store.DeleteIf(ctx, access.apiURL, func(current auth.Credentials) bool {
				return current == original || (revoked != "" && current.AccessToken == revoked)
			})
			if err != nil {
				return err
			}
			if !deleted {
				_, _ = fmt.Fprintln(streams.Err, "A newer sign-in was stored while signing out, so it was kept; run `stackradar auth logout` again to remove it.")
			}
			if access.envToken != "" {
				_, _ = fmt.Fprintln(streams.Err, "STACKRADAR_API_TOKEN is still set; logout cannot remove it.")
			}

			_, err = fmt.Fprintf(streams.Out, "Signed out of %s.\n", access.apiURL)

			return err
		},
	}
}

func newAuthStatusCommand(streams Streams, env environment) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show whether you are signed in",
		Long: `Show the API URL, where the token comes from and when it expires.

Exits with an error when you are not signed in. It never prints the token and
does not contact StackRadar.`,
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, args []string) error {
			access, err := env.apiAccess(command)
			if err != nil {
				return err
			}

			lines := []string{"api_url: " + access.apiURL}
			if access.envToken != "" {
				lines = append(lines, "source: STACKRADAR_API_TOKEN", "expires_at: unknown")
				return writeLines(streams.Out, lines)
			}

			credentials, stored, err := access.store.Get(access.apiURL)
			if err != nil {
				return err
			}
			if !stored {
				return access.signInError(auth.ErrNotSignedIn)
			}

			lines = append(lines, "source: "+access.store.Path)
			expiresAt := credentials.ExpiresAt.UTC().Format(time.RFC3339)
			if remaining := credentials.ExpiresAt.Sub(env.now()); remaining > 0 {
				lines = append(lines, fmt.Sprintf("expires_at: %s (in %s)", expiresAt, remaining.Round(time.Minute)))
			} else if credentials.RefreshToken != "" {
				lines = append(lines, fmt.Sprintf("expires_at: %s (expired; refreshed on next use)", expiresAt))
			} else {
				lines = append(lines, fmt.Sprintf("expires_at: %s (expired; run `stackradar auth login`)", expiresAt))
			}

			return writeLines(streams.Out, lines)
		},
	}
}

func newAuthTokenCommand(streams Streams, env environment) *cobra.Command {
	return &cobra.Command{
		Use:   "token",
		Short: "Print an access token for scripts",
		Long: `Print an access token for the StackRadar API on stdout, refreshing the
stored sign-in first when it is about to expire. Prints STACKRADAR_API_TOKEN
when it is set.`,
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, args []string) error {
			access, err := env.apiAccess(command)
			if err != nil {
				return err
			}

			token, err := access.client.Tokens.Token(command.Context())
			if err != nil {
				return err
			}

			_, err = fmt.Fprintln(streams.Out, token)

			return err
		},
	}
}
