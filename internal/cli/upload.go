package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"

	"github.com/spf13/cobra"
	"github.com/stackradar/stackradar-cli/internal/buildinfo"
	"github.com/stackradar/stackradar-cli/internal/upload"
)

const (
	uploadTokenEnv       = "STACKRADAR_TOKEN"
	integrationEnv       = "STACKRADAR_INTEGRATION"
	maxIntegrationLength = 200
	// uploadPendingStatus is the status of an upload whose bundle has not arrived yet.
	uploadPendingStatus = "upload_pending"
)

var ErrUploadTokenRequired = errors.New("upload token is required; pass --token or set STACKRADAR_TOKEN")

func newUploadCommand(streams Streams) *cobra.Command {
	var apiURL string
	var token string
	var dryRun bool
	var verbose bool
	var contextFile string
	var alwaysSend bool

	command := &cobra.Command{
		Use:   "upload <bundle.zip>",
		Short: "Upload a dependency evidence bundle",
		Long:  "Upload a dependency evidence bundle created by stackradar bundle.",
		Args:  cobra.ExactArgs(1),
		RunE: func(command *cobra.Command, args []string) error {
			bundlePath := args[0]
			var uploadContext *upload.UploadContext

			if contextFile != "" {
				contents, err := os.ReadFile(contextFile)
				if err != nil {
					return err
				}

				var decoded upload.UploadContext
				if err := json.Unmarshal(contents, &decoded); err != nil {
					return fmt.Errorf("decode upload context: %w", err)
				}
				uploadContext = &decoded
			}

			if dryRun {
				metadata, err := upload.InspectBundle(bundlePath)
				if err != nil {
					return err
				}

				return writeUploadDryRunReport(streams.Out, bundlePath, apiURL, metadata)
			}

			resolvedToken, err := resolveUploadToken(token)
			if err != nil {
				return err
			}

			result, err := upload.UploadBundle(upload.UploadOptions{
				APIURL:        apiURL,
				Token:         resolvedToken,
				BundlePath:    bundlePath,
				ClientName:    "stackradar-cli",
				ClientVersion: buildinfo.Current().Version,
				Integration:   resolveIntegration(),
				Context:       uploadContext,

				SkipIfAlreadyReceived: !alwaysSend,
			})
			if err != nil {
				return err
			}

			if result.AlreadyReceived && result.Status == uploadPendingStatus {
				if _, err := fmt.Fprintln(streams.Err, "warning: another job of this CI run started this upload and has not sent its bundle yet; if that job fails, no bundle is stored for this run"); err != nil {
					return err
				}
			}

			return writeUploadReport(streams.Out, result)
		},
	}

	command.Flags().StringVar(&apiURL, "api-url", "https://stackradar.com", "StackRadar API base URL")
	command.Flags().StringVar(&token, "token", "", "Upload authentication token; defaults to STACKRADAR_TOKEN")
	command.Flags().BoolVar(&dryRun, "dry-run", false, "Validate the bundle and print upload metadata without uploading")
	command.Flags().BoolVar(&verbose, "verbose", false, "Enable verbose diagnostic output")
	command.Flags().StringVar(&contextFile, "context-file", "", "Path to additional upload context JSON")
	command.Flags().BoolVar(&alwaysSend, "always-send", false, "Send the bundle even when StackRadar already has one from the same CI run attempt")

	return command
}

func resolveUploadToken(flagToken string) (string, error) {
	if flagToken != "" {
		return flagToken, nil
	}

	envToken := os.Getenv(uploadTokenEnv)
	if envToken != "" {
		return envToken, nil
	}

	return "", ErrUploadTokenRequired
}

// resolveIntegration reads the name of the wrapper that ran the CLI, if any.
func resolveIntegration() string {
	integration := []rune(strings.TrimSpace(os.Getenv(integrationEnv)))
	if len(integration) > maxIntegrationLength {
		integration = integration[:maxIntegrationLength]
	}

	return string(integration)
}

func writeUploadReport(writer io.Writer, result upload.UploadResult) error {
	header := "Bundle uploaded:"
	if result.AlreadyReceived {
		header = "Bundle already received:"
	}
	if _, err := fmt.Fprintln(writer, header); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(writer, "  upload_id: %s\n", result.UploadID); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(writer, "  artifact_id: %s\n", result.ArtifactID); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(writer, "  status: %s\n", result.Status); err != nil {
		return err
	}
	// A control character could break the line-based report that wrappers parse, so such a URL is left out.
	if result.URL != "" && !strings.ContainsFunc(result.URL, unicode.IsControl) {
		if _, err := fmt.Fprintf(writer, "  url: %s\n", result.URL); err != nil {
			return err
		}
	}

	return nil
}

func writeUploadDryRunReport(writer io.Writer, bundlePath string, apiURL string, metadata upload.BundleMetadata) error {
	if _, err := fmt.Fprintln(writer, "Upload dry run:"); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(writer, "  bundle: %s\n", bundlePath); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(writer, "  format: %s\n", metadata.Format); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(writer, "  content_type: %s\n", metadata.ContentType); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(writer, "  size: %s\n", formatBytes(metadata.SizeBytes)); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(writer, "  sha256: %s\n", metadata.SHA256); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(writer, "  api_url: %s\n", apiURL); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(writer, "  status: dry-run"); err != nil {
		return err
	}

	return nil
}
