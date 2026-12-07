package cli

import (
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
	ingestKeyEnv        = "STACKRADAR_INGEST_KEY"
	ingestURLEnv        = "STACKRADAR_INGEST_URL"
	githubRepositoryEnv = "GITHUB_REPOSITORY"
)

var (
	// ErrSBOMCredentialRequired is returned when sbom upload finds neither a token nor an Ingest Key.
	ErrSBOMCredentialRequired = errors.New("an upload credential is required; pass --token, or set STACKRADAR_TOKEN or STACKRADAR_INGEST_KEY")
	// ErrSBOMStreamRequired is returned when sbom upload has no stream name and cannot default one.
	ErrSBOMStreamRequired = errors.New("a stream name is required; pass --stream")
)

type sbomCredential struct {
	ingestKey bool
	value     string
}

func newSBOMCommand(streams Streams) *cobra.Command {
	command := &cobra.Command{
		Use:   "sbom",
		Short: "Work with SBOM files",
		Long:  "Work with SBOM files built by your own tools.",
		Args:  cobra.NoArgs,
	}

	command.AddCommand(newSBOMUploadCommand(streams))

	return command
}

func newSBOMUploadCommand(streams Streams) *cobra.Command {
	var apiURL string
	var ingestURL string
	var token string
	var stream string
	var dryRun bool

	command := &cobra.Command{
		Use:   "upload <path>...",
		Short: "Upload SBOM files into a stream",
		Long: `Upload CycloneDX (1.4 or later) or SPDX (2.2 or 2.3) JSON SBOM files into a stream.

Each path is a file, a folder or a glob. A folder contributes the SBOMs among its
top-level .json files, and a glob the SBOMs among its matches; a file named
directly must be an SBOM. One upload takes at most 20 files of up to 50 MiB each,
and replaces the stream's packages with those of the files.

With a token (--token or STACKRADAR_TOKEN), such as a GitHub Actions OIDC token,
all files are sent together as one upload. With STACKRADAR_INGEST_KEY, one file
is sent. When both are set, the token is used.`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(command *cobra.Command, args []string) error {
			files, err := upload.CollectSBOMFiles(args)
			if err != nil {
				return err
			}

			resolvedStream, err := resolveSBOMStream(stream)
			if err != nil {
				return err
			}

			credential, credentialErr := resolveSBOMCredential(token)
			if credentialErr == nil && credential.ingestKey && len(files) > 1 {
				return fmt.Errorf("found %d SBOM files, but an Ingest Key upload takes one file and replaces the stream; upload one file per stream, or use a token such as the GitHub Actions OIDC token", len(files))
			}

			if !command.Flags().Changed("ingest-url") {
				if fromEnv := strings.TrimSpace(os.Getenv(ingestURLEnv)); fromEnv != "" {
					ingestURL = fromEnv
				}
			}

			if dryRun {
				run := sbomDryRun{
					stream:     resolvedStream,
					files:      files,
					credential: credential,
					hasCred:    credentialErr == nil,
					apiURL:     apiURL,
					ingestURL:  ingestURL,
				}
				// An Ingest Key upload sends the file itself, so only a token upload builds a zip.
				if !credential.ingestKey {
					zip, err := upload.BuildSBOMZip(files)
					if err != nil {
						return err
					}
					run.zip = &zip
				}

				return writeSBOMDryRunReport(streams.Out, run)
			}

			if credentialErr != nil {
				return credentialErr
			}

			version := buildinfo.Current().Version
			if credential.ingestKey {
				result, err := upload.UploadSBOMWithIngestKey(upload.IngestKeySBOMUploadOptions{
					IngestURL:     ingestURL,
					IngestKey:     credential.value,
					Stream:        resolvedStream,
					File:          files[0],
					ClientName:    "stackradar-cli",
					ClientVersion: version,
				})
				if err != nil {
					return err
				}

				return writeSBOMUploadReport(streams.Out, result, resolvedStream, 0)
			}

			zip, err := upload.BuildSBOMZip(files)
			if err != nil {
				return err
			}

			result, err := upload.UploadSBOMZip(upload.SBOMUploadOptions{
				APIURL:        apiURL,
				Token:         credential.value,
				Stream:        resolvedStream,
				Zip:           zip,
				ClientName:    "stackradar-cli",
				ClientVersion: version,
			})
			if err != nil {
				return err
			}

			return writeSBOMUploadReport(streams.Out, result, resolvedStream, len(files))
		},
	}

	command.Flags().StringVar(&apiURL, "api-url", "https://stackradar.com", "StackRadar API base URL, used with a token")
	command.Flags().StringVar(&ingestURL, "ingest-url", upload.DefaultIngestURL, "StackRadar ingest base URL, used with an Ingest Key; defaults to STACKRADAR_INGEST_URL when set")
	command.Flags().StringVar(&token, "token", "", "Upload authentication token; defaults to STACKRADAR_TOKEN")
	command.Flags().StringVar(&stream, "stream", "", "Stream name; defaults to the repository name from GITHUB_REPOSITORY")
	command.Flags().BoolVar(&dryRun, "dry-run", false, "Check the files and print what would be uploaded without uploading")

	return command
}

// resolveSBOMCredential prefers a token over an Ingest Key.
func resolveSBOMCredential(flagToken string) (sbomCredential, error) {
	if token, err := resolveUploadToken(flagToken); err == nil {
		return sbomCredential{value: token}, nil
	}

	if key := os.Getenv(ingestKeyEnv); key != "" {
		return sbomCredential{ingestKey: true, value: key}, nil
	}

	return sbomCredential{}, ErrSBOMCredentialRequired
}

// resolveSBOMStream defaults the stream to the repository name, without its owner.
func resolveSBOMStream(flagStream string) (string, error) {
	if stream := strings.TrimSpace(flagStream); stream != "" {
		return stream, nil
	}

	repository := strings.TrimSpace(os.Getenv(githubRepositoryEnv))
	if index := strings.LastIndex(repository, "/"); index >= 0 {
		repository = repository[index+1:]
	}
	if repository == "" {
		return "", ErrSBOMStreamRequired
	}

	return repository, nil
}

func writeSBOMUploadReport(writer io.Writer, result upload.SBOMUploadResult, stream string, fileCount int) error {
	lines := []string{
		"SBOM uploaded:",
		"  upload_id: " + result.UploadID,
	}
	if result.Status != "" {
		lines = append(lines, "  status: "+result.Status)
	}
	// A control character could break the line-based report that wrappers parse, so such a URL is left out.
	if result.URL != "" && !strings.ContainsFunc(result.URL, unicode.IsControl) {
		lines = append(lines, "  url: "+result.URL)
	}
	lines = append(lines, "  stream: "+stream)
	if fileCount > 0 {
		lines = append(lines, fmt.Sprintf("  files: %d", fileCount))
	}

	return writeLines(writer, lines)
}

type sbomDryRun struct {
	stream     string
	files      []upload.SBOMFile
	zip        *upload.SBOMZip
	credential sbomCredential
	hasCred    bool
	apiURL     string
	ingestURL  string
}

func writeSBOMDryRunReport(writer io.Writer, run sbomDryRun) error {
	lines := []string{
		"SBOM upload dry run:",
		"  stream: " + run.stream,
		"  files:",
	}
	for _, file := range run.files {
		lines = append(lines, fmt.Sprintf("    - %s (%s, %s)", file.Path, file.Format, formatBytes(file.SizeBytes)))
	}
	lines = append(lines, fmt.Sprintf("  file_count: %d", len(run.files)))
	if run.zip != nil {
		lines = append(lines,
			"  zip_size: "+formatBytes(run.zip.SizeBytes),
			"  zip_sha256: "+run.zip.SHA256,
		)
	}

	switch {
	case !run.hasCred:
		lines = append(lines, "  credential: none (set STACKRADAR_TOKEN or STACKRADAR_INGEST_KEY to upload)")
	case run.credential.ingestKey:
		lines = append(lines, "  credential: ingest key", "  ingest_url: "+run.ingestURL)
	default:
		lines = append(lines, "  credential: token", "  api_url: "+run.apiURL)
	}
	lines = append(lines, "  status: dry-run")

	return writeLines(writer, lines)
}

func writeLines(writer io.Writer, lines []string) error {
	for _, line := range lines {
		if _, err := fmt.Fprintln(writer, line); err != nil {
			return err
		}
	}

	return nil
}
