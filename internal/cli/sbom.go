package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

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
	// ErrSBOMArtifactIDWithToken is returned when --artifact-id is given with a token upload.
	ErrSBOMArtifactIDWithToken = errors.New("--artifact-id works only with an Ingest Key; a GitHub Actions upload records the commit SHA as its artifact ID")
)

// windowsDrivePattern matches a path that starts with a drive, such as C:\ or c:/.
var windowsDrivePattern = regexp.MustCompile(`^[a-zA-Z]:[\\/]`)

// maxSBOMFieldLength is the most characters the server takes in a stream name or artifact ID.
const maxSBOMFieldLength = 255

// sbomStreamNameUnusableError says the SBOM's own name cannot name the stream.
// It matches ErrSBOMStreamRequired with errors.Is.
type sbomStreamNameUnusableError struct{}

func (sbomStreamNameUnusableError) Error() string {
	return "a stream name is required; the SBOM has no name that can be one, so pass --stream"
}

func (sbomStreamNameUnusableError) Is(target error) bool {
	return target == ErrSBOMStreamRequired
}

// sbomStream is the stream an upload goes into, and whether the SBOM's own name chose it.
type sbomStream struct {
	name     string
	fromSBOM bool
}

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
	var artifactID string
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
is sent. When both are set, the token is used.

The stream defaults to the repository name from GITHUB_REPOSITORY, and otherwise,
for a single file, to the name of the SBOM's root component, without a container
image's tag or digest. Pass --stream when that name changes between builds, such
as an archive name with a version in it.

With an Ingest Key, --artifact-id records which build the SBOM describes, such
as an image digest or a build ID.`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(command *cobra.Command, args []string) error {
			files, err := upload.CollectSBOMFiles(args)
			if err != nil {
				return err
			}

			resolvedStream, err := resolveSBOMStream(stream, files)
			if err != nil {
				return err
			}

			resolvedArtifactID, err := resolveSBOMArtifactID(artifactID)
			if err != nil {
				return err
			}

			credential, credentialErr := resolveSBOMCredential(token)
			if credentialErr == nil && credential.ingestKey && len(files) > 1 {
				return fmt.Errorf("found %d SBOM files, but an Ingest Key upload takes one file and replaces the stream; upload one file per stream, or use a token such as the GitHub Actions OIDC token", len(files))
			}
			if credentialErr == nil && !credential.ingestKey && resolvedArtifactID != "" {
				return ErrSBOMArtifactIDWithToken
			}
			// Only an Ingest Key upload takes an artifact ID, and it takes one file.
			if resolvedArtifactID != "" && len(files) > 1 {
				return fmt.Errorf("found %d SBOM files, but --artifact-id works only with an Ingest Key upload of one file", len(files))
			}

			if !command.Flags().Changed("ingest-url") {
				if fromEnv := strings.TrimSpace(os.Getenv(ingestURLEnv)); fromEnv != "" {
					ingestURL = fromEnv
				}
			}

			if dryRun {
				run := sbomDryRun{
					stream:     resolvedStream.name,
					artifactID: resolvedArtifactID,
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

				if err := writeSBOMStreamNote(streams.Err, resolvedStream); err != nil {
					return err
				}

				return writeSBOMDryRunReport(streams.Out, run)
			}

			if credentialErr != nil {
				return credentialErr
			}
			if err := writeSBOMStreamNote(streams.Err, resolvedStream); err != nil {
				return err
			}

			version := buildinfo.Current().Version
			if credential.ingestKey {
				result, err := upload.UploadSBOMWithIngestKey(upload.IngestKeySBOMUploadOptions{
					IngestURL:     ingestURL,
					IngestKey:     credential.value,
					Stream:        resolvedStream.name,
					ArtifactID:    resolvedArtifactID,
					File:          files[0],
					ClientName:    "stackradar-cli",
					ClientVersion: version,
				})
				if err != nil {
					return err
				}

				return writeSBOMUploadReport(streams.Out, result, resolvedStream.name, resolvedArtifactID, 0)
			}

			zip, err := upload.BuildSBOMZip(files)
			if err != nil {
				return err
			}

			result, err := upload.UploadSBOMZip(upload.SBOMUploadOptions{
				APIURL:        apiURL,
				Token:         credential.value,
				Stream:        resolvedStream.name,
				Zip:           zip,
				ClientName:    "stackradar-cli",
				ClientVersion: version,
			})
			if err != nil {
				return err
			}

			return writeSBOMUploadReport(streams.Out, result, resolvedStream.name, "", len(files))
		},
	}

	command.Flags().StringVar(&apiURL, "api-url", "https://stackradar.com", "StackRadar API base URL, used with a token")
	command.Flags().StringVar(&ingestURL, "ingest-url", upload.DefaultIngestURL, "StackRadar ingest base URL, used with an Ingest Key; defaults to STACKRADAR_INGEST_URL when set")
	command.Flags().StringVar(&token, "token", "", "Upload authentication token; defaults to STACKRADAR_TOKEN")
	command.Flags().StringVar(&stream, "stream", "", "Stream name; defaults to the repository name from GITHUB_REPOSITORY, then to the name of a single SBOM")
	command.Flags().StringVar(&artifactID, "artifact-id", "", "Build the SBOM describes, such as an image digest or build ID; Ingest Key uploads only")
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

// resolveSBOMStream takes the stream from the flag, then the repository name
// without its owner, then the name of a single SBOM.
func resolveSBOMStream(flagStream string, files []upload.SBOMFile) (sbomStream, error) {
	if stream := strings.TrimSpace(flagStream); stream != "" {
		return sbomStream{name: stream}, nil
	}

	repository := strings.TrimSpace(os.Getenv(githubRepositoryEnv))
	if index := strings.LastIndex(repository, "/"); index >= 0 {
		repository = repository[index+1:]
	}
	if repository != "" {
		return sbomStream{name: repository}, nil
	}

	if len(files) != 1 {
		return sbomStream{}, ErrSBOMStreamRequired
	}

	name := upload.SBOMStreamName(files[0].Path)
	if !usableSBOMStreamName(name) {
		return sbomStream{}, sbomStreamNameUnusableError{}
	}

	return sbomStream{name: name, fromSBOM: true}, nil
}

// usableSBOMStreamName refuses names that a scan of a folder or a temporary path
// tends to produce, since those would start a new stream on every run.
func usableSBOMStreamName(name string) bool {
	switch {
	case name == "", name == ".", name == "..":
		return false
	case strings.HasPrefix(name, "/"), strings.HasPrefix(name, "./"), strings.HasPrefix(name, "../"):
		return false
	case strings.HasPrefix(name, `\`), strings.HasPrefix(name, `.\`), strings.HasPrefix(name, `..\`), windowsDrivePattern.MatchString(name):
		return false
	case strings.Contains(name, "#"), strings.ContainsFunc(name, unicode.IsControl):
		return false
	}

	return utf8.ValidString(name) && utf8.RuneCountInString(name) <= maxSBOMFieldLength
}

// resolveSBOMArtifactID trims the artifact ID and checks it against the server's limits.
func resolveSBOMArtifactID(flagArtifactID string) (string, error) {
	artifactID := strings.TrimSpace(flagArtifactID)
	switch {
	case !utf8.ValidString(artifactID):
		return "", errors.New("--artifact-id must be valid UTF-8")
	case strings.ContainsFunc(artifactID, unicode.IsControl):
		return "", errors.New("--artifact-id must not contain control characters")
	case utf8.RuneCountInString(artifactID) > maxSBOMFieldLength:
		return "", fmt.Errorf("--artifact-id can be at most %d characters", maxSBOMFieldLength)
	}

	return artifactID, nil
}

// writeSBOMStreamNote says on stderr when the SBOM's own name chose the stream.
func writeSBOMStreamNote(writer io.Writer, stream sbomStream) error {
	if !stream.fromSBOM {
		return nil
	}

	_, err := fmt.Fprintf(writer, "Stream %q comes from the SBOM's name; pass --stream to choose another.\n", stream.name)

	return err
}

func writeSBOMUploadReport(writer io.Writer, result upload.SBOMUploadResult, stream string, artifactID string, fileCount int) error {
	lines := []string{
		"SBOM uploaded:",
		"  upload_id: " + result.UploadID,
	}
	if artifactID != "" {
		lines = append(lines, "  artifact_id: "+artifactID)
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
	artifactID string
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
	}
	if run.artifactID != "" {
		lines = append(lines, "  artifact_id: "+run.artifactID)
	}
	lines = append(lines, "  files:")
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
