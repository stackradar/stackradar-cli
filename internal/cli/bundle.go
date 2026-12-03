package cli

import (
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"
	"github.com/stackradar/stackradar-cli/internal/buildinfo"
	"github.com/stackradar/stackradar-cli/internal/upload"
)

const defaultBundleOutputPath = "stackradar.zip"

func newBundleCommand(streams Streams) *cobra.Command {
	var path string
	var repositoryRoot string
	var excludes []string
	var allowEmpty bool
	outputPath := defaultBundleOutputPath

	command := &cobra.Command{
		Use:   "bundle",
		Short: "Bundle dependency evidence without uploading it",
		Long: "Discover dependency manifests, lockfiles and Node.js version files, package them into a deterministic zip bundle, and write it locally.\n\n" +
			"When --path is the repository root, the uses: references in .github/workflows/*.yml and in every action.yml are also listed in the bundle manifest. " +
			"Those workflow and action files are read but never added to the bundle.",
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, args []string) error {
			discovery, bundle, err := prepareBundle(path, repositoryRoot, excludes, allowEmpty)
			if err != nil {
				return err
			}

			if err := writeBundleWarnings(streams.Err, discovery, bundle); err != nil {
				return err
			}

			if err := os.WriteFile(outputPath, bundle.Bytes, 0o644); err != nil {
				return err
			}

			return writeBundleReport(streams.Out, discovery, bundle, outputPath)
		},
	}

	command.Flags().StringVar(&path, "path", ".", "Repository path to scan")
	command.Flags().StringVar(&repositoryRoot, "repository-root", "", "Repository root used for canonical bundle paths and Git metadata")
	command.Flags().StringArrayVar(&excludes, "exclude", nil, "Glob pattern to exclude from discovery; repeat for multiple patterns")
	command.Flags().StringVar(&outputPath, "output", defaultBundleOutputPath, "Path to write the upload bundle zip")
	command.Flags().BoolVar(&allowEmpty, "allow-empty", false, "Create a manifest-only bundle when no dependency files are present")

	return command
}

func prepareBundle(root string, repositoryRoot string, excludes []string, allowEmpty bool) (upload.Discovery, upload.Bundle, error) {
	// Workflows are read only from the repository root: below it, the
	// repository's own .github/workflows is outside the scanned path.
	gitHubActions, err := upload.IsRepositoryRoot(root, repositoryRoot)
	if err != nil {
		return upload.Discovery{}, upload.Bundle{}, err
	}

	discovery, err := upload.Discover(upload.DiscoverOptions{
		Root:           root,
		Excludes:       excludes,
		AllowEmpty:     allowEmpty,
		GitHubActions:  gitHubActions,
		RepositoryRoot: repositoryRoot,
	})
	if err != nil {
		return upload.Discovery{}, upload.Bundle{}, err
	}

	bundle, err := upload.BuildBundleWithOptions(upload.BuildBundleOptions{
		Root:               root,
		RepositoryRoot:     repositoryRoot,
		Files:              discovery.Files,
		GitHubActions:      gitHubActions,
		GitHubActionsFiles: discovery.GitHubActionsFiles,
		ClientName:         "stackradar-cli",
		ClientVersion:      buildinfo.Version,
	})
	if err != nil {
		return upload.Discovery{}, upload.Bundle{}, err
	}

	return discovery, bundle, nil
}

func writeBundleReport(writer io.Writer, discovery upload.Discovery, bundle upload.Bundle, outputPath string) error {
	if _, err := fmt.Fprintln(writer, "Discovered dependency files:"); err != nil {
		return err
	}

	for _, file := range discovery.Files {
		if _, err := fmt.Fprintf(writer, "  - %s (%s, %s)\n", file.Path, file.Ecosystem, formatBytes(file.SizeBytes)); err != nil {
			return err
		}
	}

	if len(bundle.Manifest.GitHubActions) > 0 {
		if _, err := fmt.Fprintln(writer, "GitHub Actions files (references only, not bundled):"); err != nil {
			return err
		}

		for _, file := range bundle.Manifest.GitHubActions {
			detail := formatCount(len(file.Uses), "reference", "references")
			if file.ParseError {
				detail = "parse error"
			}

			if _, err := fmt.Fprintf(writer, "  - %s (%s)\n", file.Path, detail); err != nil {
				return err
			}
		}
	}

	if len(discovery.SkippedDirectories) > 0 {
		if _, err := fmt.Fprintln(writer, "Skipped directories:"); err != nil {
			return err
		}

		for _, directory := range discovery.SkippedDirectories {
			if _, err := fmt.Fprintf(writer, "  - %s (%s)\n", directory.Path, directory.Reason); err != nil {
				return err
			}
		}
	}

	if _, err := fmt.Fprintln(writer, "Bundle:"); err != nil {
		return err
	}

	if _, err := fmt.Fprintf(writer, "  output: %s\n", outputPath); err != nil {
		return err
	}

	if _, err := fmt.Fprintf(writer, "  files: %d\n", len(bundle.Files)); err != nil {
		return err
	}

	if _, err := fmt.Fprintf(writer, "  size: %s\n", formatBytes(bundle.SizeBytes)); err != nil {
		return err
	}

	if _, err := fmt.Fprintf(writer, "  sha256: %s\n", bundle.SHA256); err != nil {
		return err
	}

	if _, err := fmt.Fprintln(writer, "bundle written."); err != nil {
		return err
	}

	return nil
}

func writeBundleWarnings(writer io.Writer, discovery upload.Discovery, bundle upload.Bundle) error {
	for _, warning := range append(append([]string(nil), discovery.Warnings...), bundle.Warnings...) {
		if _, err := fmt.Fprintf(writer, "warning: %s\n", warning); err != nil {
			return err
		}
	}

	return nil
}

func formatCount(count int, singular string, plural string) string {
	if count == 1 {
		return "1 " + singular
	}

	return fmt.Sprintf("%d %s", count, plural)
}

func formatBytes(size int64) string {
	if size == 1 {
		return "1 byte"
	}

	return fmt.Sprintf("%d bytes", size)
}
