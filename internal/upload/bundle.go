package upload

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type Bundle struct {
	Bytes     []byte
	SizeBytes int64
	SHA256    string
	Files     []File
	Manifest  BundleManifest
	// Warnings describe GitHub Actions files or references left out of the
	// manifest, or sent without references.
	Warnings []string
}

var zipModifiedTime = time.Date(1980, time.January, 1, 0, 0, 0, 0, time.UTC)

type BuildBundleOptions struct {
	Root           string
	RepositoryRoot string
	Files          []File
	// GitHubActions writes manifest schema 2 with the uses: references of
	// GitHubActionsFiles. It requires Root to be the repository root.
	GitHubActions      bool
	GitHubActionsFiles []GitHubActionsFile
	ClientName         string
	ClientVersion      string
}

func BuildBundle(root string, files []File) (Bundle, error) {
	return BuildBundleWithOptions(BuildBundleOptions{
		Root:          root,
		Files:         files,
		ClientName:    "stackradar-cli",
		ClientVersion: "dev",
	})
}

func BuildBundleWithOptions(options BuildBundleOptions) (Bundle, error) {
	root := options.Root
	if root == "" {
		root = "."
	}
	clientName := options.ClientName
	if clientName == "" {
		clientName = "stackradar-cli"
	}
	clientVersion := options.ClientVersion
	if clientVersion == "" {
		clientVersion = "dev"
	}
	repositoryRoot := options.RepositoryRoot
	if repositoryRoot == "" {
		repositoryRoot = root
	}
	pathPrefix, err := repositoryPathPrefix(root, repositoryRoot)
	if err != nil {
		return Bundle{}, err
	}

	if options.GitHubActions {
		for _, file := range options.Files {
			if _, isActionsFile := gitHubActionsFileKind(file.Path); isActionsFile {
				return Bundle{}, fmt.Errorf("refusing to bundle GitHub Actions file %q", file.Path)
			}
		}
	}

	sortedFiles := append([]File(nil), options.Files...)
	sort.Slice(sortedFiles, func(left int, right int) bool {
		return sortedFiles[left].Path < sortedFiles[right].Path
	})

	manifestFiles := make([]BundleManifestFile, 0, len(sortedFiles))
	canonicalFiles := make([]File, 0, len(sortedFiles))
	fileContents := make(map[string][]byte, len(sortedFiles))
	for _, file := range sortedFiles {
		contents, err := readBundleFile(root, file)
		if err != nil {
			return Bundle{}, err
		}

		sum := sha256.Sum256(contents)
		canonicalPath := file.Path
		if pathPrefix != "" {
			canonicalPath = path.Join(pathPrefix, file.Path)
		}
		fileContents[canonicalPath] = contents
		canonicalFiles = append(canonicalFiles, File{
			Path:      canonicalPath,
			Ecosystem: file.Ecosystem,
			SizeBytes: file.SizeBytes,
		})
		manifestFiles = append(manifestFiles, BundleManifestFile{
			Path:      canonicalPath,
			Ecosystem: file.Ecosystem,
			SizeBytes: int64(len(contents)),
			SHA256:    hex.EncodeToString(sum[:]),
		})
	}

	manifest := BundleManifest{
		SchemaVersion: ManifestSchemaVersion1,
		CLI: BundleManifestCLI{
			Name:    clientName,
			Version: clientVersion,
		},
		Git:   discoverGitContext(repositoryRoot),
		Files: manifestFiles,
	}

	var warnings []string
	if options.GitHubActions {
		if pathPrefix != "" {
			return Bundle{}, fmt.Errorf("GitHub Actions references need the bundle path %q to be the repository root %q", root, repositoryRoot)
		}

		manifest.SchemaVersion = ManifestSchemaVersion2
		manifest.GitHubActions, warnings = gitHubActionsManifest(root, options.GitHubActionsFiles)
	}
	manifest, manifestBytes, sizeWarnings, err := marshalManifest(manifest)
	if err != nil {
		return Bundle{}, err
	}
	warnings = append(warnings, sizeWarnings...)

	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)

	for _, file := range canonicalFiles {
		if err := addBundleEntry(writer, file.Path, fileContents[file.Path]); err != nil {
			closeErr := writer.Close()
			if closeErr != nil {
				return Bundle{}, fmt.Errorf("%w; close zip: %v", err, closeErr)
			}

			return Bundle{}, err
		}
	}

	if err := addBundleEntry(writer, BundleManifestPath, manifestBytes); err != nil {
		closeErr := writer.Close()
		if closeErr != nil {
			return Bundle{}, fmt.Errorf("%w; close zip: %v", err, closeErr)
		}

		return Bundle{}, err
	}

	if err := writer.Close(); err != nil {
		return Bundle{}, err
	}

	bytes := buffer.Bytes()
	sum := sha256.Sum256(bytes)

	return Bundle{
		Bytes:     bytes,
		SizeBytes: int64(len(bytes)),
		SHA256:    hex.EncodeToString(sum[:]),
		Files:     canonicalFiles,
		Manifest:  manifest,
		Warnings:  warnings,
	}, nil
}

// gitHubActionsManifest extracts the uses: references of files, sorted by
// path. The result is never nil, so it is written as [] when empty.
func gitHubActionsManifest(root string, files []GitHubActionsFile) ([]BundleManifestGitHubActionsFile, []string) {
	sortedFiles := append([]GitHubActionsFile(nil), files...)
	sort.Slice(sortedFiles, func(left int, right int) bool {
		return sortedFiles[left].Path < sortedFiles[right].Path
	})

	entries := make([]BundleManifestGitHubActionsFile, 0, len(sortedFiles))
	var warnings []string
	seen := make(map[string]struct{}, len(sortedFiles))
	usesTotal := 0
	overBudget := false

	for _, file := range sortedFiles {
		if _, duplicate := seen[file.Path]; duplicate {
			continue
		}
		seen[file.Path] = struct{}{}

		kind, isActionsFile := gitHubActionsFileKind(file.Path)
		if !isActionsFile || !isUploadableManifestPath(file.Path) {
			warnings = append(warnings, fmt.Sprintf("skipping GitHub Actions file %q: the path cannot be uploaded", file.Path))

			continue
		}
		file.Kind = kind

		if len(entries) == MaxGitHubActionsFiles {
			warnings = append(warnings, fmt.Sprintf("more than %d GitHub Actions files; leaving out %s and later paths", MaxGitHubActionsFiles, file.Path))

			break
		}

		if overBudget {
			entries = append(entries, withoutReferences(file.Path))

			continue
		}

		extraction := extractGitHubActionsFile(root, file)
		warnings = append(warnings, extraction.Warnings...)
		if usesTotal+len(extraction.Uses) > MaxGitHubActionsUses {
			overBudget = true
			warnings = append(warnings, fmt.Sprintf("more than %d GitHub Actions references; sending %s and later files without references", MaxGitHubActionsUses, file.Path))
			entries = append(entries, withoutReferences(file.Path))

			continue
		}
		usesTotal += len(extraction.Uses)

		entries = append(entries, BundleManifestGitHubActionsFile{
			Path:       file.Path,
			Uses:       extraction.Uses,
			ParseError: extraction.ParseError,
		})
	}

	return entries, warnings
}

// withoutReferences is the entry for a file listed by path only, which the
// upload API reads as an incomplete list of references.
func withoutReferences(path string) BundleManifestGitHubActionsFile {
	return BundleManifestGitHubActionsFile{Path: path, Uses: []string{}, ParseError: true}
}

// marshalManifest encodes manifest with a trailing newline. A manifest over
// MaxManifestBytes is encoded again with every GitHub Actions file that has
// references listed without them, and fails when it is still too large. It returns the
// manifest it encoded.
func marshalManifest(manifest BundleManifest) (BundleManifest, []byte, []string, error) {
	manifestBytes, err := encodeManifest(manifest)
	if err != nil {
		return BundleManifest{}, nil, nil, err
	}
	if len(manifestBytes) <= MaxManifestBytes {
		return manifest, manifestBytes, nil, nil
	}

	var warnings []string
	if len(manifest.GitHubActions) > 0 {
		degraded := make([]BundleManifestGitHubActionsFile, 0, len(manifest.GitHubActions))
		for _, entry := range manifest.GitHubActions {
			if len(entry.Uses) > 0 {
				entry = withoutReferences(entry.Path)
			}
			degraded = append(degraded, entry)
		}
		manifest.GitHubActions = degraded
		warnings = append(warnings, fmt.Sprintf("bundle manifest is larger than %d bytes; sending every GitHub Actions file without references", MaxManifestBytes))

		manifestBytes, err = encodeManifest(manifest)
		if err != nil {
			return BundleManifest{}, nil, nil, err
		}
	}

	if len(manifestBytes) > MaxManifestBytes {
		return BundleManifest{}, nil, nil, fmt.Errorf("bundle manifest is %d bytes, larger than the %d-byte limit", len(manifestBytes), MaxManifestBytes)
	}

	return manifest, manifestBytes, warnings, nil
}

func encodeManifest(manifest BundleManifest) ([]byte, error) {
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		return nil, err
	}

	return append(manifestBytes, '\n'), nil
}

// IsRepositoryRoot reports whether root is the repository root, so that
// GitHub Actions workflows under root/.github/workflows are the repository's.
// An empty repositoryRoot means root.
func IsRepositoryRoot(root string, repositoryRoot string) (bool, error) {
	if root == "" {
		root = "."
	}
	if repositoryRoot == "" {
		repositoryRoot = root
	}

	prefix, err := repositoryPathPrefix(root, repositoryRoot)
	if err != nil {
		return false, err
	}

	return prefix == "", nil
}

func repositoryPathPrefix(root string, repositoryRoot string) (string, error) {
	absoluteRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	absoluteRepositoryRoot, err := filepath.Abs(repositoryRoot)
	if err != nil {
		return "", err
	}
	relative, err := filepath.Rel(absoluteRepositoryRoot, absoluteRoot)
	if err != nil {
		return "", err
	}
	if relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("bundle path %q is outside repository root %q", root, repositoryRoot)
	}
	if relative == "." {
		return "", nil
	}

	return filepath.ToSlash(relative), nil
}

func readBundleFile(root string, file File) ([]byte, error) {
	if file.Path == "" || filepath.IsAbs(file.Path) {
		return nil, fmt.Errorf("invalid bundle file path %q", file.Path)
	}

	sourcePath := filepath.Join(root, filepath.FromSlash(file.Path))
	info, err := os.Lstat(sourcePath)
	if err != nil {
		return nil, err
	}

	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing to bundle symlink %q", file.Path)
	}

	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing to bundle non-regular file %q", file.Path)
	}

	return os.ReadFile(sourcePath)
}

func addBundleEntry(writer *zip.Writer, path string, contents []byte) error {
	header := &zip.FileHeader{
		Name:     path,
		Method:   zip.Deflate,
		Modified: zipModifiedTime,
	}
	header.SetMode(0o644)

	entry, err := writer.CreateHeader(header)
	if err != nil {
		return err
	}

	_, err = entry.Write(contents)

	return err
}
