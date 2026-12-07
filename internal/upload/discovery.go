package upload

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var ErrNoDependencyFiles = errors.New("no supported dependency files or GitHub Actions workflows found")

type DiscoverOptions struct {
	Root       string
	Excludes   []string
	AllowEmpty bool
	// GitHubActions also finds workflow and action files under Root, which
	// must be the repository root.
	GitHubActions bool
	// RepositoryRoot is the repository that holds Root. Empty means Root.
	RepositoryRoot string
}

type Discovery struct {
	Files              []File
	GitHubActionsFiles []GitHubActionsFile
	SkippedDirectories []SkippedDirectory
	Warnings           []string
}

type File struct {
	Path      string
	Ecosystem string
	SizeBytes int64
}

type SkippedDirectory struct {
	Path   string
	Reason string
}

var ignoredDirectoryNames = map[string]struct{}{
	".git":             {},
	".hg":              {},
	".pnpm":            {},
	".svn":             {},
	".yarn":            {},
	"__fixtures__":     {},
	"bower_components": {},
	"fixtures":         {},
	"jspm_packages":    {},
	"node_modules":     {},
	"test":             {},
	"tests":            {},
	"vendor":           {},
}

var supportedFileEcosystems = map[string]string{
	"Pipfile":              "python",
	"Pipfile.lock":         "python",
	"composer.json":        "composer",
	"composer.lock":        "composer",
	"deno.lock":            "npm",
	"go.mod":               "golang",
	"npm-shrinkwrap.json":  "npm",
	"package-lock.json":    "npm",
	"package.json":         "npm",
	"pnpm-lock.yaml":       "npm",
	"poetry.lock":          "python",
	"pyproject.toml":       "python",
	"requirements-dev.txt": "python",
	"requirements.txt":     "python",
	"uv.lock":              "python",
	"yarn.lock":            "npm",
}

// nodeVersionFileNames pin the Node.js version of the npm project in the same
// directory. They are uploaded only beside an npm manifest or lockfile.
var nodeVersionFileNames = map[string]struct{}{
	".node-version": {},
	".nvmrc":        {},
}

const goModFileName = "go.mod"

const nuGetEcosystem = "nuget"

var nuGetFileNames = map[string]struct{}{
	"Directory.Packages.props": {},
	"packages.config":          {},
	"packages.lock.json":       {},
}

var nuGetProjectFileExtensions = map[string]struct{}{
	".csproj": {},
	".fsproj": {},
	".vbproj": {},
}

// nuGetPerProjectFileName matches the lockfile or packages.config NuGet reads
// for one project when several share a directory.
var nuGetPerProjectFileName = regexp.MustCompile(`^packages\.(.+)\.(lock\.json|config)$`)

// nuGetIgnoredDirectoryNames hold NuGet build output and restored packages.
// They apply to .NET files only: packages/ is also the usual npm workspace
// folder.
var nuGetIgnoredDirectoryNames = map[string]struct{}{
	"bin":      {},
	"obj":      {},
	"packages": {},
}

func Discover(options DiscoverOptions) (Discovery, error) {
	root := options.Root
	if root == "" {
		root = "."
	}

	root = filepath.Clean(root)

	if err := validateExcludePatterns(options.Excludes); err != nil {
		return Discovery{}, err
	}

	gitignore, err := loadRootGitignore(root)
	if err != nil {
		return Discovery{}, err
	}

	// Paths are checked for ignored directories from the repository root, so a
	// scan that starts inside testdata or packages still skips the files in it.
	var pathPrefix string
	if options.RepositoryRoot != "" {
		pathPrefix, err = repositoryPathPrefix(root, options.RepositoryRoot)
		if err != nil {
			return Discovery{}, err
		}
	}

	var discovery Discovery
	var nodeVersionFiles []File

	err = filepath.WalkDir(root, func(currentPath string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}

		relativePath, err := filepath.Rel(root, currentPath)
		if err != nil {
			return err
		}

		if relativePath == "." {
			return nil
		}

		relativePath = filepath.ToSlash(relativePath)

		if entry.Type()&os.ModeSymlink != 0 {
			if entry.IsDir() {
				discovery.SkippedDirectories = append(discovery.SkippedDirectories, SkippedDirectory{
					Path:   relativePath,
					Reason: "symlink",
				})
			}

			return nil
		}

		if entry.IsDir() {
			if _, ignored := ignoredDirectoryNames[entry.Name()]; ignored {
				discovery.SkippedDirectories = append(discovery.SkippedDirectories, SkippedDirectory{
					Path:   relativePath,
					Reason: "ignored directory",
				})

				return filepath.SkipDir
			}

			if matchesExclude(relativePath, options.Excludes) {
				discovery.SkippedDirectories = append(discovery.SkippedDirectories, SkippedDirectory{
					Path:   relativePath,
					Reason: "excluded",
				})

				return filepath.SkipDir
			}

			if gitignore.matches(relativePath, true) {
				discovery.SkippedDirectories = append(discovery.SkippedDirectories, SkippedDirectory{
					Path:   relativePath,
					Reason: "gitignored",
				})

				return filepath.SkipDir
			}

			return nil
		}

		if matchesExclude(relativePath, options.Excludes) {
			return nil
		}

		if gitignore.matches(relativePath, false) {
			return nil
		}

		if options.GitHubActions {
			// A workflow or action file is never also bundled as a dependency file.
			if kind, ok := gitHubActionsFileKind(relativePath); ok {
				return discovery.addGitHubActionsFile(relativePath, kind, entry)
			}
		}

		_, isNodeVersionFile := nodeVersionFileNames[entry.Name()]
		ecosystem, supported := supportedFileEcosystems[entry.Name()]
		if !supported && isNuGetFile(entry.Name()) {
			if inDirectoryNamed(path.Join(pathPrefix, relativePath), nuGetIgnoredDirectoryNames) {
				return nil
			}

			// Project file names are free-form, unlike the fixed names above.
			if !isUploadableManifestPath(relativePath) {
				discovery.Warnings = append(discovery.Warnings, fmt.Sprintf("skipping .NET file %q: the path cannot be uploaded", relativePath))

				return nil
			}

			ecosystem, supported = nuGetEcosystem, true
		}

		if !supported && !isNodeVersionFile {
			return nil
		}

		if entry.Name() == goModFileName && inDirectoryNamed(path.Join(pathPrefix, relativePath), goIgnoredDirectoryNames) {
			return nil
		}

		info, err := entry.Info()
		if err != nil {
			return err
		}

		if isNodeVersionFile {
			nodeVersionFiles = append(nodeVersionFiles, File{
				Path:      relativePath,
				Ecosystem: "npm",
				SizeBytes: info.Size(),
			})

			return nil
		}

		discovery.Files = append(discovery.Files, File{
			Path:      relativePath,
			Ecosystem: ecosystem,
			SizeBytes: info.Size(),
		})

		return nil
	})

	if err != nil {
		return Discovery{}, err
	}

	discovery.Files = append(discovery.Files, filesBesideNPMProjects(nodeVersionFiles, discovery.Files)...)

	if pathPrefix != "" {
		if warning := centralPackageFileAboveRootWarning(root, options.RepositoryRoot, pathPrefix, discovery.Files); warning != "" {
			discovery.Warnings = append(discovery.Warnings, warning)
		}
	}

	sort.Slice(discovery.Files, func(left int, right int) bool {
		return discovery.Files[left].Path < discovery.Files[right].Path
	})
	sort.Slice(discovery.GitHubActionsFiles, func(left int, right int) bool {
		return discovery.GitHubActionsFiles[left].Path < discovery.GitHubActionsFiles[right].Path
	})
	sort.Slice(discovery.SkippedDirectories, func(left int, right int) bool {
		return discovery.SkippedDirectories[left].Path < discovery.SkippedDirectories[right].Path
	})

	if len(discovery.GitHubActionsFiles) > MaxGitHubActionsFiles {
		discovery.Warnings = append(discovery.Warnings, fmt.Sprintf(
			"found %d GitHub Actions files; sending references from the first %d by path",
			len(discovery.GitHubActionsFiles),
			MaxGitHubActionsFiles,
		))
		discovery.GitHubActionsFiles = discovery.GitHubActionsFiles[:MaxGitHubActionsFiles]
	}

	if len(discovery.Files) == 0 && len(discovery.GitHubActionsFiles) == 0 && !options.AllowEmpty {
		return discovery, ErrNoDependencyFiles
	}

	return discovery, nil
}

func (discovery *Discovery) addGitHubActionsFile(relativePath string, kind GitHubActionsFileKind, entry fs.DirEntry) error {
	if !entry.Type().IsRegular() {
		return nil
	}

	if !isUploadableManifestPath(relativePath) {
		discovery.Warnings = append(discovery.Warnings, fmt.Sprintf("skipping GitHub Actions file %q: the path cannot be uploaded", relativePath))

		return nil
	}

	info, err := entry.Info()
	if err != nil {
		return err
	}

	discovery.GitHubActionsFiles = append(discovery.GitHubActionsFiles, GitHubActionsFile{
		Path:      relativePath,
		Kind:      kind,
		SizeBytes: info.Size(),
	})

	return nil
}

// goIgnoredDirectoryNames hold go.mod files the go command ignores.
var goIgnoredDirectoryNames = map[string]struct{}{
	"testdata": {},
}

// inDirectoryNamed reports whether a parent directory of relativePath has one
// of the given names.
func inDirectoryNamed(relativePath string, names map[string]struct{}) bool {
	directories := strings.Split(path.Dir(relativePath), "/")

	for _, directory := range directories {
		if _, ok := names[directory]; ok {
			return true
		}
	}

	return false
}

// isNuGetFile reports whether name is a .NET project file, a NuGet lockfile or
// packages.config, or a Directory.Packages.props file.
func isNuGetFile(name string) bool {
	if _, ok := nuGetFileNames[name]; ok {
		return true
	}

	if isNuGetProjectFile(name) {
		return true
	}

	return nuGetPerProjectFileName.MatchString(name)
}

// isNuGetProjectFile reports whether name is a .csproj, .fsproj or .vbproj
// file.
func isNuGetProjectFile(name string) bool {
	_, ok := nuGetProjectFileExtensions[strings.ToLower(path.Ext(name))]

	return ok
}

const centralPackageFileName = "Directory.Packages.props"

// centralPackageFileAboveRootWarning names the Directory.Packages.props above
// root, up to the repository root, that sets the package versions of a .NET
// project in files. MSBuild imports the nearest one above a project, so a
// project with one in its own directory or an ancestor inside root needs no
// warning. pathPrefix is root relative to the repository root.
func centralPackageFileAboveRootWarning(root string, repositoryRoot string, pathPrefix string, files []File) string {
	inScan := make(map[string]bool)
	needsFileAbove := false

	for _, file := range files {
		if file.Ecosystem != nuGetEcosystem || !isNuGetProjectFile(path.Base(file.Path)) {
			continue
		}

		if !centralPackageFileInScan(root, path.Dir(file.Path), inScan) {
			needsFileAbove = true

			break
		}
	}

	if !needsFileAbove {
		return ""
	}

	for directory := path.Dir(pathPrefix); ; directory = path.Dir(directory) {
		relativePath := path.Join(directory, centralPackageFileName)
		if isRegularFile(filepath.Join(repositoryRoot, filepath.FromSlash(relativePath))) {
			return fmt.Sprintf(
				"skipping %s above --path: %q sets the package versions of the .NET projects in this scan; scan from the repository root to include it",
				centralPackageFileName,
				relativePath,
			)
		}

		if directory == "." {
			return ""
		}
	}
}

// centralPackageFileInScan reports whether directory, relative to root, or one
// of its ancestors up to root holds a Directory.Packages.props. found caches
// the answer by directory.
func centralPackageFileInScan(root string, directory string, found map[string]bool) bool {
	var visited []string
	result := false

	for current := directory; ; current = path.Dir(current) {
		if cached, ok := found[current]; ok {
			result = cached

			break
		}

		visited = append(visited, current)

		if isRegularFile(filepath.Join(root, filepath.FromSlash(current), centralPackageFileName)) {
			result = true

			break
		}

		if current == "." {
			break
		}
	}

	for _, current := range visited {
		found[current] = result
	}

	return result
}

// isRegularFile reports whether name is a regular file. Symlinks do not count,
// as in discovery. Any error counts as no file: the check only adds a warning.
func isRegularFile(name string) bool {
	info, err := os.Lstat(name)

	return err == nil && info.Mode().IsRegular()
}

// filesBesideNPMProjects keeps the candidates whose directory holds an npm
// manifest or lockfile, so a version file never makes an upload on its own.
func filesBesideNPMProjects(candidates []File, files []File) []File {
	npmDirectories := make(map[string]struct{})

	for _, file := range files {
		if file.Ecosystem == "npm" {
			npmDirectories[path.Dir(file.Path)] = struct{}{}
		}
	}

	var kept []File

	for _, candidate := range candidates {
		if _, ok := npmDirectories[path.Dir(candidate.Path)]; ok {
			kept = append(kept, candidate)
		}
	}

	return kept
}

func validateExcludePatterns(patterns []string) error {
	for _, pattern := range patterns {
		normalized := normalizeExcludePattern(pattern)
		if normalized == "" || strings.HasSuffix(normalized, "/**") {
			continue
		}

		if _, err := path.Match(normalized, "placeholder"); err != nil {
			return fmt.Errorf("invalid exclude pattern %q: %w", pattern, err)
		}
	}

	return nil
}

func matchesExclude(relativePath string, patterns []string) bool {
	for _, pattern := range patterns {
		normalized := normalizeExcludePattern(pattern)
		if normalized == "" {
			continue
		}

		if strings.HasSuffix(normalized, "/**") {
			prefix := strings.TrimSuffix(normalized, "/**")
			if relativePath == prefix || strings.HasPrefix(relativePath, prefix+"/") {
				return true
			}
		}

		if matched, _ := path.Match(normalized, relativePath); matched {
			return true
		}

		if !strings.Contains(normalized, "/") {
			if matched, _ := path.Match(normalized, path.Base(relativePath)); matched {
				return true
			}
		}
	}

	return false
}

func normalizeExcludePattern(pattern string) string {
	normalized := filepath.ToSlash(strings.TrimSpace(pattern))
	normalized = strings.TrimPrefix(normalized, "./")

	return strings.TrimPrefix(normalized, "/")
}

type gitignoreMatcher struct {
	rules []gitignoreRule
}

type gitignoreRule struct {
	pattern       string
	negative      bool
	directoryOnly bool
	anchored      bool
	hasSlash      bool
}

func loadRootGitignore(root string) (gitignoreMatcher, error) {
	file, err := os.Open(filepath.Join(root, ".gitignore"))
	if errors.Is(err, os.ErrNotExist) {
		return gitignoreMatcher{}, nil
	}

	if err != nil {
		return gitignoreMatcher{}, err
	}

	var matcher gitignoreMatcher
	scanner := bufio.NewScanner(file)

	for scanner.Scan() {
		rule, ok := parseGitignoreRule(scanner.Text())
		if ok {
			matcher.rules = append(matcher.rules, rule)
		}
	}

	if err := scanner.Err(); err != nil {
		if closeErr := file.Close(); closeErr != nil {
			return gitignoreMatcher{}, fmt.Errorf("%w; close .gitignore: %v", err, closeErr)
		}

		return gitignoreMatcher{}, err
	}

	if err := file.Close(); err != nil {
		return gitignoreMatcher{}, err
	}

	return matcher, nil
}

func parseGitignoreRule(line string) (gitignoreRule, bool) {
	pattern := strings.TrimSpace(line)
	if pattern == "" || strings.HasPrefix(pattern, "#") {
		return gitignoreRule{}, false
	}

	negative := false
	if strings.HasPrefix(pattern, "!") {
		negative = true
		pattern = strings.TrimPrefix(pattern, "!")
	}

	pattern = strings.TrimSpace(pattern)
	pattern = filepath.ToSlash(pattern)
	pattern = strings.TrimPrefix(pattern, "./")

	if pattern == "" {
		return gitignoreRule{}, false
	}

	anchored := strings.HasPrefix(pattern, "/")
	pattern = strings.TrimPrefix(pattern, "/")
	directoryOnly := strings.HasSuffix(pattern, "/")
	pattern = strings.TrimSuffix(pattern, "/")

	if pattern == "" {
		return gitignoreRule{}, false
	}

	return gitignoreRule{
		pattern:       pattern,
		negative:      negative,
		directoryOnly: directoryOnly,
		anchored:      anchored,
		hasSlash:      strings.Contains(pattern, "/"),
	}, true
}

func (matcher gitignoreMatcher) matches(relativePath string, isDirectory bool) bool {
	ignored := false

	for _, rule := range matcher.rules {
		if rule.matches(relativePath, isDirectory) {
			ignored = !rule.negative
		}
	}

	return ignored
}

func (rule gitignoreRule) matches(relativePath string, isDirectory bool) bool {
	if rule.directoryOnly && !isDirectory && !strings.HasPrefix(relativePath, rule.pattern+"/") {
		return false
	}

	if rule.anchored {
		return matchesGitignorePattern(rule.pattern, relativePath, rule.directoryOnly)
	}

	if rule.hasSlash {
		if matchesGitignorePattern(rule.pattern, relativePath, rule.directoryOnly) {
			return true
		}

		return matchesGitignorePattern("*/"+rule.pattern, relativePath, rule.directoryOnly)
	}

	segments := strings.Split(relativePath, "/")
	for index, segment := range segments {
		if matched, _ := path.Match(rule.pattern, segment); matched {
			return isDirectory || index < len(segments)-1 || !rule.directoryOnly
		}
	}

	return false
}

func matchesGitignorePattern(pattern string, relativePath string, directoryOnly bool) bool {
	if matched, _ := path.Match(pattern, relativePath); matched {
		return true
	}

	return directoryOnly && strings.HasPrefix(relativePath, pattern+"/")
}
