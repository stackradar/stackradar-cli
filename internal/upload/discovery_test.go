package upload

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestDiscoverFindsSupportedDependencyFiles(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "package-lock.json", "{}")
	writeTestFile(t, root, "package.json", "{}")
	writeTestFile(t, root, "apps/api/composer.lock", "{}")
	writeTestFile(t, root, "apps/api/composer.json", "{}")
	writeTestFile(t, root, "services/frontend/pnpm-lock.yaml", "lockfileVersion: '9'\n")
	writeTestFile(t, root, "services/worker/requirements.txt", "requests==2.31.0\n")
	writeTestFile(t, root, "services/worker/pyproject.toml", "[project]\n")
	writeTestFile(t, root, "README.md", "# ignored\n")

	discovery, err := Discover(DiscoverOptions{Root: root})

	if err != nil {
		t.Fatalf("expected discovery to succeed, got %v", err)
	}

	got := pathsByEcosystem(discovery.Files)
	want := map[string]string{
		"apps/api/composer.json":           "composer",
		"apps/api/composer.lock":           "composer",
		"package-lock.json":                "npm",
		"package.json":                     "npm",
		"services/frontend/pnpm-lock.yaml": "npm",
		"services/worker/pyproject.toml":   "python",
		"services/worker/requirements.txt": "python",
	}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("discovered files = %#v, want %#v", got, want)
	}
}

func TestDiscoverSkipsIgnoredDirectoriesAndSymlinks(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "app/package-lock.json", "{}")
	writeTestFile(t, root, "node_modules/package-lock.json", "{}")
	writeTestFile(t, root, "vendor/composer.lock", "{}")
	writeTestFile(t, root, "tests/package.json", "{}")
	writeTestFile(t, root, ".git/package.json", "{}")
	writeTestFile(t, root, "real/package.json", "{}")

	if err := os.Symlink(filepath.Join(root, "real"), filepath.Join(root, "linked-real")); err != nil {
		t.Skipf("skipping symlink assertion: %v", err)
	}

	discovery, err := Discover(DiscoverOptions{Root: root})

	if err != nil {
		t.Fatalf("expected discovery to succeed, got %v", err)
	}

	got := paths(discovery.Files)
	want := []string{"app/package-lock.json", "real/package.json"}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("discovered paths = %#v, want %#v", got, want)
	}

	if !skippedDirectory(discovery.SkippedDirectories, "node_modules", "ignored directory") {
		t.Fatalf("expected node_modules to be reported as skipped, got %#v", discovery.SkippedDirectories)
	}

	if skippedDirectory(discovery.SkippedDirectories, "linked-real", "ignored directory") {
		t.Fatalf("expected linked-real to be skipped as symlink, got %#v", discovery.SkippedDirectories)
	}
}

func TestDiscoverHonorsExcludePatterns(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "app/package-lock.json", "{}")
	writeTestFile(t, root, "docs/package.json", "{}")
	writeTestFile(t, root, "services/api/composer.lock", "{}")
	writeTestFile(t, root, "services/web/package.json", "{}")

	discovery, err := Discover(DiscoverOptions{
		Root: root,
		Excludes: []string{
			"package-lock.json",
			"docs/**",
			"services/api/*",
		},
	})

	if err != nil {
		t.Fatalf("expected discovery to succeed, got %v", err)
	}

	got := paths(discovery.Files)
	want := []string{"services/web/package.json"}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("discovered paths = %#v, want %#v", got, want)
	}
}

func TestDiscoverHonorsRootGitignorePatterns(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, ".gitignore", "/tmp/\nignored-anywhere/\n")
	writeTestFile(t, root, "package-lock.json", "{}")
	writeTestFile(t, root, "tmp/pptx/package-lock.json", "{}")
	writeTestFile(t, root, "nested/ignored-anywhere/package.json", "{}")

	discovery, err := Discover(DiscoverOptions{Root: root})

	if err != nil {
		t.Fatalf("expected discovery to succeed, got %v", err)
	}

	got := paths(discovery.Files)
	want := []string{"package-lock.json"}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("discovered paths = %#v, want %#v", got, want)
	}

	if !skippedDirectory(discovery.SkippedDirectories, "tmp", "gitignored") {
		t.Fatalf("expected tmp to be reported as gitignored, got %#v", discovery.SkippedDirectories)
	}

	if !skippedDirectory(discovery.SkippedDirectories, "nested/ignored-anywhere", "gitignored") {
		t.Fatalf("expected nested ignored directory to be reported as gitignored, got %#v", discovery.SkippedDirectories)
	}
}

func TestDiscoverIncludesNodeVersionFilesBesideNPMProjects(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "package.json", "{}")
	writeTestFile(t, root, ".nvmrc", "22\n")
	writeTestFile(t, root, "apps/web/package-lock.json", "{}")
	writeTestFile(t, root, "apps/web/.node-version", "22.11.0\n")
	writeTestFile(t, root, "apps/api/composer.json", "{}")
	writeTestFile(t, root, "apps/api/.nvmrc", "20\n")
	writeTestFile(t, root, "tools/.node-version", "20\n")

	discovery, err := Discover(DiscoverOptions{Root: root})

	if err != nil {
		t.Fatalf("expected discovery to succeed, got %v", err)
	}

	got := pathsByEcosystem(discovery.Files)
	want := map[string]string{
		".nvmrc":                     "npm",
		"apps/api/composer.json":     "composer",
		"apps/web/.node-version":     "npm",
		"apps/web/package-lock.json": "npm",
		"package.json":               "npm",
	}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("discovered files = %#v, want %#v", got, want)
	}
}

func TestDiscoverDoesNotUploadANodeVersionFileAlone(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, ".nvmrc", "22\n")

	_, err := Discover(DiscoverOptions{Root: root})

	if !errors.Is(err, ErrNoDependencyFiles) {
		t.Fatalf("expected ErrNoDependencyFiles, got %v", err)
	}
}

func TestDiscoverReturnsNoDependencyFilesError(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "README.md", "# ignored\n")

	_, err := Discover(DiscoverOptions{Root: root})

	if !errors.Is(err, ErrNoDependencyFiles) {
		t.Fatalf("expected ErrNoDependencyFiles, got %v", err)
	}
}

func TestDiscoverFindsGoModFiles(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "go.mod", "module example.com/radar\n")
	writeTestFile(t, root, "go.sum", "")
	writeTestFile(t, root, "go.work", "go 1.24\n")
	writeTestFile(t, root, "services/api/go.mod", "module example.com/radar/api\n")
	writeTestFile(t, root, "services/api/go.sum", "")

	discovery, err := Discover(DiscoverOptions{Root: root})

	if err != nil {
		t.Fatalf("expected discovery to succeed, got %v", err)
	}

	got := pathsByEcosystem(discovery.Files)
	want := map[string]string{
		"go.mod":              "golang",
		"services/api/go.mod": "golang",
	}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("discovered files = %#v, want %#v", got, want)
	}
}

func TestDiscoverSkipsGoModFilesUnderTestdata(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "go.mod", "module example.com/radar\n")
	writeTestFile(t, root, "testdata/go.mod", "module example.com/fixture\n")
	writeTestFile(t, root, "internal/parser/testdata/go.mod", "module example.com/fixture\n")
	writeTestFile(t, root, "internal/parser/testdata/module/go.mod", "module example.com/fixture\n")
	writeTestFile(t, root, "vendor/github.com/acme/lib/go.mod", "module github.com/acme/lib\n")
	writeTestFile(t, root, "testdata/package.json", "{}")
	writeTestFile(t, root, "mytestdata/go.mod", "module example.com/radar/tools\n")

	discovery, err := Discover(DiscoverOptions{Root: root})

	if err != nil {
		t.Fatalf("expected discovery to succeed, got %v", err)
	}

	got := paths(discovery.Files)
	want := []string{"go.mod", "mytestdata/go.mod", "testdata/package.json"}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("discovered paths = %#v, want %#v", got, want)
	}
}

func TestDiscoverAcceptsARepositoryWithOnlyGoMod(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "go.mod", "module example.com/radar\n")

	discovery, err := Discover(DiscoverOptions{Root: root})

	if err != nil {
		t.Fatalf("expected discovery to succeed, got %v", err)
	}

	got := pathsByEcosystem(discovery.Files)
	want := map[string]string{"go.mod": "golang"}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("discovered files = %#v, want %#v", got, want)
	}
}

func TestDiscoverFindsNuGetFiles(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "Directory.Packages.props", "<Project />\n")
	writeTestFile(t, root, "src/Api/Api.csproj", "<Project />\n")
	writeTestFile(t, root, "src/Api/packages.lock.json", "{}")
	writeTestFile(t, root, "src/Lib/Lib.fsproj", "<Project />\n")
	writeTestFile(t, root, "src/Legacy/Legacy.vbproj", "<Project />\n")
	writeTestFile(t, root, "src/Legacy/packages.config", "<packages />\n")
	writeTestFile(t, root, "src/Shared/Shared.CSPROJ", "<Project />\n")
	writeTestFile(t, root, "src/Shared/packages.Shared.lock.json", "{}")
	writeTestFile(t, root, "src/Shared/packages.Shared.config", "<packages />\n")

	discovery, err := Discover(DiscoverOptions{Root: root})

	if err != nil {
		t.Fatalf("expected discovery to succeed, got %v", err)
	}

	got := pathsByEcosystem(discovery.Files)
	want := map[string]string{
		"Directory.Packages.props":             "nuget",
		"src/Api/Api.csproj":                   "nuget",
		"src/Api/packages.lock.json":           "nuget",
		"src/Legacy/Legacy.vbproj":             "nuget",
		"src/Legacy/packages.config":           "nuget",
		"src/Lib/Lib.fsproj":                   "nuget",
		"src/Shared/Shared.CSPROJ":             "nuget",
		"src/Shared/packages.Shared.config":    "nuget",
		"src/Shared/packages.Shared.lock.json": "nuget",
	}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("discovered files = %#v, want %#v", got, want)
	}
}

func TestDiscoverSkipsOtherDotNetFiles(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "src/Api/Api.csproj", "<Project />\n")
	writeTestFile(t, root, "src/Api/obj/project.assets.json", "{}")
	writeTestFile(t, root, "Directory.Build.props", "<Project />\n")
	writeTestFile(t, root, "Directory.Build.targets", "<Project />\n")
	writeTestFile(t, root, "global.json", "{}")
	writeTestFile(t, root, "nuget.config", "<configuration />\n")
	writeTestFile(t, root, "App.sln", "\n")
	writeTestFile(t, root, "packages.json", "{}")

	discovery, err := Discover(DiscoverOptions{Root: root})

	if err != nil {
		t.Fatalf("expected discovery to succeed, got %v", err)
	}

	got := paths(discovery.Files)
	want := []string{"src/Api/Api.csproj"}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("discovered paths = %#v, want %#v", got, want)
	}
}

func TestDiscoverSkipsNuGetFilesUnderBuildAndPackagesDirectories(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "src/Api/Api.csproj", "<Project />\n")
	writeTestFile(t, root, "src/Api/bin/Debug/net8.0/Api.csproj", "<Project />\n")
	writeTestFile(t, root, "src/Api/obj/packages.lock.json", "{}")
	writeTestFile(t, root, "packages/Newtonsoft.Json.13.0.3/packages.config", "<packages />\n")
	writeTestFile(t, root, "packages/Tool/Tool.csproj", "<Project />\n")
	writeTestFile(t, root, "packages/web/package.json", "{}")
	writeTestFile(t, root, "bin/composer.json", "{}")

	discovery, err := Discover(DiscoverOptions{Root: root})

	if err != nil {
		t.Fatalf("expected discovery to succeed, got %v", err)
	}

	got := pathsByEcosystem(discovery.Files)
	want := map[string]string{
		"bin/composer.json":         "composer",
		"packages/web/package.json": "npm",
		"src/Api/Api.csproj":        "nuget",
	}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("discovered files = %#v, want %#v", got, want)
	}
}

func TestDiscoverSkipsNuGetFilesWhenScanningInsidePackages(t *testing.T) {
	repositoryRoot := t.TempDir()
	writeTestFile(t, repositoryRoot, "packages/Tool/Tool.csproj", "<Project />\n")
	writeTestFile(t, repositoryRoot, "packages/Tool/package.json", "{}")

	discovery, err := Discover(DiscoverOptions{
		Root:           filepath.Join(repositoryRoot, "packages", "Tool"),
		RepositoryRoot: repositoryRoot,
	})

	if err != nil {
		t.Fatalf("expected discovery to succeed, got %v", err)
	}

	got := pathsByEcosystem(discovery.Files)
	want := map[string]string{"package.json": "npm"}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("discovered files = %#v, want %#v", got, want)
	}
}

func TestDiscoverWarnsAboutNuGetFilesWhosePathCannotBeUploaded(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file names cannot contain a backslash on Windows")
	}

	root := t.TempDir()
	writeTestFile(t, root, "src/Api/Api.csproj", "<Project />\n")
	writeTestFile(t, root, "src/Api/Api\\Old.csproj", "<Project />\n")

	discovery, err := Discover(DiscoverOptions{Root: root})

	if err != nil {
		t.Fatalf("expected discovery to succeed, got %v", err)
	}

	got := paths(discovery.Files)
	want := []string{"src/Api/Api.csproj"}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("discovered paths = %#v, want %#v", got, want)
	}

	if len(discovery.Warnings) != 1 || !strings.Contains(discovery.Warnings[0], "the path cannot be uploaded") {
		t.Fatalf("warnings = %#v, want one about the path that cannot be uploaded", discovery.Warnings)
	}
}

func TestDiscoverAcceptsARepositoryWithOnlyDotNetFiles(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "App.csproj", "<Project />\n")

	discovery, err := Discover(DiscoverOptions{Root: root})

	if err != nil {
		t.Fatalf("expected discovery to succeed, got %v", err)
	}

	got := pathsByEcosystem(discovery.Files)
	want := map[string]string{"App.csproj": "nuget"}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("discovered files = %#v, want %#v", got, want)
	}
}

func pathsByEcosystem(files []File) map[string]string {
	result := make(map[string]string, len(files))

	for _, file := range files {
		result[file.Path] = file.Ecosystem
	}

	return result
}

func paths(files []File) []string {
	result := make([]string, 0, len(files))

	for _, file := range files {
		result = append(result, file.Path)
	}

	return result
}

func skippedDirectory(directories []SkippedDirectory, path string, reason string) bool {
	for _, directory := range directories {
		if directory.Path == path && directory.Reason == reason {
			return true
		}
	}

	return false
}

func writeTestFile(t *testing.T, root string, relativePath string, contents string) {
	t.Helper()

	fullPath := filepath.Join(root, filepath.FromSlash(relativePath))

	if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err != nil {
		t.Fatalf("create parent directories for %s: %v", relativePath, err)
	}

	if err := os.WriteFile(fullPath, []byte(contents), 0o644); err != nil {
		t.Fatalf("write %s: %v", relativePath, err)
	}
}
