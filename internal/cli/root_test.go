package cli

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/stackradar/stackradar-cli/internal/upload"
)

var errWriteFailed = errors.New("write failed")

type failingWriter struct{}

func (failingWriter) Write(bytes []byte) (int, error) {
	return 0, errWriteFailed
}

func executeForTest(t *testing.T, args ...string) (string, string, error) {
	t.Helper()

	var stdout bytes.Buffer
	var stderr bytes.Buffer

	command := NewRootCommand(Streams{
		Out: &stdout,
		Err: &stderr,
	})
	command.SetArgs(args)

	err := command.Execute()

	return stdout.String(), stderr.String(), err
}

func TestRootCommandShowsHelp(t *testing.T) {
	stdout, stderr, err := executeForTest(t, "--help")

	if err != nil {
		t.Fatalf("expected help command to succeed, got %v", err)
	}

	if stderr != "" {
		t.Fatalf("expected no stderr, got %q", stderr)
	}

	for _, expected := range []string{"StackRadar dependency evidence uploader", "bundle", "upload", "version"} {
		if !strings.Contains(stdout, expected) {
			t.Fatalf("expected help output to contain %q, got %q", expected, stdout)
		}
	}
}

func TestVersionCommandPrintsBuildMetadata(t *testing.T) {
	stdout, stderr, err := executeForTest(t, "version")

	if err != nil {
		t.Fatalf("expected version command to succeed, got %v", err)
	}

	if stderr != "" {
		t.Fatalf("expected no stderr, got %q", stderr)
	}

	if !strings.Contains(stdout, "stackradar dev") {
		t.Fatalf("expected version output to include dev version, got %q", stdout)
	}
}

func TestVersionCommandReturnsWriteErrors(t *testing.T) {
	command := NewRootCommand(Streams{
		Out: failingWriter{},
		Err: &bytes.Buffer{},
	})
	command.SetArgs([]string{"version"})

	err := command.Execute()

	if !errors.Is(err, errWriteFailed) {
		t.Fatalf("expected write error, got %v", err)
	}
}

func TestUploadCommandExposesPlannedFlags(t *testing.T) {
	stdout, stderr, err := executeForTest(t, "upload", "--help")

	if err != nil {
		t.Fatalf("expected upload help command to succeed, got %v", err)
	}

	if stderr != "" {
		t.Fatalf("expected no stderr, got %q", stderr)
	}

	for _, expected := range []string{"<bundle.zip>", "--always-send", "--api-url", "--context-file", "--dry-run", "--token", "--verbose"} {
		if !strings.Contains(stdout, expected) {
			t.Fatalf("expected upload help output to contain %q, got %q", expected, stdout)
		}
	}

	for _, unexpected := range []string{"--path", "--exclude"} {
		if strings.Contains(stdout, unexpected) {
			t.Fatalf("expected upload help output not to contain %q, got %q", unexpected, stdout)
		}
	}
}

func TestBundleCommandExposesPlannedFlags(t *testing.T) {
	stdout, stderr, err := executeForTest(t, "bundle", "--help")

	if err != nil {
		t.Fatalf("expected bundle help command to succeed, got %v", err)
	}

	if stderr != "" {
		t.Fatalf("expected no stderr, got %q", stderr)
	}

	for _, expected := range []string{"--path", "--repository-root", "--exclude", "--output", "--allow-empty"} {
		if !strings.Contains(stdout, expected) {
			t.Fatalf("expected bundle help output to contain %q, got %q", expected, stdout)
		}
	}

	if !strings.Contains(stdout, defaultBundleOutputPath) {
		t.Fatalf("expected bundle help output to contain default output path %q, got %q", defaultBundleOutputPath, stdout)
	}
}

func TestUploadCommandRequiresToken(t *testing.T) {
	t.Setenv(uploadTokenEnv, "")

	bundlePath := filepath.Join(t.TempDir(), "stackradar-upload.zip")
	writeCLIFile(t, filepath.Dir(bundlePath), filepath.Base(bundlePath), "not a real zip")

	stdout, stderr, err := executeForTest(t, "upload", bundlePath)

	if err == nil {
		t.Fatal("expected upload command to require a token")
	}

	if stdout != "" {
		t.Fatalf("expected no stdout, got %q", stdout)
	}

	if !strings.Contains(stderr, "upload token is required") {
		t.Fatalf("expected stderr to contain missing token message, got %q", stderr)
	}
}

func TestUploadCommandUploadsBundleWithTokenFlag(t *testing.T) {
	bundlePath := filepath.Join(t.TempDir(), "stackradar-upload.zip")
	writeUploadBundleForCLITest(t, bundlePath)
	server, _ := newUploadCommandTestServer(t, "flag-token", "https://stackradar.com/organizations/acme/projects/web")

	stdout, stderr, err := executeForTest(t, "upload", bundlePath, "--token", "flag-token", "--api-url", server.URL)

	if err != nil {
		t.Fatalf("expected upload command to succeed, got %v", err)
	}

	if stderr != "" {
		t.Fatalf("expected no stderr, got %q", stderr)
	}

	want := "Bundle uploaded:\n" +
		"  upload_id: run-123\n" +
		"  artifact_id: artifact-456\n" +
		"  status: processing\n" +
		"  url: https://stackradar.com/organizations/acme/projects/web\n"
	if stdout != want {
		t.Fatalf("stdout = %q, want %q", stdout, want)
	}

	if strings.Contains(stdout, "flag-token") || strings.Contains(stderr, "flag-token") {
		t.Fatalf("expected output not to contain the token, got stdout %q stderr %q", stdout, stderr)
	}
}

func TestUploadCommandUploadsBundleWithTokenEnvironmentVariable(t *testing.T) {
	t.Setenv(uploadTokenEnv, "env-token")

	bundlePath := filepath.Join(t.TempDir(), "stackradar-upload.zip")
	writeUploadBundleForCLITest(t, bundlePath)
	server, _ := newUploadCommandTestServer(t, "env-token", "")

	stdout, stderr, err := executeForTest(t, "upload", bundlePath, "--api-url", server.URL)

	if err != nil {
		t.Fatalf("expected upload command to succeed, got %v", err)
	}

	if stderr != "" {
		t.Fatalf("expected no stderr, got %q", stderr)
	}

	if !strings.Contains(stdout, "status: processing") {
		t.Fatalf("expected stdout to contain upload status, got %q", stdout)
	}

	if strings.Contains(stdout, "url:") {
		t.Fatalf("expected no url line when the server sends none, got %q", stdout)
	}

	if strings.Contains(stdout, "env-token") || strings.Contains(stderr, "env-token") {
		t.Fatalf("expected output not to contain the token, got stdout %q stderr %q", stdout, stderr)
	}
}

func TestUploadCommandOmitsAURLWithControlCharacters(t *testing.T) {
	bundlePath := filepath.Join(t.TempDir(), "stackradar-upload.zip")
	writeUploadBundleForCLITest(t, bundlePath)
	server, _ := newUploadCommandTestServer(t, "flag-token", "https://stackradar.com/x\n  upload_id: forged")

	stdout, stderr, err := executeForTest(t, "upload", bundlePath, "--token", "flag-token", "--api-url", server.URL)

	if err != nil {
		t.Fatalf("expected upload command to succeed, got %v (stderr %q)", err, stderr)
	}

	want := "Bundle uploaded:\n" +
		"  upload_id: run-123\n" +
		"  artifact_id: artifact-456\n" +
		"  status: processing\n"
	if stdout != want {
		t.Fatalf("stdout = %q, want %q", stdout, want)
	}
}

func TestUploadCommandSendsIntegrationFromEnvironment(t *testing.T) {
	long := strings.Repeat("é", 250)

	for _, tc := range []struct {
		name  string
		value string
		want  any
	}{
		{name: "trimmed", value: "  stackradar-action@v1\n", want: "stackradar-action@v1"},
		{name: "truncated", value: long, want: long[:len("é")*200]},
		{name: "blank", value: "   ", want: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(integrationEnv, tc.value)

			bundlePath := filepath.Join(t.TempDir(), "stackradar-upload.zip")
			writeUploadBundleForCLITest(t, bundlePath)
			server, client := newUploadCommandTestServer(t, "flag-token", "")

			if _, stderr, err := executeForTest(t, "upload", bundlePath, "--token", "flag-token", "--api-url", server.URL); err != nil {
				t.Fatalf("expected upload command to succeed, got %v (stderr %q)", err, stderr)
			}

			got, ok := client()["integration"]
			if tc.want == nil {
				if ok {
					t.Fatalf("client integration = %#v, want it omitted", got)
				}
				return
			}
			if got != tc.want {
				t.Fatalf("client integration = %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestUploadCommandRequiresBundleArgument(t *testing.T) {
	stdout, stderr, err := executeForTest(t, "upload", "--token", "flag-token")

	if err == nil {
		t.Fatal("expected upload command to require a bundle path")
	}

	if stdout != "" {
		t.Fatalf("expected no stdout, got %q", stdout)
	}

	if !strings.Contains(stderr, "accepts 1 arg") {
		t.Fatalf("expected stderr to contain argument count error, got %q", stderr)
	}
}

func TestUploadCommandDryRunDoesNotRequireToken(t *testing.T) {
	t.Setenv(uploadTokenEnv, "")

	bundlePath := filepath.Join(t.TempDir(), "stackradar-upload.zip")
	writeUploadBundleForCLITest(t, bundlePath)
	metadata, err := upload.InspectBundle(bundlePath)
	if err != nil {
		t.Fatalf("inspect bundle: %v", err)
	}

	stdout, stderr, err := executeForTest(t, "upload", bundlePath, "--dry-run", "--api-url", "https://stackradar.test")

	if err != nil {
		t.Fatalf("expected upload dry run command to succeed, got %v", err)
	}

	if stderr != "" {
		t.Fatalf("expected no stderr, got %q", stderr)
	}

	for _, expected := range []string{
		"Upload dry run:",
		"bundle: " + bundlePath,
		"format: zip",
		"content_type: application/zip",
		"size: " + formatBytes(metadata.SizeBytes),
		"sha256:",
		"api_url: https://stackradar.test",
		"status: dry-run",
	} {
		if !strings.Contains(stdout, expected) {
			t.Fatalf("expected stdout to contain %q, got %q", expected, stdout)
		}
	}

	if strings.Contains(stdout, "token") || strings.Contains(stderr, "token") {
		t.Fatalf("expected dry-run output not to mention a token, got stdout %q stderr %q", stdout, stderr)
	}
}

func TestBundleCommandWritesBundleAndPrintsSummary(t *testing.T) {
	root := t.TempDir()
	writeCLIFile(t, root, "package-lock.json", "{\"lockfileVersion\":3}\n")
	writeCLIFile(t, root, "backend/composer.lock", "{\"packages\":[]}\n")
	writeCLIFile(t, root, "node_modules/package-lock.json", "{}\n")
	outputPath := filepath.Join(t.TempDir(), "stackradar-upload.zip")

	stdout, stderr, err := executeForTest(t, "bundle", "--path", root, "--output", outputPath)

	if err != nil {
		t.Fatalf("expected bundle command to succeed, got %v", err)
	}

	if stderr != "" {
		t.Fatalf("expected no stderr, got %q", stderr)
	}

	for _, expected := range []string{
		"Discovered dependency files:",
		"backend/composer.lock (composer",
		"package-lock.json (npm",
		"Skipped directories:",
		"node_modules (ignored directory)",
		"Bundle:",
		"output: " + outputPath,
		"files: 2",
		"sha256:",
		"bundle written.",
	} {
		if !strings.Contains(stdout, expected) {
			t.Fatalf("expected bundle output to contain %q, got %q", expected, stdout)
		}
	}

	got := readZipFileEntries(t, outputPath)
	for path, contents := range map[string]string{
		"backend/composer.lock": "{\"packages\":[]}\n",
		"package-lock.json":     "{\"lockfileVersion\":3}\n",
	} {
		if got[path] != contents {
			t.Fatalf("bundle entry %s = %q, want %q", path, got[path], contents)
		}
	}
	if _, ok := got[upload.BundleManifestPath]; !ok {
		t.Fatalf("expected bundle manifest entry, got %#v", got)
	}
}

func TestBundleCommandHonorsGitignore(t *testing.T) {
	root := t.TempDir()
	writeCLIFile(t, root, ".gitignore", "/tmp/\n")
	writeCLIFile(t, root, "package-lock.json", "{\"lockfileVersion\":3}\n")
	writeCLIFile(t, root, "tmp/pptx/package-lock.json", "{\"lockfileVersion\":3}\n")
	outputPath := filepath.Join(t.TempDir(), "stackradar-upload.zip")

	stdout, stderr, err := executeForTest(t, "bundle", "--path", root, "--output", outputPath)

	if err != nil {
		t.Fatalf("expected bundle command to succeed, got %v", err)
	}

	if stderr != "" {
		t.Fatalf("expected no stderr, got %q", stderr)
	}

	if strings.Contains(stdout, "tmp/pptx/package-lock.json") {
		t.Fatalf("expected gitignored tmp file to be omitted, got %q", stdout)
	}

	if !strings.Contains(stdout, "tmp (gitignored)") {
		t.Fatalf("expected dry-run output to report gitignored tmp directory, got %q", stdout)
	}

	if !strings.Contains(stdout, "files: 1") {
		t.Fatalf("expected bundle summary to include one file, got %q", stdout)
	}
}

func TestBundleCommandDefaultsOutputPathToWorkingDirectory(t *testing.T) {
	root := t.TempDir()
	writeCLIFile(t, root, "package-lock.json", "{\"lockfileVersion\":3}\n")
	workingDirectory := t.TempDir()
	chdirForTest(t, workingDirectory)

	stdout, stderr, err := executeForTest(t, "bundle", "--path", root)

	if err != nil {
		t.Fatalf("expected bundle command to succeed, got %v", err)
	}

	if stderr != "" {
		t.Fatalf("expected no stderr, got %q", stderr)
	}

	outputPath := filepath.Join(workingDirectory, defaultBundleOutputPath)
	if _, err := os.Stat(outputPath); err != nil {
		t.Fatalf("expected default bundle output at %s, got %v", outputPath, err)
	}

	if !strings.Contains(stdout, "output: "+defaultBundleOutputPath) {
		t.Fatalf("expected stdout to mention default output path, got %q", stdout)
	}
}

func TestBundleCommandReturnsErrorWhenNoDependencyFilesAreFound(t *testing.T) {
	root := t.TempDir()
	writeCLIFile(t, root, "README.md", "# ignored\n")
	outputPath := filepath.Join(t.TempDir(), "stackradar-upload.zip")

	stdout, stderr, err := executeForTest(t, "bundle", "--path", root, "--output", outputPath)

	if err == nil {
		t.Fatal("expected bundle command with no dependency files to fail")
	}

	if stdout != "" {
		t.Fatalf("expected no stdout, got %q", stdout)
	}

	if !strings.Contains(stderr, "no supported dependency files or GitHub Actions workflows found") {
		t.Fatalf("expected stderr to contain no dependency files message, got %q", stderr)
	}
}

func TestBundleCommandBundlesGoModFiles(t *testing.T) {
	root := t.TempDir()
	writeCLIFile(t, root, "go.mod", "module example.com/radar\n\ngo 1.24\n")
	writeCLIFile(t, root, "go.sum", "")
	writeCLIFile(t, root, "tools/go.mod", "module example.com/radar/tools\n")
	writeCLIFile(t, root, "internal/parser/testdata/go.mod", "module example.com/fixture\n")
	outputPath := filepath.Join(t.TempDir(), "stackradar-upload.zip")

	stdout, stderr, err := executeForTest(t, "bundle", "--path", root, "--output", outputPath)

	if err != nil {
		t.Fatalf("expected bundle command to succeed, got %v", err)
	}

	if stderr != "" {
		t.Fatalf("expected no stderr, got %q", stderr)
	}

	for _, expected := range []string{"go.mod (golang", "tools/go.mod (golang", "files: 2"} {
		if !strings.Contains(stdout, expected) {
			t.Fatalf("expected bundle output to contain %q, got %q", expected, stdout)
		}
	}

	got := readZipFileEntries(t, outputPath)
	want := map[string]string{
		"go.mod":       "module example.com/radar\n\ngo 1.24\n",
		"tools/go.mod": "module example.com/radar/tools\n",
	}

	for path, contents := range want {
		if got[path] != contents {
			t.Fatalf("bundle entry %s = %q, want %q", path, got[path], contents)
		}
	}

	if len(got) != len(want)+1 {
		t.Fatalf("bundle entries = %#v, want the go.mod files and the manifest", got)
	}

	var manifest upload.BundleManifest
	if err := json.Unmarshal([]byte(got[upload.BundleManifestPath]), &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}

	manifestFiles := make(map[string]string, len(manifest.Files))
	for _, file := range manifest.Files {
		manifestFiles[file.Path] = file.Ecosystem
	}

	wantManifestFiles := map[string]string{"go.mod": "golang", "tools/go.mod": "golang"}
	if len(manifest.Files) != len(wantManifestFiles) || !reflect.DeepEqual(manifestFiles, wantManifestFiles) {
		t.Fatalf("manifest files = %#v, want %#v", manifest.Files, wantManifestFiles)
	}
}

func TestBundleCommandSkipsGoModFilesWhenScanningInsideTestdata(t *testing.T) {
	repositoryRoot := t.TempDir()
	writeCLIFile(t, repositoryRoot, "internal/parser/testdata/go.mod", "module example.com/fixture\n")
	writeCLIFile(t, repositoryRoot, "internal/parser/testdata/package.json", "{}\n")
	scanPath := filepath.Join(repositoryRoot, "internal", "parser", "testdata")
	outputPath := filepath.Join(t.TempDir(), "stackradar-upload.zip")

	stdout, _, err := executeForTest(t, "bundle", "--path", scanPath, "--repository-root", repositoryRoot, "--output", outputPath)

	if err != nil {
		t.Fatalf("expected bundle command to succeed, got %v", err)
	}

	if strings.Contains(stdout, "go.mod") {
		t.Fatalf("expected go.mod under testdata to be skipped, got %q", stdout)
	}

	got := readZipFileEntries(t, outputPath)
	if _, ok := got["internal/parser/testdata/package.json"]; !ok {
		t.Fatalf("expected package.json under testdata to be bundled, got %#v", got)
	}
}

func TestBundleCommandBundlesNuGetFiles(t *testing.T) {
	root := t.TempDir()
	writeCLIFile(t, root, "Directory.Packages.props", "<Project />\n")
	writeCLIFile(t, root, "src/Api/Api.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\" />\n")
	writeCLIFile(t, root, "src/Api/packages.lock.json", "{\"version\": 1}\n")
	writeCLIFile(t, root, "src/Api/obj/project.assets.json", "{}\n")
	writeCLIFile(t, root, "src/Legacy/packages.config", "<packages />\n")
	writeCLIFile(t, root, "packages/web/package.json", "{}\n")
	writeCLIFile(t, root, "packages/Tool/Tool.csproj", "<Project />\n")
	writeCLIFile(t, root, "Directory.Build.props", "<Project />\n")
	writeCLIFile(t, root, "global.json", "{}\n")
	outputPath := filepath.Join(t.TempDir(), "stackradar-upload.zip")

	stdout, stderr, err := executeForTest(t, "bundle", "--path", root, "--output", outputPath)

	if err != nil {
		t.Fatalf("expected bundle command to succeed, got %v", err)
	}

	if stderr != "" {
		t.Fatalf("expected no stderr, got %q", stderr)
	}

	for _, expected := range []string{
		"Directory.Packages.props (nuget",
		"src/Api/Api.csproj (nuget",
		"src/Api/packages.lock.json (nuget",
		"src/Legacy/packages.config (nuget",
		"packages/web/package.json (npm",
		"files: 5",
	} {
		if !strings.Contains(stdout, expected) {
			t.Fatalf("expected bundle output to contain %q, got %q", expected, stdout)
		}
	}

	got := readZipFileEntries(t, outputPath)
	want := map[string]string{
		"Directory.Packages.props":   "<Project />\n",
		"packages/web/package.json":  "{}\n",
		"src/Api/Api.csproj":         "<Project Sdk=\"Microsoft.NET.Sdk\" />\n",
		"src/Api/packages.lock.json": "{\"version\": 1}\n",
		"src/Legacy/packages.config": "<packages />\n",
	}

	for path, contents := range want {
		if got[path] != contents {
			t.Fatalf("bundle entry %s = %q, want %q", path, got[path], contents)
		}
	}

	if len(got) != len(want)+1 {
		t.Fatalf("bundle entries = %#v, want the dependency files and the manifest", got)
	}

	var manifest upload.BundleManifest
	if err := json.Unmarshal([]byte(got[upload.BundleManifestPath]), &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}

	manifestFiles := make(map[string]string, len(manifest.Files))
	for _, file := range manifest.Files {
		manifestFiles[file.Path] = file.Ecosystem
	}

	wantManifestFiles := map[string]string{
		"Directory.Packages.props":   "nuget",
		"packages/web/package.json":  "npm",
		"src/Api/Api.csproj":         "nuget",
		"src/Api/packages.lock.json": "nuget",
		"src/Legacy/packages.config": "nuget",
	}
	if len(manifest.Files) != len(wantManifestFiles) || !reflect.DeepEqual(manifestFiles, wantManifestFiles) {
		t.Fatalf("manifest files = %#v, want %#v", manifest.Files, wantManifestFiles)
	}
}

func TestBundleCommandSkipsNuGetFilesWhenScanningInsidePackages(t *testing.T) {
	repositoryRoot := t.TempDir()
	writeCLIFile(t, repositoryRoot, "packages/Tool/Tool.csproj", "<Project />\n")
	writeCLIFile(t, repositoryRoot, "packages/Tool/package.json", "{}\n")
	scanPath := filepath.Join(repositoryRoot, "packages", "Tool")
	outputPath := filepath.Join(t.TempDir(), "stackradar-upload.zip")

	stdout, _, err := executeForTest(t, "bundle", "--path", scanPath, "--repository-root", repositoryRoot, "--output", outputPath)

	if err != nil {
		t.Fatalf("expected bundle command to succeed, got %v", err)
	}

	if strings.Contains(stdout, "Tool.csproj") {
		t.Fatalf("expected Tool.csproj under packages to be skipped, got %q", stdout)
	}

	got := readZipFileEntries(t, outputPath)
	if len(got) != 2 || got["packages/Tool/package.json"] != "{}\n" {
		t.Fatalf("bundle entries = %#v, want packages/Tool/package.json and the manifest", got)
	}

	var manifest upload.BundleManifest
	if err := json.Unmarshal([]byte(got[upload.BundleManifestPath]), &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}

	if len(manifest.Files) != 1 || manifest.Files[0].Path != "packages/Tool/package.json" || manifest.Files[0].Ecosystem != "npm" {
		t.Fatalf("manifest files = %#v, want only packages/Tool/package.json", manifest.Files)
	}
}

func TestBundleCommandWarnsAboutDirectoryPackagesPropsAboveThePath(t *testing.T) {
	const nestedProps = `<Project>
  <Import Project="$([MSBuild]::GetPathOfFileAbove(Directory.Packages.props, $(MSBuildThisFileDirectory)..))" />
</Project>
`

	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{
			name: "no Directory.Packages.props in the path",
			files: map[string]string{
				"Directory.Packages.props": "<Project />\n",
				"src/App/App.csproj":       "<Project />\n",
			},
			want: []string{"src/App/App.csproj"},
		},
		{
			name: "Directory.Packages.props in the path imports the one above",
			files: map[string]string{
				"Directory.Packages.props":     "<Project />\n",
				"src/Directory.Packages.props": nestedProps,
				"src/App/App.csproj":           "<Project />\n",
			},
			want: []string{"src/App/App.csproj", "src/Directory.Packages.props"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repositoryRoot := t.TempDir()
			for name, contents := range test.files {
				writeCLIFile(t, repositoryRoot, name, contents)
			}

			outputPath := filepath.Join(t.TempDir(), "stackradar-upload.zip")

			stdout, stderr, err := executeForTest(t, "bundle", "--path", filepath.Join(repositoryRoot, "src"), "--repository-root", repositoryRoot, "--output", outputPath)

			if err != nil {
				t.Fatalf("expected bundle command to succeed, got %v", err)
			}

			wantStderr := "warning: skipping Directory.Packages.props above --path: \"Directory.Packages.props\" sets the package versions of the .NET projects in this scan; scan from the repository root to include it\n"
			if stderr != wantStderr {
				t.Fatalf("stderr = %q, want %q", stderr, wantStderr)
			}

			if !strings.Contains(stdout, "bundle written.") {
				t.Fatalf("expected bundle to be written, got %q", stdout)
			}

			got := readZipFileEntries(t, outputPath)
			if len(got) != len(test.want)+1 {
				t.Fatalf("bundle entries = %#v, want %v and the manifest", got, test.want)
			}

			for _, name := range test.want {
				if _, ok := got[name]; !ok {
					t.Fatalf("bundle entries = %#v, want %v and the manifest", got, test.want)
				}
			}
		})
	}
}

func readZipFileEntries(t *testing.T, zipPath string) map[string]string {
	t.Helper()

	reader, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatalf("open zip file %s: %v", zipPath, err)
	}
	defer func() {
		if err := reader.Close(); err != nil {
			t.Fatalf("close zip file %s: %v", zipPath, err)
		}
	}()

	result := make(map[string]string, len(reader.File))

	for _, file := range reader.File {
		handle, err := file.Open()
		if err != nil {
			t.Fatalf("open zip entry %s: %v", file.Name, err)
		}

		contents, err := io.ReadAll(handle)
		if closeErr := handle.Close(); closeErr != nil {
			t.Fatalf("close zip entry %s: %v", file.Name, closeErr)
		}
		if err != nil {
			t.Fatalf("read zip entry %s: %v", file.Name, err)
		}

		result[file.Name] = string(contents)
	}

	return result
}

// newUploadCommandTestServer serves both upload steps. An empty storeURL leaves url out of the store response.
func newUploadCommandTestServer(t *testing.T, expectedToken string, storeURL string) (*httptest.Server, func() map[string]any) {
	t.Helper()

	var serverURL string
	var client map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/ingestions/evidence-uploads":
			if request.Method != http.MethodPost {
				t.Fatalf("initialize method = %s, want POST", request.Method)
			}
			if got := request.Header.Get("Authorization"); got != "Bearer "+expectedToken {
				t.Fatalf("authorization header = %q, want bearer token", got)
			}

			var payload map[string]any
			if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
				t.Fatalf("decode initialize payload: %v", err)
			}
			if _, ok := payload["bundle"].(map[string]any); !ok {
				t.Fatalf("expected initialize payload to include bundle metadata, got %#v", payload)
			}
			manifest, ok := payload["manifest"].(map[string]any)
			if !ok {
				t.Fatalf("expected initialize payload to include manifest summary, got %#v", payload)
			}
			if manifest["schema_version"] != float64(1) {
				t.Fatalf("manifest schema version = %#v, want 1", manifest["schema_version"])
			}
			if manifest["files_count"] != float64(1) {
				t.Fatalf("manifest files count = %#v, want 1", manifest["files_count"])
			}
			client, _ = payload["client"].(map[string]any)

			writer.Header().Set("Content-Type", "application/json")
			writer.WriteHeader(http.StatusCreated)
			if _, err := writer.Write([]byte(`{
				"upload_id": "run-123",
				"artifact_id": "artifact-456",
				"status": "upload_pending",
				"upload": {
					"method": "PUT",
					"url": "` + serverURL + `/signed-upload",
					"headers": [],
					"expires_at": "2026-07-06T12:00:00Z"
				}
			}`)); err != nil {
				t.Fatalf("write initialize response: %v", err)
			}

		case "/signed-upload":
			if request.Method != http.MethodPut {
				t.Fatalf("upload method = %s, want PUT", request.Method)
			}
			if got := request.Header.Get("Content-Type"); got != "application/zip" {
				t.Fatalf("content type = %q, want application/zip", got)
			}

			stored := map[string]string{
				"upload_id":   "run-123",
				"artifact_id": "artifact-456",
				"status":      "processing",
			}
			if storeURL != "" {
				stored["url"] = storeURL
			}

			writer.Header().Set("Content-Type", "application/json")
			writer.WriteHeader(http.StatusAccepted)
			if err := json.NewEncoder(writer).Encode(stored); err != nil {
				t.Fatalf("write upload response: %v", err)
			}

		default:
			t.Fatalf("unexpected request path %s", request.URL.Path)
		}
	}))
	serverURL = server.URL

	t.Cleanup(server.Close)

	return server, func() map[string]any { return client }
}

func chdirForTest(t *testing.T, directory string) {
	t.Helper()

	previousDirectory, err := os.Getwd()
	if err != nil {
		t.Fatalf("get working directory: %v", err)
	}

	if err := os.Chdir(directory); err != nil {
		t.Fatalf("change working directory to %s: %v", directory, err)
	}

	t.Cleanup(func() {
		if err := os.Chdir(previousDirectory); err != nil {
			t.Fatalf("restore working directory to %s: %v", previousDirectory, err)
		}
	})
}

func writeCLIFile(t *testing.T, root string, relativePath string, contents string) {
	t.Helper()

	fullPath := filepath.Join(root, filepath.FromSlash(relativePath))

	if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err != nil {
		t.Fatalf("create parent directories for %s: %v", relativePath, err)
	}

	if err := os.WriteFile(fullPath, []byte(contents), 0o644); err != nil {
		t.Fatalf("write %s: %v", relativePath, err)
	}
}

func writeUploadBundleForCLITest(t *testing.T, path string) {
	t.Helper()

	root := t.TempDir()
	writeCLIFile(t, root, "package.json", "{}\n")

	bundle, err := upload.BuildBundle(root, []upload.File{{Path: "package.json", Ecosystem: "npm"}})
	if err != nil {
		t.Fatalf("build upload bundle: %v", err)
	}

	if err := os.WriteFile(path, bundle.Bytes, 0o644); err != nil {
		t.Fatalf("write upload bundle: %v", err)
	}
}

func TestBundleCommandListsGitHubActionsReferencesWithoutBundlingWorkflows(t *testing.T) {
	root := t.TempDir()
	writeCLIFile(t, root, ".github/workflows/ci.yml", "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/setup-go@v5\n")
	writeCLIFile(t, root, ".github/workflows/broken.yaml", "jobs: [\n")
	writeCLIFile(t, root, "tools/setup/action.yml", "runs:\n  using: composite\n  steps:\n    - uses: actions/cache@v4\n")
	outputPath := filepath.Join(t.TempDir(), "stackradar-upload.zip")

	stdout, stderr, err := executeForTest(t, "bundle", "--path", root, "--output", outputPath)

	if err != nil {
		t.Fatalf("expected bundle with only workflows to succeed, got %v", err)
	}

	if !strings.Contains(stderr, "warning: .github/workflows/broken.yaml: invalid YAML") {
		t.Fatalf("expected a warning for the broken workflow, got %q", stderr)
	}

	for _, expected := range []string{
		"GitHub Actions files (references only, not bundled):",
		"  - .github/workflows/broken.yaml (parse error)",
		"  - .github/workflows/ci.yml (2 references)",
		"  - tools/setup/action.yml (1 reference)",
		"files: 0",
	} {
		if !strings.Contains(stdout, expected) {
			t.Fatalf("expected bundle output to contain %q, got %q", expected, stdout)
		}
	}

	entries := readZipFileEntries(t, outputPath)
	if len(entries) != 1 {
		t.Fatalf("bundle entries = %#v, want only the manifest", entries)
	}

	var manifest struct {
		SchemaVersion int                                      `json:"schema_version"`
		Files         []json.RawMessage                        `json:"files"`
		GitHubActions []upload.BundleManifestGitHubActionsFile `json:"github_actions"`
	}
	if err := json.Unmarshal([]byte(entries[upload.BundleManifestPath]), &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if manifest.SchemaVersion != 2 || manifest.Files == nil || len(manifest.Files) != 0 || len(manifest.GitHubActions) != 3 {
		t.Fatalf("manifest = %s, want schema 2, files [] and three GitHub Actions entries", entries[upload.BundleManifestPath])
	}
	if got := manifest.GitHubActions[1]; got.Path != ".github/workflows/ci.yml" || strings.Join(got.Uses, ",") != "actions/checkout@v4,actions/setup-go@v5" {
		t.Fatalf("ci.yml entry = %#v", got)
	}
}

func TestBundleCommandSkipsGitHubActionsBelowTheRepositoryRoot(t *testing.T) {
	repositoryRoot := t.TempDir()
	writeCLIFile(t, repositoryRoot, ".github/workflows/ci.yml", "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n")
	writeCLIFile(t, repositoryRoot, "packages/web/package-lock.json", "{\"lockfileVersion\":3}\n")
	writeCLIFile(t, repositoryRoot, "packages/web/.github/workflows/ci.yml", "jobs: {}\n")
	writeCLIFile(t, repositoryRoot, "packages/web/action.yml", "runs: {}\n")
	outputPath := filepath.Join(t.TempDir(), "stackradar-upload.zip")

	stdout, stderr, err := executeForTest(t, "bundle",
		"--path", filepath.Join(repositoryRoot, "packages", "web"),
		"--repository-root", repositoryRoot,
		"--output", outputPath,
	)

	if err != nil {
		t.Fatalf("expected scoped bundle to succeed, got %v", err)
	}

	if stderr != "" {
		t.Fatalf("expected no stderr, got %q", stderr)
	}

	if strings.Contains(stdout, "GitHub Actions") {
		t.Fatalf("expected no GitHub Actions section for a scoped scan, got %q", stdout)
	}

	manifest := readZipFileEntries(t, outputPath)[upload.BundleManifestPath]
	if !strings.Contains(manifest, `"schema_version":1`) || strings.Contains(manifest, "github_actions") {
		t.Fatalf("manifest = %s, want schema 1 without github_actions", manifest)
	}
}

func TestBundleCommandOptsOutOfGitHubActionsWithExclude(t *testing.T) {
	root := t.TempDir()
	writeCLIFile(t, root, "package.json", "{}\n")
	writeCLIFile(t, root, ".github/workflows/ci.yml", "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n")
	outputPath := filepath.Join(t.TempDir(), "stackradar-upload.zip")

	_, _, err := executeForTest(t, "bundle", "--path", root, "--exclude", ".github/**", "--output", outputPath)

	if err != nil {
		t.Fatalf("expected bundle to succeed, got %v", err)
	}

	manifest := readZipFileEntries(t, outputPath)[upload.BundleManifestPath]
	if !strings.Contains(manifest, `"github_actions":[]`) {
		t.Fatalf("manifest = %s, want an empty github_actions list", manifest)
	}
}
