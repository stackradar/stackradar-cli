package upload

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestExtractGitHubActionsUses(t *testing.T) {
	longValue := "owner/repo@" + strings.Repeat("a", MaxGitHubActionsUsesBytes)

	tests := []struct {
		name       string
		kind       GitHubActionsFileKind
		contents   string
		want       []string
		parseError bool
		warnings   int
	}{
		{
			name: "step and job-level uses in document order",
			kind: GitHubActionsWorkflow,
			contents: `on: push
jobs:
  call:
    uses: octo-org/shared/.github/workflows/build.yml@v2
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: make test
      - name: Setup
        uses: actions/setup-go@0123456789abcdef0123456789abcdef01234567
      - uses: actions/checkout@v4
`,
			want: []string{
				"octo-org/shared/.github/workflows/build.yml@v2",
				"actions/checkout@v4",
				"actions/setup-go@0123456789abcdef0123456789abcdef01234567",
				"actions/checkout@v4",
			},
		},
		{
			name: "quoted, flow-style and untrimmed values kept as written",
			kind: GitHubActionsWorkflow,
			contents: `jobs:
  build: {steps: [{uses: "actions/cache@v4"}, {uses: 'github/codeql-action/init@v3'}]}
  lint:
    steps:
      - uses: "  docker/setup-buildx-action@v3  "
`,
			want: []string{"actions/cache@v4", "github/codeql-action/init@v3", "  docker/setup-buildx-action@v3  "},
		},
		{
			name: "uses inside a run script is not counted",
			kind: GitHubActionsWorkflow,
			contents: `jobs:
  build:
    steps:
      - run: |
          echo "uses: evil/action@v1"
          uses: other/action@v1
      - uses: actions/checkout@v4
`,
			want: []string{"actions/checkout@v4"},
		},
		{
			name: "local, docker and expression values pass through raw",
			kind: GitHubActionsWorkflow,
			contents: `jobs:
  build:
    steps:
      - uses: ./.github/actions/setup
      - uses: docker://alpine:3.20
      - uses: ${{ matrix.action }}
`,
			want: []string{"./.github/actions/setup", "docker://alpine:3.20", "${{ matrix.action }}"},
		},
		{
			name: "aliases at steps, step and value",
			kind: GitHubActionsWorkflow,
			contents: `x-checkout: &checkout actions/checkout@v4
x-step: &step
  uses: actions/setup-node@v4
x-steps: &steps
  - uses: *checkout
  - *step
jobs:
  one:
    steps: *steps
  two:
    steps: *steps
`,
			want: []string{"actions/checkout@v4", "actions/setup-node@v4", "actions/checkout@v4", "actions/setup-node@v4"},
		},
		{
			name: "non-string uses values are skipped",
			kind: GitHubActionsWorkflow,
			contents: `jobs:
  build:
    steps:
      - uses: 42
      - uses: null
      - uses: [a, b]
      - uses: {owner: repo}
      - uses: actions/checkout@v4
`,
			want: []string{"actions/checkout@v4"},
		},
		{
			name: "workflow keys outside jobs are ignored",
			kind: GitHubActionsWorkflow,
			contents: `uses: top/level@v1
steps:
  - uses: top/steps@v1
jobs:
  build:
    runs-on: ubuntu-latest
`,
			want: []string{},
		},
		{
			name: "composite action runs.steps",
			kind: GitHubActionsAction,
			contents: `name: Setup
runs:
  using: composite
  steps:
    - uses: actions/setup-python@v5
    - run: echo hi
      shell: bash
    - uses: ./nested
`,
			want: []string{"actions/setup-python@v5", "./nested"},
		},
		{
			name: "action file ignores workflow keys",
			kind: GitHubActionsAction,
			contents: `jobs:
  build:
    steps:
      - uses: actions/checkout@v4
runs:
  using: node20
  main: index.js
`,
			want: []string{},
		},
		{
			name:     "empty file",
			kind:     GitHubActionsWorkflow,
			contents: "",
			want:     []string{},
		},
		{
			name:     "comments only",
			kind:     GitHubActionsAction,
			contents: "# nothing here\n",
			want:     []string{},
		},
		{
			name:       "broken YAML",
			kind:       GitHubActionsWorkflow,
			contents:   "jobs:\n  build:\n    steps: [\n      - uses: actions/checkout@v4\n",
			want:       []string{},
			parseError: true,
			warnings:   1,
		},
		{
			name: "value over the byte limit is dropped",
			kind: GitHubActionsWorkflow,
			contents: fmt.Sprintf(`jobs:
  build:
    steps:
      - uses: %s
      - uses: actions/checkout@v4
`, longValue),
			want:     []string{"actions/checkout@v4"},
			warnings: 1,
		},
		{
			name: "a value of exactly the byte limit is kept, one byte over is dropped",
			kind: GitHubActionsWorkflow,
			contents: fmt.Sprintf("jobs:\n  build:\n    steps:\n      - uses: \"%s\"\n      - uses: \"%s\"\n",
				"o/r@"+strings.Repeat("é", (MaxGitHubActionsUsesBytes-4)/2),
				"o/r@"+strings.Repeat("é", (MaxGitHubActionsUsesBytes-4)/2)+"x"),
			want:     []string{"o/r@" + strings.Repeat("é", (MaxGitHubActionsUsesBytes-4)/2)},
			warnings: 1,
		},
		{
			name: "repeated oversized aliases give one warning",
			kind: GitHubActionsWorkflow,
			contents: fmt.Sprintf("x: &long %s\njobs:\n  build:\n    steps:\n%s", longValue,
				strings.Repeat("      - uses: *long\n", 50)),
			want:     []string{},
			warnings: 1,
		},
		{
			name:       "malformed trailing document",
			kind:       GitHubActionsWorkflow,
			contents:   "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n---\njobs: [\n",
			want:       []string{},
			parseError: true,
			warnings:   1,
		},
		{
			name:     "valid trailing document is ignored",
			kind:     GitHubActionsWorkflow,
			contents: "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n---\njobs:\n  other:\n    uses: o/r/.github/workflows/x.yml@v1\n",
			want:     []string{"actions/checkout@v4"},
		},
		{
			name:       "more values than the per-file limit",
			kind:       GitHubActionsWorkflow,
			contents:   "jobs:\n  build:\n    steps:\n" + strings.Repeat("      - uses: actions/checkout@v4\n", MaxGitHubActionsUsesPerFile+1),
			want:       []string{},
			parseError: true,
			warnings:   1,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := extractGitHubActionsUses("file.yml", test.kind, []byte(test.contents))

			if got.Uses == nil {
				t.Fatal("uses is nil, want a non-nil slice")
			}
			if !reflect.DeepEqual(got.Uses, test.want) {
				t.Fatalf("uses = %#v, want %#v", got.Uses, test.want)
			}
			if got.ParseError != test.parseError {
				t.Fatalf("parse error = %v, want %v", got.ParseError, test.parseError)
			}
			if len(got.Warnings) != test.warnings {
				t.Fatalf("warnings = %#v, want %d", got.Warnings, test.warnings)
			}
		})
	}
}

func TestExtractGitHubActionsUsesStopsOnRepeatedAliases(t *testing.T) {
	var contents strings.Builder
	contents.WriteString("x-steps: &steps\n")
	for range 4000 {
		contents.WriteString("  - {}\n")
	}
	contents.WriteString("jobs:\n")
	for index := range 2000 {
		fmt.Fprintf(&contents, "  j%d: {steps: *steps}\n", index)
	}

	got := extractGitHubActionsUses("file.yml", GitHubActionsWorkflow, []byte(contents.String()))

	if !got.ParseError || len(got.Uses) != 0 || len(got.Warnings) != 1 || !strings.Contains(got.Warnings[0], "aliases") {
		t.Fatalf("got parse error %v, %d uses, warnings %#v; want a parse error for repeated aliases", got.ParseError, len(got.Uses), got.Warnings)
	}
}

func TestExtractGitHubActionsUsesAtThePerFileLimit(t *testing.T) {
	contents := "jobs:\n  build:\n    steps:\n" + strings.Repeat("      - uses: actions/checkout@v4\n", MaxGitHubActionsUsesPerFile)

	got := extractGitHubActionsUses("file.yml", GitHubActionsWorkflow, []byte(contents))

	if got.ParseError || len(got.Uses) != MaxGitHubActionsUsesPerFile {
		t.Fatalf("parse error = %v, uses = %d, want %d uses", got.ParseError, len(got.Uses), MaxGitHubActionsUsesPerFile)
	}
}

func TestExtractGitHubActionsFileMarksLargeFilesAsParseErrors(t *testing.T) {
	root := t.TempDir()
	contents := "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n" + "#" + strings.Repeat("x", MaxGitHubActionsFileBytes) + "\n"
	writeTestFile(t, root, ".github/workflows/big.yml", contents)

	got := extractGitHubActionsFile(root, GitHubActionsFile{Path: ".github/workflows/big.yml", Kind: GitHubActionsWorkflow})

	if !got.ParseError || len(got.Uses) != 0 || got.Uses == nil {
		t.Fatalf("got %#v, want parse error with empty uses", got)
	}
	if len(got.Warnings) != 1 || !strings.Contains(got.Warnings[0], "larger than") {
		t.Fatalf("warnings = %#v, want a size warning", got.Warnings)
	}
}

func TestExtractGitHubActionsFileMarksUnreadableFilesAsParseErrors(t *testing.T) {
	got := extractGitHubActionsFile(t.TempDir(), GitHubActionsFile{Path: "action.yml", Kind: GitHubActionsAction})

	if !got.ParseError || got.Uses == nil || len(got.Uses) != 0 || len(got.Warnings) != 1 {
		t.Fatalf("got %#v, want parse error with empty uses and one warning", got)
	}
}

func TestGitHubActionsFileKind(t *testing.T) {
	tests := map[string]GitHubActionsFileKind{
		".github/workflows/ci.yml":         GitHubActionsWorkflow,
		".github/workflows/release.yaml":   GitHubActionsWorkflow,
		".github/workflows/action.yml":     GitHubActionsWorkflow,
		"action.yml":                       GitHubActionsAction,
		"action.yaml":                      GitHubActionsAction,
		".github/actions/setup/action.yml": GitHubActionsAction,
		"pkg/.github/workflows/action.yml": GitHubActionsAction,
		".github/workflows/sub/x.yml":      "",
		".github/workflows/.yml":           "",
		".github/workflows/.yaml":          "",
		".github/workflows/ci.YML":         "",
		"Action.yml":                       "",
		".github/workflows/README.md":      "",
		"pkg/.github/workflows/ci.yml":     "",
		".github/dependabot.yml":           "",
		"my-action.yml":                    "",
		"action.yml.bak":                   "",
	}

	for relativePath, want := range tests {
		got, ok := gitHubActionsFileKind(relativePath)
		if got != want || ok != (want != "") {
			t.Errorf("gitHubActionsFileKind(%q) = %q, %v, want %q", relativePath, got, ok, want)
		}
	}
}

func TestIsUploadableManifestPath(t *testing.T) {
	tests := map[string]bool{
		".github/workflows/ci.yml": true,
		"tools/action.yml":         true,
		"":                         false,
		"/action.yml":              false,
		"C:/action.yml":            false,
		"a\\b/action.yml":          false,
		"a\x00/action.yml":         false,
		"a/../action.yml":          false,
		"a/./action.yml":           false,
		"a//action.yml":            false,
		strings.Repeat("a/", 2048) + "action.yml": false,
		strings.Repeat("a/", 2043) + "action.yml": true,
	}

	for relativePath, want := range tests {
		if got := isUploadableManifestPath(relativePath); got != want {
			t.Errorf("isUploadableManifestPath(%q) = %v, want %v", relativePath, got, want)
		}
	}
}

func TestDiscoverFindsGitHubActionsFiles(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, ".gitignore", "/generated/\n")
	writeTestFile(t, root, "package.json", "{}")
	writeTestFile(t, root, ".github/workflows/ci.yml", "jobs: {}\n")
	writeTestFile(t, root, ".github/workflows/release.yaml", "jobs: {}\n")
	writeTestFile(t, root, ".github/workflows/README.md", "# docs\n")
	writeTestFile(t, root, ".github/workflows/sub/nested.yml", "jobs: {}\n")
	writeTestFile(t, root, ".github/actions/setup/action.yml", "runs: {}\n")
	writeTestFile(t, root, "action.yaml", "runs: {}\n")
	writeTestFile(t, root, "pkg/.github/workflows/ci.yml", "jobs: {}\n")
	writeTestFile(t, root, "pkg/tool/action.yml", "runs: {}\n")
	writeTestFile(t, root, "tests/action.yml", "runs: {}\n")
	writeTestFile(t, root, "node_modules/thing/action.yml", "runs: {}\n")
	writeTestFile(t, root, "excluded/action.yml", "runs: {}\n")
	writeTestFile(t, root, "generated/action.yml", "runs: {}\n")
	writeTestFile(t, root, "real/action.yml", "runs: {}\n")

	if err := os.Symlink(filepath.Join(root, "real", "action.yml"), filepath.Join(root, ".github", "workflows", "linked.yml")); err != nil {
		t.Skipf("skipping symlink assertion: %v", err)
	}

	discovery, err := Discover(DiscoverOptions{Root: root, Excludes: []string{"excluded/**"}, GitHubActions: true})
	if err != nil {
		t.Fatalf("discover: %v", err)
	}

	got := map[string]GitHubActionsFileKind{}
	for _, file := range discovery.GitHubActionsFiles {
		got[file.Path] = file.Kind
	}

	want := map[string]GitHubActionsFileKind{
		".github/actions/setup/action.yml": GitHubActionsAction,
		".github/workflows/ci.yml":         GitHubActionsWorkflow,
		".github/workflows/release.yaml":   GitHubActionsWorkflow,
		"action.yaml":                      GitHubActionsAction,
		"pkg/tool/action.yml":              GitHubActionsAction,
		"real/action.yml":                  GitHubActionsAction,
	}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("GitHub Actions files = %#v, want %#v", got, want)
	}
	if !reflect.DeepEqual(paths(discovery.Files), []string{"package.json"}) {
		t.Fatalf("dependency files = %#v, want only package.json", paths(discovery.Files))
	}
}

func TestDiscoverNeverBundlesAWorkflowAsADependencyFile(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "package.json", "{}")
	writeTestFile(t, root, ".github/workflows/pnpm-lock.yaml", "lockfileVersion: '9'\n")

	discovery, err := Discover(DiscoverOptions{Root: root, GitHubActions: true})
	if err != nil {
		t.Fatalf("discover: %v", err)
	}

	if !reflect.DeepEqual(paths(discovery.Files), []string{"package.json"}) {
		t.Fatalf("dependency files = %#v, want only package.json", paths(discovery.Files))
	}
	if len(discovery.GitHubActionsFiles) != 1 || discovery.GitHubActionsFiles[0].Path != ".github/workflows/pnpm-lock.yaml" {
		t.Fatalf("GitHub Actions files = %#v", discovery.GitHubActionsFiles)
	}
}

func TestBuildBundleRefusesGitHubActionsFilesAsDependencyFiles(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "action.yml", "runs: {}\n")

	_, err := BuildBundleWithOptions(BuildBundleOptions{
		Root:          root,
		Files:         []File{{Path: "action.yml", Ecosystem: "npm"}},
		GitHubActions: true,
	})
	if err == nil || !strings.Contains(err.Error(), "refusing to bundle GitHub Actions file") {
		t.Fatalf("err = %v, want a refusal", err)
	}
}

func TestDiscoverIgnoresGitHubActionsFilesWhenNotAsked(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "package.json", "{}")
	writeTestFile(t, root, ".github/workflows/ci.yml", "jobs: {}\n")
	writeTestFile(t, root, "action.yml", "runs: {}\n")

	discovery, err := Discover(DiscoverOptions{Root: root})
	if err != nil {
		t.Fatalf("discover: %v", err)
	}

	if len(discovery.GitHubActionsFiles) != 0 {
		t.Fatalf("GitHub Actions files = %#v, want none", discovery.GitHubActionsFiles)
	}
}

func TestDiscoverAcceptsWorkflowsWithoutDependencyFiles(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, ".github/workflows/ci.yml", "jobs: {}\n")

	discovery, err := Discover(DiscoverOptions{Root: root, GitHubActions: true})
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if len(discovery.Files) != 0 || len(discovery.GitHubActionsFiles) != 1 {
		t.Fatalf("discovery = %#v, want one workflow and no dependency files", discovery)
	}

	_, err = Discover(DiscoverOptions{Root: root})
	if !errors.Is(err, ErrNoDependencyFiles) {
		t.Fatalf("without GitHub Actions discovery, err = %v, want ErrNoDependencyFiles", err)
	}

	_, err = Discover(DiscoverOptions{Root: t.TempDir(), GitHubActions: true})
	if !errors.Is(err, ErrNoDependencyFiles) {
		t.Fatalf("empty repository err = %v, want ErrNoDependencyFiles", err)
	}
}

func TestDiscoverKeepsTheFirstGitHubActionsFilesByPath(t *testing.T) {
	root := t.TempDir()
	for index := range MaxGitHubActionsFiles + 2 {
		writeTestFile(t, root, fmt.Sprintf("actions/%04d/action.yml", index), "runs: {}\n")
	}

	discovery, err := Discover(DiscoverOptions{Root: root, GitHubActions: true})
	if err != nil {
		t.Fatalf("discover: %v", err)
	}

	if len(discovery.GitHubActionsFiles) != MaxGitHubActionsFiles {
		t.Fatalf("GitHub Actions files = %d, want %d", len(discovery.GitHubActionsFiles), MaxGitHubActionsFiles)
	}
	if last := discovery.GitHubActionsFiles[MaxGitHubActionsFiles-1].Path; last != fmt.Sprintf("actions/%04d/action.yml", MaxGitHubActionsFiles-1) {
		t.Fatalf("last kept path = %q", last)
	}
	if len(discovery.Warnings) != 1 {
		t.Fatalf("warnings = %#v, want one", discovery.Warnings)
	}
}

func TestDiscoverSkipsGitHubActionsPathsTheServerRejects(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "package.json", "{}")
	if err := os.MkdirAll(filepath.Join(root, `back\slash`), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, `back\slash`, "action.yml"), []byte("runs: {}\n"), 0o644); err != nil {
		t.Skipf("skipping backslash path assertion: %v", err)
	}

	discovery, err := Discover(DiscoverOptions{Root: root, GitHubActions: true})
	if err != nil {
		t.Fatalf("discover: %v", err)
	}

	if len(discovery.GitHubActionsFiles) != 0 || len(discovery.Warnings) != 1 {
		t.Fatalf("discovery = %#v, want the path skipped with a warning", discovery)
	}
}

func TestBuildBundleWritesGitHubActionsReferencesWithoutTheFiles(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "package.json", "{}\n")
	writeTestFile(t, root, ".github/workflows/ci.yml", "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: ./tools/setup\n")
	writeTestFile(t, root, ".github/workflows/broken.yml", "jobs: [\n")
	writeTestFile(t, root, "tools/setup/action.yml", "runs:\n  using: composite\n  steps:\n    - uses: actions/setup-go@v5\n")
	writeTestFile(t, root, "action.yml", "runs:\n  using: node20\n")

	discovery, err := Discover(DiscoverOptions{Root: root, GitHubActions: true})
	if err != nil {
		t.Fatalf("discover: %v", err)
	}

	build := func() Bundle {
		bundle, err := BuildBundleWithOptions(BuildBundleOptions{
			Root:               root,
			Files:              discovery.Files,
			GitHubActions:      true,
			GitHubActionsFiles: discovery.GitHubActionsFiles,
		})
		if err != nil {
			t.Fatalf("build bundle: %v", err)
		}

		return bundle
	}

	bundle := build()
	if !bytes.Equal(bundle.Bytes, build().Bytes) {
		t.Fatal("expected repeated bundle builds to produce identical bytes")
	}

	entries := readZipEntries(t, bundle.Bytes)
	if !reflect.DeepEqual(sortedKeys(entries), []string{"package.json", BundleManifestPath}) {
		t.Fatalf("zip entries = %#v, want only package.json and the manifest", sortedKeys(entries))
	}

	var manifest map[string]json.RawMessage
	if err := json.Unmarshal([]byte(entries[BundleManifestPath]), &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if string(manifest["schema_version"]) != "2" {
		t.Fatalf("schema_version = %s, want 2", manifest["schema_version"])
	}

	wantActions := `[` +
		`{"path":".github/workflows/broken.yml","uses":[],"parse_error":true},` +
		`{"path":".github/workflows/ci.yml","uses":["actions/checkout@v4","./tools/setup"]},` +
		`{"path":"action.yml","uses":[]},` +
		`{"path":"tools/setup/action.yml","uses":["actions/setup-go@v5"]}` +
		`]`
	if string(manifest["github_actions"]) != wantActions {
		t.Fatalf("github_actions = %s, want %s", manifest["github_actions"], wantActions)
	}

	var files []BundleManifestFile
	if err := json.Unmarshal(manifest["files"], &files); err != nil {
		t.Fatalf("decode files: %v", err)
	}
	if len(files) != 1 || files[0].Path != "package.json" {
		t.Fatalf("manifest files = %#v, want only package.json", files)
	}

	if len(bundle.Warnings) != 1 || !strings.Contains(bundle.Warnings[0], ".github/workflows/broken.yml") {
		t.Fatalf("warnings = %#v, want one for broken.yml", bundle.Warnings)
	}
}

func TestBuildBundleWritesAnEmptyGitHubActionsList(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "package.json", "{}\n")

	bundle, err := BuildBundleWithOptions(BuildBundleOptions{
		Root:          root,
		Files:         []File{{Path: "package.json", Ecosystem: "npm"}},
		GitHubActions: true,
	})
	if err != nil {
		t.Fatalf("build bundle: %v", err)
	}

	manifest := readZipEntries(t, bundle.Bytes)[BundleManifestPath]
	if !strings.Contains(manifest, `"schema_version":2`) || !strings.Contains(manifest, `"github_actions":[]`) {
		t.Fatalf("manifest = %s, want schema 2 with an empty github_actions list", manifest)
	}
}

func TestBuildBundleWithoutGitHubActionsWritesSchemaOne(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "package.json", "{}\n")

	bundle, err := BuildBundle(root, []File{{Path: "package.json", Ecosystem: "npm"}})
	if err != nil {
		t.Fatalf("build bundle: %v", err)
	}

	manifest := readZipEntries(t, bundle.Bytes)[BundleManifestPath]
	if !strings.Contains(manifest, `"schema_version":1`) || strings.Contains(manifest, "github_actions") {
		t.Fatalf("manifest = %s, want schema 1 without github_actions", manifest)
	}
}

func TestBuildBundleRefusesGitHubActionsBelowTheRepositoryRoot(t *testing.T) {
	repositoryRoot := t.TempDir()
	writeTestFile(t, repositoryRoot, "packages/web/package.json", "{}\n")

	_, err := BuildBundleWithOptions(BuildBundleOptions{
		Root:           filepath.Join(repositoryRoot, "packages", "web"),
		RepositoryRoot: repositoryRoot,
		Files:          []File{{Path: "package.json", Ecosystem: "npm"}},
		GitHubActions:  true,
	})
	if err == nil || !strings.Contains(err.Error(), "repository root") {
		t.Fatalf("err = %v, want a repository root error", err)
	}
}

func TestBuildBundleSkipsGitHubActionsPathsTheServerRejects(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, ".github/workflows/ci.yml", "jobs: {}\n")

	bundle, err := BuildBundleWithOptions(BuildBundleOptions{
		Root:          root,
		GitHubActions: true,
		GitHubActionsFiles: []GitHubActionsFile{
			{Path: ".github/workflows/ci.yml"},
			{Path: ".github/workflows/ci.yml"},
			{Path: "README.md"},
			{Path: "../action.yml"},
		},
	})
	if err != nil {
		t.Fatalf("build bundle: %v", err)
	}

	if len(bundle.Manifest.GitHubActions) != 1 || bundle.Manifest.GitHubActions[0].Path != ".github/workflows/ci.yml" {
		t.Fatalf("github_actions = %#v, want only ci.yml once", bundle.Manifest.GitHubActions)
	}
	if len(bundle.Warnings) != 2 {
		t.Fatalf("warnings = %#v, want two skipped paths", bundle.Warnings)
	}
}

func TestBuildBundleKeepsGitHubActionsReferencesWithinTheTotal(t *testing.T) {
	root := t.TempDir()
	for index := range MaxGitHubActionsUses / MaxGitHubActionsUsesPerFile {
		writeTestFile(t, root, fmt.Sprintf(".github/workflows/%02d.yml", index), workflowWithUses(MaxGitHubActionsUsesPerFile, "actions/checkout@v4"))
	}

	bundle := buildGitHubActionsBundle(t, root)

	if len(bundle.Warnings) != 0 {
		t.Fatalf("warnings = %#v, want none at exactly %d references", bundle.Warnings, MaxGitHubActionsUses)
	}
	total := 0
	for _, entry := range bundle.Manifest.GitHubActions {
		if entry.ParseError {
			t.Fatalf("entry %s has parse_error, want every file read", entry.Path)
		}
		total += len(entry.Uses)
	}
	if total != MaxGitHubActionsUses {
		t.Fatalf("references = %d, want %d", total, MaxGitHubActionsUses)
	}
}

func TestBuildBundleSendsFilesPastTheReferenceTotalWithoutReferences(t *testing.T) {
	root := t.TempDir()
	for index := range 10 {
		writeTestFile(t, root, fmt.Sprintf(".github/workflows/%02d.yml", index), workflowWithUses(999, "actions/checkout@v4"))
	}
	writeTestFile(t, root, ".github/workflows/10.yml", workflowWithUses(11, "actions/checkout@v4"))
	writeTestFile(t, root, ".github/workflows/11.yml", workflowWithUses(1, "actions/checkout@v4"))

	bundle := buildGitHubActionsBundle(t, root)

	entries := bundle.Manifest.GitHubActions
	if len(entries) != 12 {
		t.Fatalf("github_actions = %d entries, want 12", len(entries))
	}
	for _, entry := range entries[:10] {
		if entry.ParseError || len(entry.Uses) != 999 {
			t.Fatalf("entry %s = %d references, parse_error %t; want 999 and false", entry.Path, len(entry.Uses), entry.ParseError)
		}
	}
	for _, entry := range entries[10:] {
		if !entry.ParseError || entry.Uses == nil || len(entry.Uses) != 0 {
			t.Fatalf("entry %s = %#v, want no references and parse_error", entry.Path, entry.Uses)
		}
	}

	wantWarning := fmt.Sprintf("more than %d GitHub Actions references; sending .github/workflows/10.yml and later files without references", MaxGitHubActionsUses)
	if !reflect.DeepEqual(bundle.Warnings, []string{wantWarning}) {
		t.Fatalf("warnings = %#v, want %q", bundle.Warnings, wantWarning)
	}

	written := readZipEntries(t, bundle.Bytes)[BundleManifestPath]
	if !strings.Contains(written, `{"path":".github/workflows/11.yml","uses":[],"parse_error":true}`) {
		t.Fatal("written manifest does not list 11.yml without references")
	}
}

func TestBuildBundleSendsGitHubActionsWithoutReferencesWhenTheManifestIsTooLarge(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "package.json", "{}\n")
	longUses := "actions/checkout@" + strings.Repeat("a", MaxGitHubActionsUsesBytes-len("actions/checkout@"))
	for index := range 10 {
		writeTestFile(t, root, fmt.Sprintf(".github/workflows/%02d.yml", index), workflowWithUses(500, longUses))
	}
	writeTestFile(t, root, ".github/workflows/empty.yml", "jobs: {}\n")

	bundle, err := BuildBundleWithOptions(BuildBundleOptions{
		Root:               root,
		Files:              []File{{Path: "package.json", Ecosystem: "npm"}},
		GitHubActions:      true,
		GitHubActionsFiles: gitHubActionsFilesIn(t, root),
	})
	if err != nil {
		t.Fatalf("build bundle: %v", err)
	}

	written := readZipEntries(t, bundle.Bytes)[BundleManifestPath]
	if len(written) > MaxManifestBytes {
		t.Fatalf("manifest = %d bytes, want at most %d", len(written), MaxManifestBytes)
	}

	var manifest BundleManifest
	if err := json.Unmarshal([]byte(written), &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if manifest.SchemaVersion != ManifestSchemaVersion2 || len(manifest.Files) != 1 {
		t.Fatalf("manifest = schema %d with %d files, want schema 2 with package.json", manifest.SchemaVersion, len(manifest.Files))
	}
	if len(manifest.GitHubActions) != 11 {
		t.Fatalf("github_actions = %d entries, want 11", len(manifest.GitHubActions))
	}
	for _, entry := range manifest.GitHubActions[:10] {
		if !entry.ParseError || len(entry.Uses) != 0 {
			t.Fatalf("entry %s = %d references, parse_error %t; want none and true", entry.Path, len(entry.Uses), entry.ParseError)
		}
	}
	if empty := manifest.GitHubActions[10]; empty.Path != ".github/workflows/empty.yml" || empty.ParseError {
		t.Fatalf("entry %#v, want empty.yml without parse_error", empty)
	}
	if !reflect.DeepEqual(bundle.Manifest, manifest) {
		t.Fatal("bundle.Manifest differs from the written manifest")
	}

	wantWarning := fmt.Sprintf("bundle manifest is larger than %d bytes; sending every GitHub Actions file without references", MaxManifestBytes)
	if !reflect.DeepEqual(bundle.Warnings, []string{wantWarning}) {
		t.Fatalf("warnings = %#v, want %q", bundle.Warnings, wantWarning)
	}
}

func TestMarshalManifestAcceptsExactlyTheLimit(t *testing.T) {
	manifest := manifestOfSize(t, MaxManifestBytes)

	encoded, written, warnings, err := marshalManifest(manifest)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	if len(written) != MaxManifestBytes || len(warnings) != 0 || !reflect.DeepEqual(encoded, manifest) {
		t.Fatalf("manifest = %d bytes with warnings %#v, want %d bytes unchanged", len(written), warnings, MaxManifestBytes)
	}
}

func TestMarshalManifestFailsWhenTheManifestIsStillTooLarge(t *testing.T) {
	for _, gitHubActions := range []bool{false, true} {
		manifest := manifestOfSize(t, MaxManifestBytes+1)
		if gitHubActions {
			manifest.SchemaVersion = ManifestSchemaVersion2
			manifest.GitHubActions = []BundleManifestGitHubActionsFile{{Path: ".github/workflows/ci.yml", Uses: []string{"actions/checkout@v4"}}}
		}

		_, written, _, err := marshalManifest(manifest)
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("larger than the %d-byte limit", MaxManifestBytes)) {
			t.Fatalf("github actions %t: err = %v, want the size limit error", gitHubActions, err)
		}
		if written != nil {
			t.Fatalf("github actions %t: wrote %d bytes, want none", gitHubActions, len(written))
		}
	}
}

func TestBuildBundleFailsWhenTheManifestIsTooLarge(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "package.json", "{}\n")
	// An ecosystem name this long never comes from discovery; it stands in for
	// a files list too long to build on disk.
	files := []File{{Path: "package.json", Ecosystem: strings.Repeat("x", MaxManifestBytes)}}

	bundle, err := BuildBundleWithOptions(BuildBundleOptions{Root: root, Files: files})
	if err == nil || !strings.Contains(err.Error(), "-byte limit") {
		t.Fatalf("err = %v, want the size limit error", err)
	}
	if bundle.Bytes != nil {
		t.Fatal("expected no bundle when the manifest is too large")
	}
}

// manifestOfSize returns a schema 1 manifest that encodes to exactly size
// bytes, trailing newline included.
func manifestOfSize(t *testing.T, size int) BundleManifest {
	t.Helper()

	manifest := BundleManifest{
		SchemaVersion: ManifestSchemaVersion1,
		CLI:           BundleManifestCLI{Name: "stackradar-cli", Version: "dev"},
		Files:         []BundleManifestFile{{Path: "package.json", Ecosystem: "npm", SHA256: strings.Repeat("0", 64)}},
	}
	base, err := encodeManifest(manifest)
	if err != nil {
		t.Fatalf("encode manifest: %v", err)
	}
	manifest.Files[0].Path = strings.Repeat("a", size-len(base)) + manifest.Files[0].Path

	encoded, err := encodeManifest(manifest)
	if err != nil || len(encoded) != size {
		t.Fatalf("manifest = %d bytes (%v), want %d", len(encoded), err, size)
	}

	return manifest
}

func workflowWithUses(count int, uses string) string {
	var builder strings.Builder
	builder.WriteString("jobs:\n  build:\n    steps:\n")
	for range count {
		builder.WriteString("      - uses: " + uses + "\n")
	}

	return builder.String()
}

func gitHubActionsFilesIn(t *testing.T, root string) []GitHubActionsFile {
	t.Helper()

	discovery, err := Discover(DiscoverOptions{Root: root, GitHubActions: true, AllowEmpty: true})
	if err != nil {
		t.Fatalf("discover: %v", err)
	}

	return discovery.GitHubActionsFiles
}

func buildGitHubActionsBundle(t *testing.T, root string) Bundle {
	t.Helper()

	bundle, err := BuildBundleWithOptions(BuildBundleOptions{
		Root:               root,
		GitHubActions:      true,
		GitHubActionsFiles: gitHubActionsFilesIn(t, root),
	})
	if err != nil {
		t.Fatalf("build bundle: %v", err)
	}

	return bundle
}

func TestIsRepositoryRoot(t *testing.T) {
	repositoryRoot := t.TempDir()

	for _, test := range []struct {
		root           string
		repositoryRoot string
		want           bool
	}{
		{root: repositoryRoot, repositoryRoot: "", want: true},
		{root: repositoryRoot, repositoryRoot: repositoryRoot, want: true},
		{root: filepath.Join(repositoryRoot, "pkg"), repositoryRoot: repositoryRoot, want: false},
	} {
		got, err := IsRepositoryRoot(test.root, test.repositoryRoot)
		if err != nil || got != test.want {
			t.Errorf("IsRepositoryRoot(%q, %q) = %v, %v, want %v", test.root, test.repositoryRoot, got, err, test.want)
		}
	}
}

func TestReadManifestSummaryAcceptsSchemaOneAndTwo(t *testing.T) {
	for _, test := range []struct {
		version int
		wantErr bool
	}{
		{version: 1},
		{version: 2},
		{version: 3, wantErr: true},
		{version: 0, wantErr: true},
	} {
		manifest := fmt.Sprintf(`{"schema_version":%d,"cli":{"name":"stackradar-cli","version":"dev"},"git":{},"files":[],"github_actions":[]}`, test.version)

		summary, err := readManifestSummaryFromBundle(zipWithManifest(t, manifest))
		if test.wantErr {
			if err == nil {
				t.Errorf("schema %d: expected an error", test.version)
			}

			continue
		}
		if err != nil || summary.SchemaVersion != test.version {
			t.Errorf("schema %d: summary = %#v, err = %v", test.version, summary, err)
		}
	}
}

func TestReadManifestSummaryRejectsSchemaTwoWithoutGitHubActions(t *testing.T) {
	for _, manifest := range []string{
		`{"schema_version":2,"cli":{},"git":{},"files":[]}`,
		`{"schema_version":2,"cli":{},"git":{},"files":[],"github_actions":null}`,
	} {
		if _, err := readManifestSummaryFromBundle(zipWithManifest(t, manifest)); err == nil {
			t.Errorf("manifest %s: expected an error", manifest)
		}
	}
}

func zipWithManifest(t *testing.T, manifest string) []byte {
	t.Helper()

	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	entry, err := writer.Create(BundleManifestPath)
	if err != nil {
		t.Fatalf("create manifest entry: %v", err)
	}
	if _, err := entry.Write([]byte(manifest)); err != nil {
		t.Fatalf("write manifest entry: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}

	return buffer.Bytes()
}

func sortedKeys(entries map[string]string) []string {
	keys := make([]string, 0, len(entries))
	for key := range entries {
		keys = append(keys, key)
	}

	slices.Sort(keys)

	return keys
}
