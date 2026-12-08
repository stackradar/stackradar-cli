package upload

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

const emptyProject = "<Project />\n"

const importsParentDocumented = `<Project>
  <Import Project="$([MSBuild]::GetPathOfFileAbove(Directory.Packages.props, $(MSBuildThisFileDirectory)..))" />
  <ItemGroup>
    <PackageVersion Update="Newtonsoft.Json" Version="13.0.3" />
  </ItemGroup>
</Project>
`

func centralPackageWarning(name string) string {
	return `skipping Directory.Packages.props above --path: "` + name + `" sets the package versions of the .NET projects in this scan; scan from the repository root to include it`
}

func TestDiscoverWarnsAboutDirectoryPackagesPropsAboveTheScan(t *testing.T) {
	repositoryRoot := t.TempDir()
	writeTestFile(t, repositoryRoot, "Directory.Packages.props", emptyProject)
	writeTestFile(t, repositoryRoot, "src/App/App.csproj", emptyProject)
	writeTestFile(t, repositoryRoot, "src/App/Tool/Tool.fsproj", emptyProject)

	discovery, err := Discover(DiscoverOptions{
		Root:           filepath.Join(repositoryRoot, "src", "App"),
		RepositoryRoot: repositoryRoot,
	})

	if err != nil {
		t.Fatalf("expected discovery to succeed, got %v", err)
	}

	gotPaths := paths(discovery.Files)
	wantPaths := []string{"App.csproj", "Tool/Tool.fsproj"}

	if !reflect.DeepEqual(gotPaths, wantPaths) {
		t.Fatalf("discovered paths = %#v, want %#v", gotPaths, wantPaths)
	}

	want := []string{centralPackageWarning("Directory.Packages.props")}

	if !reflect.DeepEqual(discovery.Warnings, want) {
		t.Fatalf("warnings = %#v, want %#v", discovery.Warnings, want)
	}
}

func TestDiscoverWarnsAboutDirectoryPackagesProps(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		scan  string
		want  []string
	}{
		{
			name: "nearest file above the scan",
			files: map[string]string{
				"Directory.Packages.props":     emptyProject,
				"src/Directory.Packages.props": emptyProject,
				"src/App/App.csproj":           emptyProject,
			},
			scan: "src/App",
			want: []string{centralPackageWarning("src/Directory.Packages.props")},
		},
		{
			name: "one project in the scan without a file",
			files: map[string]string{
				"Directory.Packages.props":         emptyProject,
				"src/Api/Directory.Packages.props": emptyProject,
				"src/Api/Api.csproj":               emptyProject,
				"src/Web/Web.csproj":               emptyProject,
			},
			scan: "src",
			want: []string{centralPackageWarning("Directory.Packages.props")},
		},
		{
			name: "documented GetPathOfFileAbove import",
			files: map[string]string{
				"Directory.Packages.props":     emptyProject,
				"src/Directory.Packages.props": importsParentDocumented,
				"src/App/App.csproj":           emptyProject,
			},
			scan: "src",
			want: []string{centralPackageWarning("Directory.Packages.props")},
		},
		{
			name: "GetPathOfFileAbove with a quoted name, other case and spacing",
			files: map[string]string{
				"Directory.Packages.props":     emptyProject,
				"src/Directory.Packages.props": `<Project><Import Project="$( [msbuild]::GetPathOfFileAbove( 'directory.packages.props' , $(MSBuildThisFileDirectory)..\ ) )" /></Project>`,
				"src/App/App.csproj":           emptyProject,
			},
			scan: "src",
			want: []string{centralPackageWarning("Directory.Packages.props")},
		},
		{
			name: "GetPathOfFileAbove with a quoted starting directory",
			files: map[string]string{
				"Directory.Packages.props":     emptyProject,
				"src/Directory.Packages.props": `<Project><Import Project="$([MSBuild]::GetPathOfFileAbove('Directory.Packages.props', '$(MSBuildThisFileDirectory)../'))" /></Project>`,
				"src/App/App.csproj":           emptyProject,
			},
			scan: "src",
			want: []string{centralPackageWarning("Directory.Packages.props")},
		},
		{
			name: "GetPathOfFileAbove skips directories without the file",
			files: map[string]string{
				"Directory.Packages.props":            emptyProject,
				"src/libs/Directory.Packages.props":   importsParentDocumented,
				"src/libs/Core/Core.csproj":           emptyProject,
				"src/libs/Core/Directory.Build.props": emptyProject,
			},
			scan: "src/libs",
			want: []string{centralPackageWarning("Directory.Packages.props")},
		},
		{
			name: "relative path import",
			files: map[string]string{
				"Directory.Packages.props":     emptyProject,
				"src/Directory.Packages.props": `<Project><Import Project="../Directory.Packages.props" /></Project>`,
				"src/App/App.csproj":           emptyProject,
			},
			scan: "src",
			want: []string{centralPackageWarning("Directory.Packages.props")},
		},
		{
			name: "relative path import from MSBuildThisFileDirectory with backslashes",
			files: map[string]string{
				"Directory.Packages.props":     emptyProject,
				"src/Directory.Packages.props": `<Project><Import Project="$(MSBuildThisFileDirectory)..\Directory.Packages.props" /></Project>`,
				"src/App/App.csproj":           emptyProject,
			},
			scan: "src",
			want: []string{centralPackageWarning("Directory.Packages.props")},
		},
		{
			name: "conditional import in an ImportGroup",
			files: map[string]string{
				"Directory.Packages.props":     emptyProject,
				"src/Directory.Packages.props": `<Project><ImportGroup Condition="'$(CI)' == 'true'"><Import Project="../Directory.Packages.props" Condition="Exists('../Directory.Packages.props')" /></ImportGroup></Project>`,
				"src/App/App.csproj":           emptyProject,
			},
			scan: "src",
			want: []string{centralPackageWarning("Directory.Packages.props")},
		},
		{
			name: "byte order mark, declaration and namespace",
			files: map[string]string{
				"Directory.Packages.props":     emptyProject,
				"src/Directory.Packages.props": "\xef\xbb\xbf<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<Project xmlns=\"http://schemas.microsoft.com/developer/msbuild/2003\"><Import Project=\"..\\Directory.Packages.props\" /></Project>\n",
				"src/App/App.csproj":           emptyProject,
			},
			scan: "src",
			want: []string{centralPackageWarning("Directory.Packages.props")},
		},
		{
			name: "import chain through the scan",
			files: map[string]string{
				"Directory.Packages.props":         emptyProject,
				"src/Directory.Packages.props":     importsParentDocumented,
				"src/App/Directory.Packages.props": importsParentDocumented,
				"src/App/App.csproj":               emptyProject,
			},
			scan: "src",
			want: []string{centralPackageWarning("Directory.Packages.props")},
		},
		{
			name: "chain names the first file above the scan",
			files: map[string]string{
				"Directory.Packages.props":         emptyProject,
				"src/Directory.Packages.props":     importsParentDocumented,
				"src/App/Directory.Packages.props": importsParentDocumented,
				"src/App/Api/Api.csproj":           emptyProject,
			},
			scan: "src/App",
			want: []string{centralPackageWarning("src/Directory.Packages.props")},
		},
		{
			name: "imports of two files above the scan",
			files: map[string]string{
				"Directory.Packages.props":         emptyProject,
				"src/Directory.Packages.props":     emptyProject,
				"src/App/Directory.Packages.props": `<Project><Import Project="../Directory.Packages.props" /><Import Project="../../Directory.Packages.props" /></Project>`,
				"src/App/Api/Api.csproj":           emptyProject,
			},
			scan: "src/App",
			want: []string{
				centralPackageWarning("Directory.Packages.props"),
				centralPackageWarning("src/Directory.Packages.props"),
			},
		},
		{
			name: "one warning per file",
			files: map[string]string{
				"Directory.Packages.props":         emptyProject,
				"src/Api/Directory.Packages.props": importsParentDocumented,
				"src/Api/Api.csproj":               emptyProject,
				"src/Web/Web.csproj":               emptyProject,
				"src/Worker/Worker.csproj":         emptyProject,
			},
			scan: "src",
			want: []string{centralPackageWarning("Directory.Packages.props")},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repositoryRoot := t.TempDir()

			for name, contents := range test.files {
				writeTestFile(t, repositoryRoot, name, contents)
			}

			discovery, err := Discover(DiscoverOptions{
				Root:           filepath.Join(repositoryRoot, filepath.FromSlash(test.scan)),
				RepositoryRoot: repositoryRoot,
			})

			if err != nil {
				t.Fatalf("expected discovery to succeed, got %v", err)
			}

			if !reflect.DeepEqual(discovery.Warnings, test.want) {
				t.Fatalf("warnings = %#v, want %#v", discovery.Warnings, test.want)
			}
		})
	}
}

func TestDiscoverDoesNotWarnAboutDirectoryPackagesProps(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		scan  string
		// repositoryRoot is relative to the test directory; empty means the
		// test directory itself.
		repositoryRoot   string
		noRepositoryRoot bool
		excludes         []string
	}{
		{
			name:  "whole repository scan",
			files: map[string]string{"Directory.Packages.props": emptyProject, "src/App/App.csproj": emptyProject},
			scan:  ".",
		},
		{
			name: "whole repository scan with an import",
			files: map[string]string{
				"Directory.Packages.props":     emptyProject,
				"src/Directory.Packages.props": importsParentDocumented,
				"src/App/App.csproj":           emptyProject,
			},
			scan: ".",
		},
		{
			name:  "no .NET project in the scan",
			files: map[string]string{"Directory.Packages.props": emptyProject, "src/App/package.json": "{}\n", "src/App/packages.lock.json": "{}\n"},
			scan:  "src/App",
		},
		{
			name:  "no Directory.Packages.props above the scan",
			files: map[string]string{"src/App/App.csproj": emptyProject},
			scan:  "src/App",
		},
		{
			name:  "Directory.Packages.props beside the project",
			files: map[string]string{"Directory.Packages.props": emptyProject, "src/App/Directory.Packages.props": emptyProject, "src/App/App.csproj": emptyProject},
			scan:  "src/App",
		},
		{
			name:  "Directory.Packages.props inside the scan above the project",
			files: map[string]string{"Directory.Packages.props": emptyProject, "src/Directory.Packages.props": emptyProject, "src/App/App.csproj": emptyProject},
			scan:  "src",
		},
		{
			name:     "Directory.Packages.props inside the scan but excluded",
			files:    map[string]string{"Directory.Packages.props": emptyProject, "src/App/Directory.Packages.props": emptyProject, "src/App/App.csproj": emptyProject},
			scan:     "src/App",
			excludes: []string{"Directory.Packages.props"},
		},
		{
			name:             "no repository root",
			files:            map[string]string{"Directory.Packages.props": emptyProject, "src/App/App.csproj": emptyProject},
			scan:             "src/App",
			noRepositoryRoot: true,
		},
		{
			name:           "Directory.Packages.props above the repository root",
			files:          map[string]string{"Directory.Packages.props": emptyProject, "repo/src/App/App.csproj": emptyProject},
			scan:           "repo/src/App",
			repositoryRoot: "repo",
		},
		{
			name: "imported file above the repository root",
			files: map[string]string{
				"Directory.Packages.props":          emptyProject,
				"repo/src/Directory.Packages.props": `<Project><Import Project="../../Directory.Packages.props" /></Project>`,
				"repo/src/App/App.csproj":           emptyProject,
			},
			scan:           "repo/src",
			repositoryRoot: "repo",
		},
		{
			name: "GetPathOfFileAbove finds nothing up to the repository root",
			files: map[string]string{
				"Directory.Packages.props":          emptyProject,
				"repo/src/Directory.Packages.props": importsParentDocumented,
				"repo/src/App/App.csproj":           emptyProject,
			},
			scan:           "repo/src",
			repositoryRoot: "repo",
		},
		{
			name: "imported file is missing",
			files: map[string]string{
				"src/Directory.Packages.props": `<Project><Import Project="../Directory.Packages.props" /></Project>`,
				"src/App/App.csproj":           emptyProject,
			},
			scan: "src",
		},
		{
			name: "import of another file",
			files: map[string]string{
				"Directory.Packages.props":     emptyProject,
				"Versions.props":               emptyProject,
				"src/Directory.Packages.props": `<Project><Import Project="../Versions.props" /></Project>`,
				"src/App/App.csproj":           emptyProject,
			},
			scan: "src",
		},
		{
			name: "import through another property",
			files: map[string]string{
				"Directory.Packages.props":     emptyProject,
				"src/Directory.Packages.props": `<Project><Import Project="$(RepoRoot)/Directory.Packages.props" /></Project>`,
				"src/App/App.csproj":           emptyProject,
			},
			scan: "src",
		},
		{
			name: "import of a file beside the scan",
			files: map[string]string{
				"Directory.Packages.props":        emptyProject,
				"shared/Directory.Packages.props": emptyProject,
				"src/Directory.Packages.props":    `<Project><Import Project="../shared/Directory.Packages.props" /></Project>`,
				"src/App/App.csproj":              emptyProject,
			},
			scan: "src",
		},
		{
			name: "malformed XML",
			files: map[string]string{
				"Directory.Packages.props":     emptyProject,
				"src/Directory.Packages.props": `<Project><Import Project="../Directory.Packages.props" />`,
				"src/App/App.csproj":           emptyProject,
			},
			scan: "src",
		},
		{
			name: "root element is not Project",
			files: map[string]string{
				"Directory.Packages.props":     emptyProject,
				"src/Directory.Packages.props": `<Other><Import Project="../Directory.Packages.props" /></Other>`,
				"src/App/App.csproj":           emptyProject,
			},
			scan: "src",
		},
		{
			name: "import cycle inside the scan",
			files: map[string]string{
				"Directory.Packages.props":         emptyProject,
				"src/Directory.Packages.props":     `<Project><Import Project="App/Directory.Packages.props" /></Project>`,
				"src/App/Directory.Packages.props": importsParentDocumented,
				"src/App/App.csproj":               emptyProject,
			},
			scan: "src",
		},
		{
			name: "file imports itself",
			files: map[string]string{
				"Directory.Packages.props":     emptyProject,
				"src/Directory.Packages.props": `<Project><Import Project="$(MSBuildThisFileDirectory)Directory.Packages.props" /></Project>`,
				"src/App/App.csproj":           emptyProject,
			},
			scan: "src",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()

			for name, contents := range test.files {
				writeTestFile(t, directory, name, contents)
			}

			options := DiscoverOptions{
				Root:           filepath.Join(directory, filepath.FromSlash(test.scan)),
				RepositoryRoot: filepath.Join(directory, filepath.FromSlash(test.repositoryRoot)),
				Excludes:       test.excludes,
			}
			if test.noRepositoryRoot {
				options.RepositoryRoot = ""
			}

			discovery, err := Discover(options)

			if err != nil {
				t.Fatalf("expected discovery to succeed, got %v", err)
			}

			if len(discovery.Warnings) != 0 {
				t.Fatalf("warnings = %#v, want none", discovery.Warnings)
			}
		})
	}
}

func TestDiscoverDoesNotFollowImportsThroughASymlinkedDirectory(t *testing.T) {
	repositoryRoot := t.TempDir()
	writeTestFile(t, repositoryRoot, "Directory.Packages.props", emptyProject)
	writeTestFile(t, repositoryRoot, "shared/Directory.Packages.props", `<Project><Import Project="$(MSBuildThisFileDirectory)../../Directory.Packages.props" /></Project>`)
	writeTestFile(t, repositoryRoot, "src/App/Directory.Packages.props", `<Project><Import Project="../cfg/Directory.Packages.props" /></Project>`)
	writeTestFile(t, repositoryRoot, "src/App/App.csproj", emptyProject)

	if err := os.Symlink(filepath.Join(repositoryRoot, "shared"), filepath.Join(repositoryRoot, "src", "cfg")); err != nil {
		t.Skipf("create symlink: %v", err)
	}

	discovery, err := Discover(DiscoverOptions{
		Root:           filepath.Join(repositoryRoot, "src"),
		RepositoryRoot: repositoryRoot,
	})

	if err != nil {
		t.Fatalf("expected discovery to succeed, got %v", err)
	}

	if len(discovery.Warnings) != 0 {
		t.Fatalf("warnings = %#v, want none", discovery.Warnings)
	}
}

func TestDiscoverIgnoresADirectoryPackagesPropsSymlinkAboveTheScan(t *testing.T) {
	for _, nested := range []string{"", importsParentDocumented} {
		repositoryRoot := t.TempDir()
		writeTestFile(t, repositoryRoot, "shared/Directory.Packages.props", emptyProject)
		writeTestFile(t, repositoryRoot, "src/App/App.csproj", emptyProject)

		if nested != "" {
			writeTestFile(t, repositoryRoot, "src/Directory.Packages.props", nested)
		}

		target := filepath.Join(repositoryRoot, "shared", "Directory.Packages.props")
		if err := os.Symlink(target, filepath.Join(repositoryRoot, "Directory.Packages.props")); err != nil {
			t.Skipf("create symlink: %v", err)
		}

		discovery, err := Discover(DiscoverOptions{
			Root:           filepath.Join(repositoryRoot, "src"),
			RepositoryRoot: repositoryRoot,
		})

		if err != nil {
			t.Fatalf("expected discovery to succeed, got %v", err)
		}

		if len(discovery.Warnings) != 0 {
			t.Fatalf("warnings = %#v, want none", discovery.Warnings)
		}
	}
}
