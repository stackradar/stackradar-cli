package upload

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const centralPackageFileName = "Directory.Packages.props"

// centralPackageFileAboveImport matches the import NuGet documents for a
// Directory.Packages.props that also uses the one above it, with whitespace
// removed.
var centralPackageFileAboveImport = regexp.MustCompile(`(?i)^\$\(\[msbuild\]::getpathoffileabove\(('directory\.packages\.props'|directory\.packages\.props),('\$\(msbuildthisfiledirectory\)\.\.[/\\]?'|\$\(msbuildthisfiledirectory\)\.\.[/\\]?)\)\)$`)

const msBuildThisFileDirectory = "$(MSBuildThisFileDirectory)"

// centralPackageFileAboveScanWarnings names each Directory.Packages.props above
// the scan, up to the repository root, that sets the package versions of a
// .NET project in files. pathPrefix is the scan relative to the repository
// root; file paths are relative to the scan.
func centralPackageFileAboveScanWarnings(repositoryRoot string, pathPrefix string, files []File) []string {
	finder := centralPackageFileFinder{
		repositoryRoot: repositoryRoot,
		pathPrefix:     pathPrefix,
		nearestInScan:  make(map[string]string),
		aboveScan:      make(map[string][]string),
		directories:    make(map[string]bool),
		imports:        make(map[string][]string),
	}
	named := make(map[string]struct{})

	for _, file := range files {
		if file.Ecosystem != nuGetEcosystem || !isNuGetProjectFile(path.Base(file.Path)) {
			continue
		}

		for _, name := range finder.filesAboveScanFor(path.Join(pathPrefix, path.Dir(file.Path))) {
			named[name] = struct{}{}
		}
	}

	warnings := make([]string, 0, len(named))
	for name := range named {
		warnings = append(warnings, fmt.Sprintf(
			"skipping %s above --path: %q sets the package versions of the .NET projects in this scan; scan from the repository root to include it",
			centralPackageFileName,
			name,
		))
	}

	sort.Strings(warnings)

	return warnings
}

// centralPackageFileFinder follows Directory.Packages.props files from a
// project the way MSBuild does. All paths are relative to the repository root.
// Any error reading a file counts as no file or no import: it only adds a
// warning.
type centralPackageFileFinder struct {
	repositoryRoot string
	pathPrefix     string
	// nearestInScan caches by directory the nearest file at or above it in the
	// scan, or "".
	nearestInScan map[string]string
	// aboveScan caches by file inside the scan the files above the scan that
	// its imports reach.
	aboveScan map[string][]string
	// imports caches the Project attributes of each file's Import elements.
	imports map[string][]string
	// directories caches whether each directory is a real directory, not a
	// symlink, and so are its parents.
	directories map[string]bool
}

// filesAboveScanFor returns the Directory.Packages.props files above the scan
// that set the package versions of a project in directory.
func (finder *centralPackageFileFinder) filesAboveScanFor(directory string) []string {
	nearest := finder.nearestInScanFrom(directory)
	if nearest == "" {
		if name := finder.nearestFrom(path.Dir(finder.pathPrefix)); name != "" {
			return []string{name}
		}

		return nil
	}

	if names, ok := finder.aboveScan[nearest]; ok {
		return names
	}

	names := finder.importedAboveScan(nearest, nil, make(map[string]struct{}))
	finder.aboveScan[nearest] = names

	return names
}

// nearestInScanFrom returns the nearest Directory.Packages.props in directory
// or an ancestor inside the scan, or "".
func (finder *centralPackageFileFinder) nearestInScanFrom(directory string) string {
	var visited []string
	result := ""

	for current := directory; ; current = path.Dir(current) {
		if cached, ok := finder.nearestInScan[current]; ok {
			result = cached

			break
		}

		visited = append(visited, current)

		candidate := path.Join(current, centralPackageFileName)
		if finder.isRegularFile(candidate) {
			result = candidate

			break
		}

		if current == finder.pathPrefix || current == "." {
			break
		}
	}

	for _, current := range visited {
		finder.nearestInScan[current] = result
	}

	return result
}

// nearestFrom returns the nearest Directory.Packages.props in directory or an
// ancestor up to the repository root, or "".
func (finder *centralPackageFileFinder) nearestFrom(directory string) string {
	for current := directory; ; current = path.Dir(current) {
		candidate := path.Join(current, centralPackageFileName)
		if finder.isRegularFile(candidate) {
			return candidate
		}

		if current == "." {
			return ""
		}
	}
}

// importedAboveScan follows the imports of name, a file inside the scan, and
// appends to found each file above the scan they reach. It stops at those
// files: scanning from the repository root includes what they import too.
// visiting stops import cycles.
func (finder *centralPackageFileFinder) importedAboveScan(name string, found []string, visiting map[string]struct{}) []string {
	if _, ok := visiting[name]; ok {
		return found
	}

	visiting[name] = struct{}{}

	for _, project := range finder.importsOf(name) {
		target := finder.resolveImport(name, project)

		switch {
		case target == "":
			continue
		case finder.inScan(target):
			found = finder.importedAboveScan(target, found, visiting)
		case finder.isAboveScan(target):
			found = append(found, target)
		}
	}

	return found
}

// resolveImport returns the Directory.Packages.props that project, the Project
// attribute of an Import in name, points to, or "". It understands only the
// GetPathOfFileAbove form NuGet documents and literal relative paths.
func (finder *centralPackageFileFinder) resolveImport(name string, project string) string {
	directory := path.Dir(name)

	if centralPackageFileAboveImport.MatchString(strings.Join(strings.Fields(project), "")) {
		if directory == "." {
			return ""
		}

		return finder.nearestFrom(path.Dir(directory))
	}

	relative := strings.TrimSpace(project)
	if len(relative) >= len(msBuildThisFileDirectory) && strings.EqualFold(relative[:len(msBuildThisFileDirectory)], msBuildThisFileDirectory) {
		relative = relative[len(msBuildThisFileDirectory):]
	}

	relative = strings.ReplaceAll(relative, `\`, "/")
	if relative == "" || strings.HasPrefix(relative, "/") || strings.ContainsAny(relative, "$@%*?;:") {
		return ""
	}

	if !strings.EqualFold(path.Base(relative), centralPackageFileName) {
		return ""
	}

	target := path.Join(directory, relative)
	if target == ".." || strings.HasPrefix(target, "../") || !finder.isRegularFile(target) {
		return ""
	}

	return target
}

// importsOf returns the Project attributes of the Import elements in name, at
// any depth. Conditions on an Import or ImportGroup are not evaluated: the
// import counts either way.
func (finder *centralPackageFileFinder) importsOf(name string) []string {
	if projects, ok := finder.imports[name]; ok {
		return projects
	}

	projects := readMSBuildImports(filepath.Join(finder.repositoryRoot, filepath.FromSlash(name)))
	finder.imports[name] = projects

	return projects
}

func (finder *centralPackageFileFinder) inScan(name string) bool {
	return strings.HasPrefix(name, finder.pathPrefix+"/")
}

// isAboveScan reports whether name is in a directory that holds the scan.
func (finder *centralPackageFileFinder) isAboveScan(name string) bool {
	directory := path.Dir(name)

	return directory == "." || strings.HasPrefix(finder.pathPrefix, directory+"/")
}

// isRegularFile reports whether name is a regular file in real directories:
// like discovery, it follows no symlinks, so it never reads outside the
// repository.
func (finder *centralPackageFileFinder) isRegularFile(name string) bool {
	return finder.isRealDirectory(path.Dir(name)) && isRegularFile(filepath.Join(finder.repositoryRoot, filepath.FromSlash(name)))
}

func (finder *centralPackageFileFinder) isRealDirectory(directory string) bool {
	if directory == "." {
		return true
	}

	if real, ok := finder.directories[directory]; ok {
		return real
	}

	info, err := os.Lstat(filepath.Join(finder.repositoryRoot, filepath.FromSlash(directory)))
	real := err == nil && info.IsDir() && finder.isRealDirectory(path.Dir(directory))
	finder.directories[directory] = real

	return real
}

// readMSBuildImports returns the Project attributes of the Import elements in
// an MSBuild file. A file that cannot be read or parsed imports nothing.
func readMSBuildImports(name string) []string {
	file, err := os.Open(name)
	if err != nil {
		return nil
	}

	defer func() {
		_ = file.Close()
	}()

	decoder := xml.NewDecoder(file)
	var projects []string
	depth := 0

	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) && depth == 0 {
			return projects
		}

		if err != nil {
			return nil
		}

		switch element := token.(type) {
		case xml.StartElement:
			if depth == 0 && element.Name.Local != "Project" {
				return nil
			}

			depth++

			if element.Name.Local != "Import" {
				continue
			}

			for _, attribute := range element.Attr {
				if attribute.Name.Local == "Project" {
					projects = append(projects, attribute.Value)
				}
			}
		case xml.EndElement:
			depth--
		}
	}
}

// isRegularFile reports whether name is a regular file. Symlinks do not count,
// as in discovery. Any error counts as no file: the check only adds a warning.
func isRegularFile(name string) bool {
	info, err := os.Lstat(name)

	return err == nil && info.Mode().IsRegular()
}
