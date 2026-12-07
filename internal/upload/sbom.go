package upload

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	// MaxSBOMFiles is the most SBOM files one upload can hold.
	MaxSBOMFiles = 20
	// MaxSBOMFileBytes is the largest SBOM file an upload accepts.
	MaxSBOMFileBytes int64 = 50 << 20
	// MaxSBOMTotalBytes is the largest the SBOM files of one upload can be together.
	MaxSBOMTotalBytes int64 = 250 << 20
	// MaxSBOMZipBytes is the largest zip of SBOM files an upload accepts.
	MaxSBOMZipBytes int64 = 100 << 20

	sbomSniffBytes = 64 << 10
)

// SBOMSniffStatus says whether the start of a file is a supported SBOM.
type SBOMSniffStatus int

const (
	// SBOMUnknown is a file that is not recognised as an SBOM.
	SBOMUnknown SBOMSniffStatus = iota
	// SBOMAccepted is CycloneDX 1.4 or later, or SPDX 2.2 or 2.3, in JSON.
	SBOMAccepted
	// SBOMUnsupported is an SBOM in a format or version that is not accepted.
	SBOMUnsupported
)

// SBOMSniff is the result of reading the start of a file.
type SBOMSniff struct {
	Status SBOMSniffStatus
	// Format names the detected format, such as "CycloneDX 1.6". Empty for SBOMUnknown.
	Format string
}

var (
	spdxTagValuePattern = regexp.MustCompile(`(?m)^\s*SPDXVersion\s*:`)
	spdx3ContextPattern = regexp.MustCompile(`(?i)"@context"\s*:[^\]}]*spdx\.org/rdf/3`)
	spdxVersionPattern  = regexp.MustCompile(`"spdxVersion"\s*:\s*"SPDX-(\d+)\.(\d+)"`)
	cycloneDXPattern    = regexp.MustCompile(`"bomFormat"\s*:\s*"CycloneDX"`)
	specVersionPattern  = regexp.MustCompile(`"specVersion"\s*:\s*"(\d+)\.(\d+)"`)
)

// SniffSBOM identifies an SBOM from the first 64 KiB of a file without decoding it.
func SniffSBOM(head []byte) SBOMSniff {
	if len(head) > sbomSniffBytes {
		head = head[:sbomSniffBytes]
	}
	head = bytes.TrimLeft(head, "\uFEFF \t\r\n")

	if bytes.HasPrefix(head, []byte("<")) {
		return SBOMSniff{Status: SBOMUnsupported, Format: "XML"}
	}
	if spdxTagValuePattern.Match(head) {
		return SBOMSniff{Status: SBOMUnsupported, Format: "SPDX tag-value"}
	}
	if spdx3ContextPattern.Match(head) {
		return SBOMSniff{Status: SBOMUnsupported, Format: "SPDX 3"}
	}
	if matches := spdxVersionPattern.FindSubmatch(head); matches != nil {
		format := fmt.Sprintf("SPDX %s.%s", matches[1], matches[2])
		if string(matches[1]) == "2" && (string(matches[2]) == "2" || string(matches[2]) == "3") {
			return SBOMSniff{Status: SBOMAccepted, Format: format}
		}

		return SBOMSniff{Status: SBOMUnsupported, Format: format}
	}
	if cycloneDXPattern.Match(head) {
		if matches := specVersionPattern.FindSubmatch(head); matches != nil {
			format := fmt.Sprintf("CycloneDX %s.%s", matches[1], matches[2])
			minor, err := strconv.Atoi(string(matches[2]))
			if string(matches[1]) == "1" && err == nil && minor >= 4 {
				return SBOMSniff{Status: SBOMAccepted, Format: format}
			}

			return SBOMSniff{Status: SBOMUnsupported, Format: format}
		}
	}

	return SBOMSniff{Status: SBOMUnknown}
}

// SBOMFile is an SBOM file chosen for upload.
type SBOMFile struct {
	// Path is the file's path as found from the arguments.
	Path      string
	Format    string
	SizeBytes int64
}

// ErrNoSBOMFiles is returned when the arguments name no SBOM file.
var ErrNoSBOMFiles = errors.New("no SBOM files to upload")

// CollectSBOMFiles expands files, folders and globs into the SBOM files to
// upload. A folder contributes its top-level .json files that are SBOMs, and a
// glob its matches that are SBOMs; a file named directly must be one. A file
// reached more than once, under any path, is taken once.
func CollectSBOMFiles(arguments []string) ([]SBOMFile, error) {
	var collector sbomCollector
	for _, argument := range arguments {
		if err := collector.add(argument); err != nil {
			return nil, err
		}
	}

	if len(collector.files) == 0 {
		return nil, ErrNoSBOMFiles
	}
	if len(collector.files) > MaxSBOMFiles {
		return nil, fmt.Errorf("found %d SBOM files; one upload takes at most %d", len(collector.files), MaxSBOMFiles)
	}

	var total int64
	for _, file := range collector.files {
		total += file.SizeBytes
	}
	if total > MaxSBOMTotalBytes {
		return nil, fmt.Errorf("the SBOM files are %s together; one upload takes at most %s", formatMiB(total), formatMiB(MaxSBOMTotalBytes))
	}

	return collector.files, nil
}

type sbomCollector struct {
	files []SBOMFile
	// infos holds the os.Stat result of each file, for os.SameFile.
	infos []os.FileInfo
}

func (collector *sbomCollector) add(argument string) error {
	if argument == "" {
		return errors.New("an SBOM path must not be empty")
	}

	info, err := os.Stat(argument)
	switch {
	case err == nil && info.IsDir():
		return collector.addFolder(argument)
	case err == nil:
		return collector.addNamedFile(argument, info)
	case errors.Is(err, os.ErrNotExist) && hasGlobMeta(argument):
		return collector.addGlob(argument)
	default:
		return err
	}
}

func (collector *sbomCollector) addNamedFile(path string, info os.FileInfo) error {
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}

	sniff, err := sniffSBOMFile(path)
	if err != nil {
		return err
	}
	if sniff.Status == SBOMUnknown {
		return fmt.Errorf("%s is not a CycloneDX or SPDX JSON SBOM", path)
	}

	return collector.accept(path, info, sniff)
}

func (collector *sbomCollector) addFolder(folder string) error {
	entries, err := os.ReadDir(folder)
	if err != nil {
		return err
	}

	found := 0
	for _, entry := range entries {
		// Entry types come from lstat, so symlinks and other non-regular files are skipped.
		if !entry.Type().IsRegular() || !strings.EqualFold(filepath.Ext(entry.Name()), ".json") {
			continue
		}

		path := filepath.Join(folder, entry.Name())
		added, err := collector.addCandidate(path)
		if err != nil {
			return err
		}
		if added {
			found++
		}
	}

	if found == 0 {
		return fmt.Errorf("no CycloneDX or SPDX JSON SBOM in folder %s", folder)
	}

	return nil
}

func (collector *sbomCollector) addGlob(pattern string) error {
	if strings.Contains(pattern, "**") {
		return fmt.Errorf("pattern %s: ** is not supported; name each folder instead", pattern)
	}

	matches, err := filepath.Glob(pattern)
	if err != nil {
		return fmt.Errorf("pattern %s: %w", pattern, err)
	}

	found := 0
	for _, match := range matches {
		info, err := os.Stat(match)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			continue
		}

		added, err := collector.addCandidate(match)
		if err != nil {
			return err
		}
		if added {
			found++
		}
	}

	if found == 0 {
		return fmt.Errorf("no CycloneDX or SPDX JSON SBOM matches %s", pattern)
	}

	return nil
}

// addCandidate takes a file found in a folder or by a glob when it is an SBOM,
// and ignores it when it is not. It reports whether the file is an SBOM.
func (collector *sbomCollector) addCandidate(path string) (bool, error) {
	sniff, err := sniffSBOMFile(path)
	if err != nil {
		return false, err
	}
	if sniff.Status == SBOMUnknown {
		return false, nil
	}

	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}

	return true, collector.accept(path, info, sniff)
}

func (collector *sbomCollector) accept(path string, info os.FileInfo, sniff SBOMSniff) error {
	if sniff.Status == SBOMUnsupported {
		return fmt.Errorf("%s is %s; upload CycloneDX 1.4 or later, or SPDX 2.2 or 2.3, as JSON", path, sniff.Format)
	}
	if info.Size() > MaxSBOMFileBytes {
		return fmt.Errorf("%s is %s; an SBOM file can be at most %s", path, formatMiB(info.Size()), formatMiB(MaxSBOMFileBytes))
	}

	for _, seen := range collector.infos {
		if os.SameFile(seen, info) {
			return nil
		}
	}
	collector.infos = append(collector.infos, info)

	collector.files = append(collector.files, SBOMFile{
		Path:      path,
		Format:    sniff.Format,
		SizeBytes: info.Size(),
	})

	return nil
}

func sniffSBOMFile(path string) (SBOMSniff, error) {
	file, err := os.Open(path)
	if err != nil {
		return SBOMSniff{}, err
	}
	defer func() {
		_ = file.Close()
	}()

	head, err := io.ReadAll(io.LimitReader(file, sbomSniffBytes))
	if err != nil {
		return SBOMSniff{}, fmt.Errorf("read %s: %w", path, err)
	}

	sniff := SniffSBOM(head)
	if sniff.Status != SBOMUnknown || len(head) < sbomSniffBytes {
		return sniff, nil
	}

	// JSON keys can come in any order, so a longer document's markers may sit past the head.
	trimmed := bytes.TrimLeft(head, "\uFEFF \t\r\n")
	if !bytes.HasPrefix(trimmed, []byte("{")) {
		return sniff, nil
	}

	return sniffTopLevelFields(io.MultiReader(bytes.NewReader(trimmed), io.LimitReader(file, MaxSBOMFileBytes))), nil
}

// sniffTopLevelFields applies SniffSBOM to the top-level format fields of a
// whole JSON document. A document that does not decode is SBOMUnknown.
func sniffTopLevelFields(document io.Reader) SBOMSniff {
	var fields struct {
		Context     json.RawMessage `json:"@context,omitempty"`
		BOMFormat   json.RawMessage `json:"bomFormat,omitempty"`
		SpecVersion json.RawMessage `json:"specVersion,omitempty"`
		SPDXVersion json.RawMessage `json:"spdxVersion,omitempty"`
	}
	if err := json.NewDecoder(document).Decode(&fields); err != nil {
		return SBOMSniff{Status: SBOMUnknown}
	}

	summary, err := json.Marshal(fields)
	if err != nil {
		return SBOMSniff{Status: SBOMUnknown}
	}

	return SniffSBOM(summary)
}

func hasGlobMeta(path string) bool {
	return strings.ContainsAny(path, `*?[`)
}

// SBOMZip is the zip of SBOM files sent in one upload.
type SBOMZip struct {
	Bytes     []byte
	SizeBytes int64
	SHA256    string
	// Entries maps each entry name in the zip to the file it holds.
	Entries map[string]SBOMFile
}

// BuildSBOMZip writes files into a deterministic zip. Each entry is named
// after its file; files with the same name get their position as a prefix.
func BuildSBOMZip(files []SBOMFile) (SBOMZip, error) {
	return buildSBOMZip(files, MaxSBOMZipBytes)
}

func buildSBOMZip(files []SBOMFile, maxZipBytes int64) (SBOMZip, error) {
	names := sbomEntryNames(files)
	entries := make(map[string]SBOMFile, len(files))
	for index, file := range files {
		if _, duplicate := entries[names[index]]; duplicate {
			return SBOMZip{}, fmt.Errorf("two SBOM files would share the name %s in the upload; rename one", names[index])
		}
		entries[names[index]] = file
	}

	sortedNames := make([]string, 0, len(entries))
	for name := range entries {
		sortedNames = append(sortedNames, name)
	}
	sort.Strings(sortedNames)

	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for _, name := range sortedNames {
		file := entries[name]
		contents, err := readSBOMFile(file.Path)
		if err != nil {
			_ = writer.Close()
			return SBOMZip{}, err
		}
		if err := addBundleEntry(writer, name, contents); err != nil {
			_ = writer.Close()
			return SBOMZip{}, err
		}
	}
	if err := writer.Close(); err != nil {
		return SBOMZip{}, err
	}

	zipBytes := buffer.Bytes()
	if int64(len(zipBytes)) > maxZipBytes {
		return SBOMZip{}, fmt.Errorf("the zip of SBOM files is %s; an upload can be at most %s", formatMiB(int64(len(zipBytes))), formatMiB(maxZipBytes))
	}

	sum := sha256.Sum256(zipBytes)

	return SBOMZip{
		Bytes:     zipBytes,
		SizeBytes: int64(len(zipBytes)),
		SHA256:    hex.EncodeToString(sum[:]),
		Entries:   entries,
	}, nil
}

// readSBOMFile reads a collected file again, without reading past the size
// limit, since the file can change after it was collected.
func readSBOMFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = file.Close()
	}()

	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}

	contents, err := io.ReadAll(io.LimitReader(file, MaxSBOMFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if int64(len(contents)) > MaxSBOMFileBytes {
		return nil, fmt.Errorf("%s is over %s; an SBOM file can be at most %s", path, formatMiB(MaxSBOMFileBytes), formatMiB(MaxSBOMFileBytes))
	}

	return contents, nil
}

func sbomEntryNames(files []SBOMFile) []string {
	counts := make(map[string]int, len(files))
	for _, file := range files {
		counts[filepath.Base(file.Path)]++
	}

	names := make([]string, len(files))
	for index, file := range files {
		base := filepath.Base(file.Path)
		if counts[base] > 1 {
			base = fmt.Sprintf("%d-%s", index+1, base)
		}
		names[index] = base
	}

	return names
}

func formatMiB(size int64) string {
	return fmt.Sprintf("%.1f MiB", float64(size)/float64(1<<20))
}
