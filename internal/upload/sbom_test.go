package upload

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const (
	testCycloneDX16 = `{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}`
	testSPDX23      = `{"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "packages": []}`
)

func TestSniffSBOM(t *testing.T) {
	tests := []struct {
		name   string
		head   string
		status SBOMSniffStatus
		format string
	}{
		{name: "CycloneDX 1.6", head: testCycloneDX16, status: SBOMAccepted, format: "CycloneDX 1.6"},
		{name: "CycloneDX 1.4", head: `{"specVersion":"1.4","bomFormat":"CycloneDX"}`, status: SBOMAccepted, format: "CycloneDX 1.4"},
		{name: "CycloneDX 1.10", head: `{"bomFormat":"CycloneDX","specVersion":"1.10"}`, status: SBOMAccepted, format: "CycloneDX 1.10"},
		{name: "CycloneDX 1.3", head: `{"bomFormat":"CycloneDX","specVersion":"1.3"}`, status: SBOMUnsupported, format: "CycloneDX 1.3"},
		{name: "CycloneDX 2.0", head: `{"bomFormat":"CycloneDX","specVersion":"2.0"}`, status: SBOMUnsupported, format: "CycloneDX 2.0"},
		{name: "CycloneDX without a spec version", head: `{"bomFormat":"CycloneDX"}`, status: SBOMUnknown},
		{name: "SPDX 2.3", head: testSPDX23, status: SBOMAccepted, format: "SPDX 2.3"},
		{name: "SPDX 2.2", head: `{"spdxVersion" : "SPDX-2.2"}`, status: SBOMAccepted, format: "SPDX 2.2"},
		{name: "SPDX 2.1", head: `{"spdxVersion":"SPDX-2.1"}`, status: SBOMUnsupported, format: "SPDX 2.1"},
		{name: "SPDX 3", head: `{"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": []}`, status: SBOMUnsupported, format: "SPDX 3"},
		{name: "SPDX tag-value", head: "SPDXVersion: SPDX-2.3\nDataLicense: CC0-1.0\n", status: SBOMUnsupported, format: "SPDX tag-value"},
		{name: "XML", head: `<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.5"/>`, status: SBOMUnsupported, format: "XML"},
		{name: "BOM and whitespace before XML", head: "\uFEFF \n\t<bom/>", status: SBOMUnsupported, format: "XML"},
		{name: "BOM before JSON", head: "\uFEFF" + testSPDX23, status: SBOMAccepted, format: "SPDX 2.3"},
		{name: "other JSON", head: `{"name":"radar","version":"1.0.0"}`, status: SBOMUnknown},
		{name: "empty", head: "", status: SBOMUnknown},
		{name: "marker past 64 KiB", head: `{"pad":"` + strings.Repeat("x", 64<<10) + `","spdxVersion":"SPDX-2.3"}`, status: SBOMUnknown},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := SniffSBOM([]byte(test.head))
			if got.Status != test.status || got.Format != test.format {
				t.Fatalf("SniffSBOM = %+v, want status %d format %q", got, test.status, test.format)
			}
		})
	}
}

func TestCollectSBOMFilesFromFolderGlobAndFile(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "dist/app.cdx.json", testCycloneDX16)
	writeTestFile(t, root, "dist/app.spdx.json", testSPDX23)
	writeTestFile(t, root, "dist/config.json", `{"name":"not an sbom"}`)
	writeTestFile(t, root, "dist/notes.txt", testSPDX23)
	writeTestFile(t, root, "dist/nested/deep.spdx.json", testSPDX23)
	writeTestFile(t, root, "reports/worker.spdx.json", testSPDX23)
	writeTestFile(t, root, "reports/readme.md", "# reports")
	if err := os.Symlink(filepath.Join(root, "reports", "worker.spdx.json"), filepath.Join(root, "dist", "link.spdx.json")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	files, err := CollectSBOMFiles([]string{
		filepath.Join(root, "dist"),
		filepath.Join(root, "reports", "*"),
		filepath.Join(root, "dist", "app.spdx.json"),
	})
	if err != nil {
		t.Fatalf("CollectSBOMFiles: %v", err)
	}

	got := make([]string, 0, len(files))
	for _, file := range files {
		relative, _ := filepath.Rel(root, file.Path)
		got = append(got, filepath.ToSlash(relative)+" "+file.Format)
	}
	want := []string{
		"dist/app.cdx.json CycloneDX 1.6",
		"dist/app.spdx.json SPDX 2.3",
		"reports/worker.spdx.json SPDX 2.3",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("files = %q, want %q", got, want)
	}
	if files[0].SizeBytes != int64(len(testCycloneDX16)) {
		t.Fatalf("size = %d, want %d", files[0].SizeBytes, len(testCycloneDX16))
	}
}

func TestCollectSBOMFilesRefusesBadInput(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "old.json", `{"bomFormat":"CycloneDX","specVersion":"1.3"}`)
	writeTestFile(t, root, "bom.xml", `<?xml version="1.0"?><bom/>`)
	writeTestFile(t, root, "package.json", `{"name":"radar"}`)
	writeTestFile(t, root, "plain/config.json", `{"name":"radar"}`)
	writeTestFile(t, root, "mixed/ok.json", testSPDX23)
	writeTestFile(t, root, "mixed/old.json", `{"spdxVersion":"SPDX-2.1"}`)

	tests := []struct {
		name      string
		arguments []string
		want      string
	}{
		{name: "old CycloneDX", arguments: []string{filepath.Join(root, "old.json")}, want: "old.json is CycloneDX 1.3; upload CycloneDX 1.4 or later"},
		{name: "XML", arguments: []string{filepath.Join(root, "bom.xml")}, want: "bom.xml is XML"},
		{name: "named file that is not an SBOM", arguments: []string{filepath.Join(root, "package.json")}, want: "package.json is not a CycloneDX or SPDX JSON SBOM"},
		{name: "folder without an SBOM", arguments: []string{filepath.Join(root, "plain")}, want: "no CycloneDX or SPDX JSON SBOM in folder"},
		{name: "unsupported SBOM in a folder", arguments: []string{filepath.Join(root, "mixed")}, want: "old.json is SPDX 2.1"},
		{name: "glob without a match", arguments: []string{filepath.Join(root, "*.spdx.json")}, want: "no CycloneDX or SPDX JSON SBOM matches"},
		{name: "recursive glob", arguments: []string{filepath.Join(root, "**", "*.json")}, want: "** is not supported"},
		{name: "missing file", arguments: []string{filepath.Join(root, "missing.json")}, want: "no such file or directory"},
		{name: "empty argument", arguments: []string{""}, want: "must not be empty"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := CollectSBOMFiles(test.arguments)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %v, want it to contain %q", err, test.want)
			}
		})
	}
}

func TestCollectSBOMFilesRefusesAFileOver50MiB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "large.spdx.json")
	writeTestFile(t, filepath.Dir(path), filepath.Base(path), testSPDX23)
	if err := os.Truncate(path, MaxSBOMFileBytes+1); err != nil {
		t.Fatalf("truncate: %v", err)
	}

	_, err := CollectSBOMFiles([]string{path})
	if err == nil || !strings.Contains(err.Error(), "large.spdx.json is 50.0 MiB; an SBOM file can be at most 50.0 MiB") {
		t.Fatalf("error = %v, want the size limit", err)
	}
}

func TestCollectSBOMFilesRefusesMoreThan20Files(t *testing.T) {
	root := t.TempDir()
	for index := range MaxSBOMFiles + 1 {
		writeTestFile(t, root, fmt.Sprintf("sbom-%02d.json", index), testSPDX23)
	}

	_, err := CollectSBOMFiles([]string{root})
	if err == nil || !strings.Contains(err.Error(), "found 21 SBOM files; one upload takes at most 20") {
		t.Fatalf("error = %v, want the file limit", err)
	}
}

func TestCollectSBOMFilesNeedsAPath(t *testing.T) {
	if _, err := CollectSBOMFiles(nil); !errors.Is(err, ErrNoSBOMFiles) {
		t.Fatalf("error = %v, want ErrNoSBOMFiles", err)
	}
}

func TestBuildSBOMZipNamesCollidingFilesByPosition(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "web/sbom.json", testCycloneDX16)
	writeTestFile(t, root, "api/app.json", testSPDX23)
	writeTestFile(t, root, "worker/sbom.json", testSPDX23)

	files, err := CollectSBOMFiles([]string{
		filepath.Join(root, "web", "sbom.json"),
		filepath.Join(root, "api", "app.json"),
		filepath.Join(root, "worker", "sbom.json"),
	})
	if err != nil {
		t.Fatalf("CollectSBOMFiles: %v", err)
	}

	built, err := BuildSBOMZip(files)
	if err != nil {
		t.Fatalf("BuildSBOMZip: %v", err)
	}

	entries := readZipEntries(t, built.Bytes)
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	if strings.Join(names, ",") != "1-sbom.json,3-sbom.json,app.json" {
		t.Fatalf("entries = %v", names)
	}
	if entries["1-sbom.json"] != testCycloneDX16 || entries["3-sbom.json"] != testSPDX23 {
		t.Fatalf("entry contents = %v", entries)
	}

	sum := sha256.Sum256(built.Bytes)
	if built.SHA256 != hex.EncodeToString(sum[:]) || built.SizeBytes != int64(len(built.Bytes)) {
		t.Fatalf("zip metadata = %d %s", built.SizeBytes, built.SHA256)
	}

	again, err := BuildSBOMZip(files)
	if err != nil {
		t.Fatalf("BuildSBOMZip again: %v", err)
	}
	if !bytes.Equal(again.Bytes, built.Bytes) {
		t.Fatal("expected the zip to be deterministic")
	}
}

func TestBuildSBOMZipRefusesNamesThatStillCollide(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "1-sbom.json", testSPDX23)
	writeTestFile(t, root, "a/sbom.json", testSPDX23)
	writeTestFile(t, root, "b/sbom.json", testSPDX23)

	files, err := CollectSBOMFiles([]string{
		filepath.Join(root, "a", "sbom.json"),
		filepath.Join(root, "1-sbom.json"),
		filepath.Join(root, "b", "sbom.json"),
	})
	if err != nil {
		t.Fatalf("CollectSBOMFiles: %v", err)
	}

	if _, err := BuildSBOMZip(files); err == nil || !strings.Contains(err.Error(), "share the name 1-sbom.json") {
		t.Fatalf("error = %v, want a name collision", err)
	}
}

func TestUploadSBOMZipInitializesAndPutsTheZip(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "app.cdx.json", testCycloneDX16)
	writeTestFile(t, root, "app.spdx.json", testSPDX23)
	files, err := CollectSBOMFiles([]string{root})
	if err != nil {
		t.Fatalf("CollectSBOMFiles: %v", err)
	}
	built, err := BuildSBOMZip(files)
	if err != nil {
		t.Fatalf("BuildSBOMZip: %v", err)
	}

	var serverURL string
	var put []byte
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/ingestions/sbom-uploads":
			assertRequestMethod(t, request, http.MethodPost)
			assertRequestHeader(t, request, "Authorization", "Bearer oidc-token")
			assertRequestHeader(t, request, "Content-Type", "application/json")
			assertRequestHeader(t, request, "User-Agent", "stackradar-cli/dev")

			var payload map[string]any
			if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
				t.Fatalf("decode payload: %v", err)
			}
			want := map[string]any{
				"stream":     "web",
				"size_bytes": float64(built.SizeBytes),
				"sha256":     built.SHA256,
				"file_count": float64(2),
			}
			if fmt.Sprint(payload) != fmt.Sprint(want) {
				t.Fatalf("payload = %v, want %v", payload, want)
			}

			writer.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(writer, `{"upload_id":"run-1","status":"upload_pending","url":"https://stackradar.com/x","upload":{"method":"PUT","url":"`+serverURL+`/signed","headers":[],"expires_at":"2026-12-07T12:00:00Z"}}`)
		case "/signed":
			assertRequestMethod(t, request, http.MethodPut)
			assertRequestHeader(t, request, "Content-Type", "application/zip")
			if request.ContentLength != built.SizeBytes {
				t.Fatalf("content length = %d, want %d", request.ContentLength, built.SizeBytes)
			}
			put, _ = io.ReadAll(request.Body)

			writer.WriteHeader(http.StatusAccepted)
			_, _ = io.WriteString(writer, `{"upload_id":"run-1","status":"processing","url":"https://stackradar.com/x"}`)
		default:
			t.Fatalf("unexpected path %s", request.URL.Path)
		}
	}))
	defer server.Close()
	serverURL = server.URL

	result, err := UploadSBOMZip(SBOMUploadOptions{
		APIURL:        server.URL,
		Token:         "oidc-token",
		Stream:        "web",
		Zip:           built,
		ClientName:    "stackradar-cli",
		ClientVersion: "dev",
	})
	if err != nil {
		t.Fatalf("UploadSBOMZip: %v", err)
	}
	if result != (SBOMUploadResult{UploadID: "run-1", Status: "processing", URL: "https://stackradar.com/x"}) {
		t.Fatalf("result = %+v", result)
	}
	if !bytes.Equal(put, built.Bytes) {
		t.Fatal("expected the PUT body to be the zip")
	}
}

func TestUploadSBOMZipReportsTheServerMessage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(writer, `{"message":"SBOM uploads from pull_request events are refused."}`)
	}))
	defer server.Close()

	_, err := UploadSBOMZip(SBOMUploadOptions{APIURL: server.URL, Token: "t", Stream: "web", Zip: SBOMZip{SizeBytes: 1, SHA256: "x"}})
	if err == nil || err.Error() != "initialize SBOM upload failed with HTTP 403: SBOM uploads from pull_request events are refused." {
		t.Fatalf("error = %v", err)
	}
}

func TestUploadSBOMZipRequiresAnUploadURL(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(writer, `{"upload_id":"run-1","upload":null}`)
	}))
	defer server.Close()

	_, err := UploadSBOMZip(SBOMUploadOptions{APIURL: server.URL, Token: "t", Stream: "web", Zip: SBOMZip{SizeBytes: 1, SHA256: "x"}})
	if err == nil || !strings.Contains(err.Error(), "did not return an upload URL") {
		t.Fatalf("error = %v", err)
	}
}

func TestUploadSBOMWithIngestKeyPostsOneFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.spdx.json")
	writeTestFile(t, filepath.Dir(path), filepath.Base(path), testSPDX23)

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/v1/sbom-uploads" {
			t.Fatalf("unexpected path %s", request.URL.Path)
		}
		assertRequestMethod(t, request, http.MethodPost)
		assertRequestHeader(t, request, "Authorization", "Bearer sr_ingest_key")
		assertRequestHeader(t, request, "User-Agent", "stackradar-cli/dev")
		if err := request.ParseMultipartForm(1 << 20); err != nil {
			t.Fatalf("parse multipart: %v", err)
		}
		if got := request.FormValue("stream"); got != "web" {
			t.Fatalf("stream = %q", got)
		}
		if _, ok := request.MultipartForm.Value["artifact_id"]; ok {
			t.Fatal("expected no artifact_id")
		}
		file, header, err := request.FormFile("sbom")
		if err != nil {
			t.Fatalf("form file: %v", err)
		}
		contents, _ := io.ReadAll(file)
		if header.Filename != "app.spdx.json" || string(contents) != testSPDX23 {
			t.Fatalf("sbom = %s %q", header.Filename, contents)
		}

		writer.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(writer, `{"upload_id":"run-9"}`)
	}))
	defer server.Close()

	result, err := UploadSBOMWithIngestKey(IngestKeySBOMUploadOptions{
		IngestURL:     server.URL + "/",
		IngestKey:     "sr_ingest_key",
		Stream:        "web",
		File:          SBOMFile{Path: path},
		ClientName:    "stackradar-cli",
		ClientVersion: "dev",
	})
	if err != nil {
		t.Fatalf("UploadSBOMWithIngestKey: %v", err)
	}
	if result != (SBOMUploadResult{UploadID: "run-9"}) {
		t.Fatalf("result = %+v", result)
	}
}

func TestUploadSBOMWithIngestKeyReportsTheServerMessage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.spdx.json")
	writeTestFile(t, filepath.Dir(path), filepath.Base(path), testSPDX23)

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = io.WriteString(writer, `{"message":"The stream name is invalid.","code":"invalid_stream"}`)
	}))
	defer server.Close()

	_, err := UploadSBOMWithIngestKey(IngestKeySBOMUploadOptions{IngestURL: server.URL, IngestKey: "k", Stream: "Web App", File: SBOMFile{Path: path}})
	if err == nil || err.Error() != "upload SBOM failed with HTTP 422: The stream name is invalid." {
		t.Fatalf("error = %v", err)
	}
}

func TestCollectSBOMFilesRefusesMoreThan250MiBTogether(t *testing.T) {
	root := t.TempDir()
	for index := range 6 {
		name := fmt.Sprintf("sbom-%d.spdx.json", index)
		writeTestFile(t, root, name, testSPDX23)
		if err := os.Truncate(filepath.Join(root, name), MaxSBOMFileBytes); err != nil {
			t.Fatalf("truncate: %v", err)
		}
	}

	files, err := CollectSBOMFiles([]string{filepath.Join(root, "sbom-[0-4].spdx.json")})
	if err != nil || len(files) != 5 {
		t.Fatalf("expected five files at exactly 250 MiB to pass, got %d files, %v", len(files), err)
	}

	_, err = CollectSBOMFiles([]string{root})
	if err == nil || !strings.Contains(err.Error(), "the SBOM files are 300.0 MiB together; one upload takes at most 250.0 MiB") {
		t.Fatalf("error = %v, want the total size limit", err)
	}
}

func TestBuildSBOMZipRefusesAZipOverTheLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.spdx.json")
	writeTestFile(t, filepath.Dir(path), filepath.Base(path), testSPDX23)
	files := []SBOMFile{{Path: path}}

	built, err := buildSBOMZip(files, MaxSBOMZipBytes)
	if err != nil {
		t.Fatalf("buildSBOMZip: %v", err)
	}
	if _, err := buildSBOMZip(files, built.SizeBytes); err != nil {
		t.Fatalf("expected a zip at exactly the limit to pass, got %v", err)
	}
	if _, err := buildSBOMZip(files, built.SizeBytes-1); err == nil || !strings.Contains(err.Error(), "the zip of SBOM files is") {
		t.Fatalf("error = %v, want the zip size limit", err)
	}
}

func TestCollectSBOMFilesReportsAGlobMatchItCannotRead(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "a.spdx.json", testSPDX23)
	if err := os.Symlink(filepath.Join(root, "missing.json"), filepath.Join(root, "b.spdx.json")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	_, err := CollectSBOMFiles([]string{filepath.Join(root, "*.spdx.json")})
	if err == nil || !strings.Contains(err.Error(), "b.spdx.json") {
		t.Fatalf("error = %v, want the dangling match named", err)
	}
}

func TestCollectSBOMFilesFindsFormatFieldsPastTheHead(t *testing.T) {
	padding := `[{"name":"` + strings.Repeat("x", 64<<10) + `"}]`
	root := t.TempDir()
	// Sorted keys put components before specVersion and packages before spdxVersion.
	writeTestFile(t, root, "sorted/app.cdx.json", `{"bomFormat":"CycloneDX","components":`+padding+`,"specVersion":"1.6"}`)
	writeTestFile(t, root, "sorted/app.spdx.json", `{"SPDXID":"SPDXRef-DOCUMENT","packages":`+padding+`,"spdxVersion":"SPDX-2.3"}`)
	writeTestFile(t, root, "sorted/nested.json", `{"data":`+padding+`,"fixture":{"spdxVersion":"SPDX-2.3"}}`)
	writeTestFile(t, root, "sorted/broken.json", `{"data":`+padding+`,"spdxVersion":"SPDX-2.3"`)
	writeTestFile(t, root, "old.spdx.json", `{"packages":`+padding+`,"spdxVersion":"SPDX-2.1"}`)

	files, err := CollectSBOMFiles([]string{filepath.Join(root, "sorted")})
	if err != nil {
		t.Fatalf("CollectSBOMFiles: %v", err)
	}
	got := make([]string, 0, len(files))
	for _, file := range files {
		got = append(got, filepath.Base(file.Path)+" "+file.Format)
	}
	want := []string{"app.cdx.json CycloneDX 1.6", "app.spdx.json SPDX 2.3"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("files = %q, want %q", got, want)
	}

	if _, err := CollectSBOMFiles([]string{filepath.Join(root, "sorted", "app.cdx.json")}); err != nil {
		t.Fatalf("expected the named file to be accepted, got %v", err)
	}
	if _, err := CollectSBOMFiles([]string{filepath.Join(root, "old.spdx.json")}); err == nil || !strings.Contains(err.Error(), "old.spdx.json is SPDX 2.1") {
		t.Fatalf("error = %v, want the unsupported version", err)
	}
}

func TestCollectSBOMFilesTakesAFileReachedTwiceOnce(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "app.spdx.json", testSPDX23)
	if err := os.Symlink(filepath.Join(root, "app.spdx.json"), filepath.Join(root, "link.spdx.json")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	files, err := CollectSBOMFiles([]string{filepath.Join(root, "app.spdx.json"), filepath.Join(root, "link.spdx.json")})
	if err != nil {
		t.Fatalf("CollectSBOMFiles: %v", err)
	}
	if len(files) != 1 || filepath.Base(files[0].Path) != "app.spdx.json" {
		t.Fatalf("files = %+v, want app.spdx.json once", files)
	}
}

func TestSBOMUploadsRefuseAFileThatGrewPastTheLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.spdx.json")
	writeTestFile(t, filepath.Dir(path), filepath.Base(path), testSPDX23)
	files, err := CollectSBOMFiles([]string{path})
	if err != nil {
		t.Fatalf("CollectSBOMFiles: %v", err)
	}
	if err := os.Truncate(path, MaxSBOMFileBytes+1); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	want := "app.spdx.json is over 50.0 MiB; an SBOM file can be at most 50.0 MiB"

	if _, err := BuildSBOMZip(files); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("zip error = %v, want %q", err, want)
	}

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		t.Errorf("unexpected request %s %s", request.Method, request.URL.Path)
		writer.WriteHeader(http.StatusTeapot)
	}))
	defer server.Close()

	_, err = UploadSBOMWithIngestKey(IngestKeySBOMUploadOptions{IngestURL: server.URL, IngestKey: "k", Stream: "web", File: files[0]})
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("ingest key error = %v, want %q", err, want)
	}
}

func TestUploadSBOMWithIngestKeySendsTheArtifactIDAndReadsTheURL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.cdx.json")
	writeTestFile(t, filepath.Dir(path), filepath.Base(path), testCycloneDX16)

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if err := request.ParseMultipartForm(1 << 20); err != nil {
			t.Fatalf("parse multipart: %v", err)
		}
		if got := request.MultipartForm.Value["artifact_id"]; len(got) != 1 || got[0] != "sha256:abc" {
			t.Fatalf("artifact_id = %q", got)
		}

		writer.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(writer, `{"upload_id":"run-9","url":"https://stackradar.com/organizations/acme/projects/web/sbom-streams/4"}`)
	}))
	defer server.Close()

	result, err := UploadSBOMWithIngestKey(IngestKeySBOMUploadOptions{
		IngestURL:  server.URL,
		IngestKey:  "k",
		Stream:     "rockylinux",
		ArtifactID: "sha256:abc",
		File:       SBOMFile{Path: path},
	})
	if err != nil {
		t.Fatalf("UploadSBOMWithIngestKey: %v", err)
	}
	want := SBOMUploadResult{UploadID: "run-9", URL: "https://stackradar.com/organizations/acme/projects/web/sbom-streams/4"}
	if result != want {
		t.Fatalf("result = %+v, want %+v", result, want)
	}
}
