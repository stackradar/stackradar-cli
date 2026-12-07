package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stackradar/stackradar-cli/internal/upload"
)

const (
	cliCycloneDX16 = `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`
	cliSPDX23      = `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[]}`
)

// clearSBOMEnvironment leaves no credential, stream or ingest URL from the environment.
func clearSBOMEnvironment(t *testing.T) {
	t.Helper()

	for _, name := range []string{uploadTokenEnv, ingestKeyEnv, ingestURLEnv, githubRepositoryEnv} {
		t.Setenv(name, "")
	}
}

// refusingServer fails the test on any request.
func refusingServer(t *testing.T) *httptest.Server {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		t.Errorf("unexpected request %s %s", request.Method, request.URL.Path)
		writer.WriteHeader(http.StatusTeapot)
	}))
	t.Cleanup(server.Close)

	return server
}

func TestRootCommandListsSBOMCommand(t *testing.T) {
	stdout, _, err := executeForTest(t, "--help")
	if err != nil {
		t.Fatalf("help: %v", err)
	}
	if !strings.Contains(stdout, "sbom") {
		t.Fatalf("expected help to list sbom, got %q", stdout)
	}
}

func TestSBOMUploadCommandShowsHelp(t *testing.T) {
	stdout, stderr, err := executeForTest(t, "sbom", "upload", "--help")
	if err != nil {
		t.Fatalf("help: %v", err)
	}
	if stderr != "" {
		t.Fatalf("expected no stderr, got %q", stderr)
	}

	for _, expected := range []string{
		"stackradar sbom upload <path>... [flags]",
		"CycloneDX (1.4 or later) or SPDX (2.2 or 2.3)",
		"STACKRADAR_INGEST_KEY",
		"--api-url", "--ingest-url", "--token", "--stream", "--dry-run",
		"GITHUB_REPOSITORY",
	} {
		if !strings.Contains(stdout, expected) {
			t.Fatalf("expected help to contain %q, got %q", expected, stdout)
		}
	}
}

func TestSBOMUploadCommandRequiresAPath(t *testing.T) {
	clearSBOMEnvironment(t)

	_, stderr, err := executeForTest(t, "sbom", "upload")
	if err == nil || !strings.Contains(stderr, "requires at least 1 arg") {
		t.Fatalf("expected an argument error, got %v %q", err, stderr)
	}
}

func TestSBOMUploadCommandUploadsWithAToken(t *testing.T) {
	clearSBOMEnvironment(t)
	t.Setenv(uploadTokenEnv, "oidc-token")
	t.Setenv(ingestKeyEnv, "sr_ingest_key")
	t.Setenv(githubRepositoryEnv, "acme/web")

	root := t.TempDir()
	writeCLIFile(t, root, "dist/web.cdx.json", cliCycloneDX16)
	writeCLIFile(t, root, "dist/web.spdx.json", cliSPDX23)
	writeCLIFile(t, root, "dist/config.json", `{"name":"web"}`)
	writeCLIFile(t, root, "dist/checksums.txt", "abc")
	writeCLIFile(t, root, "reports/worker.spdx.json", cliSPDX23)

	var serverURL string
	var initialized map[string]any
	var put []byte
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/ingestions/sbom-uploads":
			if initialized != nil {
				t.Fatal("expected one initialize request")
			}
			if got := request.Header.Get("Authorization"); got != "Bearer oidc-token" {
				t.Fatalf("authorization = %q", got)
			}
			if err := json.NewDecoder(request.Body).Decode(&initialized); err != nil {
				t.Fatalf("decode: %v", err)
			}

			writer.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(writer, `{"upload_id":"run-7","status":"upload_pending","url":"https://stackradar.com/p","upload":{"method":"PUT","url":"`+serverURL+`/signed","headers":[],"expires_at":"2026-12-07T12:00:00Z"}}`)
		case "/signed":
			put, _ = io.ReadAll(request.Body)

			writer.WriteHeader(http.StatusAccepted)
			_, _ = io.WriteString(writer, `{"upload_id":"run-7","status":"processing","url":"https://stackradar.com/organizations/acme/projects/web"}`)
		default:
			t.Fatalf("unexpected path %s", request.URL.Path)
		}
	}))
	defer server.Close()
	serverURL = server.URL

	stdout, stderr, err := executeForTest(t, "sbom", "upload",
		filepath.Join(root, "dist"),
		filepath.Join(root, "reports", "*.json"),
		"--api-url", server.URL,
	)
	if err != nil {
		t.Fatalf("expected the upload to succeed, got %v (stderr %q)", err, stderr)
	}

	want := "SBOM uploaded:\n" +
		"  upload_id: run-7\n" +
		"  status: processing\n" +
		"  url: https://stackradar.com/organizations/acme/projects/web\n" +
		"  stream: web\n" +
		"  files: 3\n"
	if stdout != want {
		t.Fatalf("stdout = %q, want %q", stdout, want)
	}
	if strings.Contains(stdout+stderr, "oidc-token") || strings.Contains(stdout+stderr, "sr_ingest_key") {
		t.Fatal("expected no credential in the output")
	}

	sum := sha256.Sum256(put)
	if initialized["stream"] != "web" ||
		initialized["file_count"] != float64(3) ||
		initialized["size_bytes"] != float64(len(put)) ||
		initialized["sha256"] != hex.EncodeToString(sum[:]) {
		t.Fatalf("initialize payload = %v, PUT %d bytes", initialized, len(put))
	}

	zipPath := filepath.Join(t.TempDir(), "sboms.zip")
	writeCLIFile(t, filepath.Dir(zipPath), filepath.Base(zipPath), string(put))
	entries := readZipFileEntries(t, zipPath)
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	if strings.Join(names, ",") != "web.cdx.json,web.spdx.json,worker.spdx.json" {
		t.Fatalf("zip entries = %v", names)
	}
}

func TestSBOMUploadCommandReportsTheServerMessage(t *testing.T) {
	clearSBOMEnvironment(t)
	path := filepath.Join(t.TempDir(), "web.spdx.json")
	writeCLIFile(t, filepath.Dir(path), filepath.Base(path), cliSPDX23)

	tests := []struct {
		status  int
		message string
	}{
		{status: http.StatusForbidden, message: "SBOM uploads from pull_request events are refused."},
		{status: http.StatusUnprocessableEntity, message: "This Project has reached its stream limit."},
	}

	for _, test := range tests {
		t.Run(fmt.Sprint(test.status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				writer.WriteHeader(test.status)
				_ = json.NewEncoder(writer).Encode(map[string]string{"message": test.message})
			}))
			defer server.Close()

			stdout, stderr, err := executeForTest(t, "sbom", "upload", path, "--token", "t", "--stream", "web", "--api-url", server.URL)
			want := fmt.Sprintf("initialize SBOM upload failed with HTTP %d: %s", test.status, test.message)
			if err == nil || !strings.Contains(stderr, want) {
				t.Fatalf("expected %q, got %v %q", want, err, stderr)
			}
			if stdout != "" {
				t.Fatalf("expected no stdout, got %q", stdout)
			}
		})
	}
}

func TestSBOMUploadCommandUploadsOneFileWithAnIngestKey(t *testing.T) {
	clearSBOMEnvironment(t)
	t.Setenv(ingestKeyEnv, "sr_ingest_key")
	path := filepath.Join(t.TempDir(), "web.spdx.json")
	writeCLIFile(t, filepath.Dir(path), filepath.Base(path), cliSPDX23)

	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests++
		if request.URL.Path != "/v1/sbom-uploads" {
			t.Fatalf("unexpected path %s", request.URL.Path)
		}
		if got := request.Header.Get("Authorization"); got != "Bearer sr_ingest_key" {
			t.Fatalf("authorization = %q", got)
		}
		if err := request.ParseMultipartForm(1 << 20); err != nil {
			t.Fatalf("parse multipart: %v", err)
		}
		file, _, err := request.FormFile("sbom")
		if err != nil {
			t.Fatalf("form file: %v", err)
		}
		contents, _ := io.ReadAll(file)
		if request.FormValue("stream") != "web-api" || string(contents) != cliSPDX23 {
			t.Fatalf("form = %v %q", request.MultipartForm.Value, contents)
		}

		writer.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(writer, `{"upload_id":"run-9"}`)
	}))
	defer server.Close()
	t.Setenv(ingestURLEnv, server.URL)

	stdout, stderr, err := executeForTest(t, "sbom", "upload", path, "--stream", "web-api")
	if err != nil {
		t.Fatalf("expected the upload to succeed, got %v (stderr %q)", err, stderr)
	}

	want := "SBOM uploaded:\n  upload_id: run-9\n  stream: web-api\n"
	if stdout != want {
		t.Fatalf("stdout = %q, want %q", stdout, want)
	}
	if requests != 1 {
		t.Fatalf("requests = %d, want 1", requests)
	}
	if strings.Contains(stdout+stderr, "sr_ingest_key") {
		t.Fatal("expected no credential in the output")
	}
}

func TestSBOMUploadCommandIngestURLFlagWinsOverTheEnvironment(t *testing.T) {
	clearSBOMEnvironment(t)
	t.Setenv(ingestKeyEnv, "sr_ingest_key")
	t.Setenv(ingestURLEnv, refusingServer(t).URL)
	path := filepath.Join(t.TempDir(), "web.spdx.json")
	writeCLIFile(t, filepath.Dir(path), filepath.Base(path), cliSPDX23)

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(writer, `{"upload_id":"run-9"}`)
	}))
	defer server.Close()

	if _, stderr, err := executeForTest(t, "sbom", "upload", path, "--stream", "web", "--ingest-url", server.URL); err != nil {
		t.Fatalf("expected the upload to succeed, got %v (stderr %q)", err, stderr)
	}
}

func TestSBOMUploadCommandRefusesSeveralFilesWithAnIngestKey(t *testing.T) {
	clearSBOMEnvironment(t)
	t.Setenv(ingestKeyEnv, "sr_ingest_key")
	t.Setenv(ingestURLEnv, refusingServer(t).URL)
	root := t.TempDir()
	writeCLIFile(t, root, "web.cdx.json", cliCycloneDX16)
	writeCLIFile(t, root, "web.spdx.json", cliSPDX23)

	for _, args := range [][]string{{root}, {root, "--dry-run"}} {
		_, stderr, err := executeForTest(t, append([]string{"sbom", "upload", "--stream", "web"}, args...)...)
		if err == nil || !strings.Contains(stderr, "found 2 SBOM files, but an Ingest Key upload takes one file") {
			t.Fatalf("expected the one-file error, got %v %q", err, stderr)
		}
	}
}

func TestSBOMUploadCommandChecksBeforeAnyRequest(t *testing.T) {
	root := t.TempDir()
	writeCLIFile(t, root, "web.spdx.json", cliSPDX23)
	writeCLIFile(t, root, "old.json", `{"bomFormat":"CycloneDX","specVersion":"1.3"}`)
	writeCLIFile(t, root, "package.json", `{"name":"web"}`)
	writeCLIFile(t, root, "sbom.xml", `<?xml version="1.0"?><bom/>`)
	for index := range upload.MaxSBOMFiles + 1 {
		writeCLIFile(t, root, fmt.Sprintf("many/sbom-%02d.json", index), cliSPDX23)
	}
	writeCLIFile(t, root, "a/sbom.json", cliSPDX23)
	writeCLIFile(t, root, "b/sbom.json", cliSPDX23)
	writeCLIFile(t, root, "1-sbom.json", cliSPDX23)
	sbom := filepath.Join(root, "web.spdx.json")

	tests := []struct {
		name string
		args []string
		env  map[string]string
		want string
	}{
		{name: "no credential", args: []string{sbom, "--stream", "web"}, want: ErrSBOMCredentialRequired.Error()},
		{name: "no stream", args: []string{sbom}, env: map[string]string{uploadTokenEnv: "t"}, want: ErrSBOMStreamRequired.Error()},
		{name: "old CycloneDX", args: []string{filepath.Join(root, "old.json"), "--stream", "web", "--token", "t"}, want: "is CycloneDX 1.3"},
		{name: "XML", args: []string{filepath.Join(root, "sbom.xml"), "--stream", "web", "--token", "t"}, want: "is XML"},
		{name: "named file that is not an SBOM", args: []string{filepath.Join(root, "package.json"), "--stream", "web", "--token", "t"}, want: "is not a CycloneDX or SPDX JSON SBOM"},
		{name: "21 files", args: []string{filepath.Join(root, "many"), "--stream", "web", "--token", "t"}, want: "found 21 SBOM files; one upload takes at most 20"},
		{name: "empty glob", args: []string{filepath.Join(root, "*.cdx.json"), "--stream", "web", "--token", "t"}, want: "no CycloneDX or SPDX JSON SBOM matches"},
		{
			name: "names that collide after prefixing",
			args: []string{filepath.Join(root, "a", "sbom.json"), filepath.Join(root, "1-sbom.json"), filepath.Join(root, "b", "sbom.json"), "--stream", "web", "--token", "t"},
			want: "share the name 1-sbom.json",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			clearSBOMEnvironment(t)
			for name, value := range test.env {
				t.Setenv(name, value)
			}

			stdout, stderr, err := executeForTest(t, append([]string{"sbom", "upload", "--api-url", refusingServer(t).URL}, test.args...)...)
			if err == nil || !strings.Contains(stderr, test.want) {
				t.Fatalf("expected %q, got %v %q", test.want, err, stderr)
			}
			if stdout != "" {
				t.Fatalf("expected no stdout, got %q", stdout)
			}
		})
	}
}

func TestSBOMUploadCommandDryRunNeedsNoCredential(t *testing.T) {
	clearSBOMEnvironment(t)
	t.Setenv(githubRepositoryEnv, "acme/web")
	root := t.TempDir()
	writeCLIFile(t, root, "web.cdx.json", cliCycloneDX16)
	writeCLIFile(t, root, "web.spdx.json", cliSPDX23)

	files, err := upload.CollectSBOMFiles([]string{root})
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	built, err := upload.BuildSBOMZip(files)
	if err != nil {
		t.Fatalf("zip: %v", err)
	}

	stdout, stderr, err := executeForTest(t, "sbom", "upload", root, "--dry-run")
	if err != nil {
		t.Fatalf("expected the dry run to succeed, got %v (stderr %q)", err, stderr)
	}

	want := "SBOM upload dry run:\n" +
		"  stream: web\n" +
		"  files:\n" +
		fmt.Sprintf("    - %s (CycloneDX 1.6, %d bytes)\n", filepath.Join(root, "web.cdx.json"), len(cliCycloneDX16)) +
		fmt.Sprintf("    - %s (SPDX 2.3, %d bytes)\n", filepath.Join(root, "web.spdx.json"), len(cliSPDX23)) +
		"  file_count: 2\n" +
		fmt.Sprintf("  zip_size: %d bytes\n", built.SizeBytes) +
		"  zip_sha256: " + built.SHA256 + "\n" +
		"  credential: none (set STACKRADAR_TOKEN or STACKRADAR_INGEST_KEY to upload)\n" +
		"  status: dry-run\n"
	if stdout != want {
		t.Fatalf("stdout = %q, want %q", stdout, want)
	}
}

func TestSBOMUploadCommandDryRunNamesTheRoute(t *testing.T) {
	path := filepath.Join(t.TempDir(), "web.spdx.json")
	writeCLIFile(t, filepath.Dir(path), filepath.Base(path), cliSPDX23)

	tests := []struct {
		name string
		env  map[string]string
		args []string
		want string
	}{
		{name: "token", env: map[string]string{uploadTokenEnv: "secret"}, args: []string{"--api-url", "https://stackradar.test"}, want: "  credential: token\n  api_url: https://stackradar.test\n"},
		{name: "ingest key", env: map[string]string{ingestKeyEnv: "secret", ingestURLEnv: "https://ingest.stackradar.test"}, want: "  file_count: 1\n  credential: ingest key\n  ingest_url: https://ingest.stackradar.test\n"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			clearSBOMEnvironment(t)
			for name, value := range test.env {
				t.Setenv(name, value)
			}

			stdout, stderr, err := executeForTest(t, append([]string{"sbom", "upload", path, "--stream", "web", "--dry-run"}, test.args...)...)
			if err != nil {
				t.Fatalf("expected the dry run to succeed, got %v (stderr %q)", err, stderr)
			}
			if !strings.Contains(stdout, test.want) || strings.Contains(stdout, "secret") {
				t.Fatalf("stdout = %q, want it to contain %q and no credential", stdout, test.want)
			}
			if hasZip := strings.Contains(stdout, "zip_sha256:"); hasZip != (test.name == "token") {
				t.Fatalf("stdout = %q, want zip lines only for a token upload", stdout)
			}
		})
	}
}

func TestResolveSBOMStream(t *testing.T) {
	tests := []struct {
		flag       string
		repository string
		want       string
	}{
		{flag: "api", repository: "acme/web", want: "api"},
		{repository: "acme/web", want: "web"},
		{repository: "web", want: "web"},
		{flag: "  ", repository: "acme/web", want: "web"},
	}

	for _, test := range tests {
		t.Setenv(githubRepositoryEnv, test.repository)

		got, err := resolveSBOMStream(test.flag)
		if err != nil || got != test.want {
			t.Fatalf("resolveSBOMStream(%q) with %q = %q, %v; want %q", test.flag, test.repository, got, err, test.want)
		}
	}

	t.Setenv(githubRepositoryEnv, "acme/")
	if _, err := resolveSBOMStream(""); err != ErrSBOMStreamRequired {
		t.Fatalf("error = %v, want ErrSBOMStreamRequired", err)
	}
}

func TestUploadCommandWarnsWhenTheReceivedUploadIsPending(t *testing.T) {
	bundlePath := filepath.Join(t.TempDir(), "stackradar-upload.zip")
	writeUploadBundleForCLITest(t, bundlePath)

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(writer, `{"upload_id":"run-1","artifact_id":"artifact-1","status":"upload_pending","already_received":true,"upload":null}`)
	}))
	defer server.Close()

	stdout, stderr, err := executeForTest(t, "upload", bundlePath, "--token", "t", "--api-url", server.URL)
	if err != nil {
		t.Fatalf("expected the upload to succeed, got %v (stderr %q)", err, stderr)
	}
	if !strings.HasPrefix(stdout, "Bundle already received:\n") || !strings.Contains(stdout, "  status: upload_pending\n") {
		t.Fatalf("stdout = %q, want the pending upload reported", stdout)
	}
	if want := "warning: another job of this CI run started this upload and has not sent its bundle yet; if that job fails, no bundle is stored for this run\n"; stderr != want {
		t.Fatalf("stderr = %q, want %q", stderr, want)
	}
}

func TestUploadCommandAlwaysSendLeavesOutTheOptIn(t *testing.T) {
	bundlePath := filepath.Join(t.TempDir(), "stackradar-upload.zip")
	writeUploadBundleForCLITest(t, bundlePath)

	var body []byte
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ = io.ReadAll(request.Body)
		writer.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(writer, `{"message":"stop here"}`)
	}))
	defer server.Close()

	_, _, err := executeForTest(t, "upload", bundlePath, "--token", "t", "--api-url", server.URL, "--always-send")
	if err == nil || !strings.Contains(err.Error(), "stop here") {
		t.Fatalf("error = %v, want the server message", err)
	}
	if bytes.Contains(body, []byte("skip_if_already_received")) {
		t.Fatalf("expected no opt-in, got %s", body)
	}
}

func TestUploadCommandReportsABundleAlreadyReceived(t *testing.T) {
	bundlePath := filepath.Join(t.TempDir(), "stackradar-upload.zip")
	writeUploadBundleForCLITest(t, bundlePath)

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/api/ingestions/evidence-uploads" {
			t.Fatalf("unexpected request %s %s", request.Method, request.URL.Path)
		}
		body, _ := io.ReadAll(request.Body)
		if !bytes.Contains(body, []byte(`"skip_if_already_received":true`)) {
			t.Fatalf("expected the opt-in, got %s", body)
		}

		writer.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(writer, `{"upload_id":"run-1","artifact_id":"artifact-1","status":"completed","url":"https://stackradar.com/organizations/acme/projects/web","pull_request_check_id":null,"already_received":true,"upload":null}`)
	}))
	defer server.Close()

	stdout, stderr, err := executeForTest(t, "upload", bundlePath, "--token", "t", "--api-url", server.URL)
	if err != nil {
		t.Fatalf("expected the upload to succeed, got %v (stderr %q)", err, stderr)
	}

	want := "Bundle already received:\n" +
		"  upload_id: run-1\n" +
		"  artifact_id: artifact-1\n" +
		"  status: completed\n" +
		"  url: https://stackradar.com/organizations/acme/projects/web\n"
	if stdout != want {
		t.Fatalf("stdout = %q, want %q", stdout, want)
	}
}
