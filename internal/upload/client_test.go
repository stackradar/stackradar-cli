package upload

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestUploadBundleInitializesAndStoresBundle(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "package.json", "{\"name\":\"radar\"}\n")
	bundle, err := BuildBundle(root, []File{{Path: "package.json", Ecosystem: "npm"}})
	if err != nil {
		t.Fatalf("build bundle: %v", err)
	}
	bundleBytes := bundle.Bytes
	bundlePath := filepath.Join(t.TempDir(), "stackradar.zip")
	if err := os.WriteFile(bundlePath, bundleBytes, 0o644); err != nil {
		t.Fatalf("write bundle: %v", err)
	}

	var serverURL string
	initCalled := false
	storeCalled := false
	previousPath := "package-lock.old.json"
	mergeCommitObject := "dHJ1c3RlZCBtZXJnZSBjb21taXQ="

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/ingestions/evidence-uploads":
			initCalled = true
			assertRequestMethod(t, request, http.MethodPost)
			assertRequestHeader(t, request, "Authorization", "Bearer secret-token")
			assertRequestHeader(t, request, "Content-Type", "application/json")
			assertRequestHeader(t, request, "User-Agent", "stackradar-cli/dev")

			var payload initializeUploadPayload
			if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
				t.Fatalf("decode initialize payload: %v", err)
			}

			wantSHA := sha256.Sum256(bundleBytes)
			if payload.Bundle.Format != "zip" {
				t.Fatalf("bundle format = %q, want zip", payload.Bundle.Format)
			}
			if payload.Bundle.ContentType != "application/zip" {
				t.Fatalf("bundle content type = %q, want application/zip", payload.Bundle.ContentType)
			}
			if payload.Bundle.SizeBytes != int64(len(bundleBytes)) {
				t.Fatalf("bundle size = %d, want %d", payload.Bundle.SizeBytes, len(bundleBytes))
			}
			if payload.Bundle.SHA256 != hex.EncodeToString(wantSHA[:]) {
				t.Fatalf("bundle sha256 = %q, want %q", payload.Bundle.SHA256, hex.EncodeToString(wantSHA[:]))
			}
			if payload.Client.Name != "stackradar-cli" {
				t.Fatalf("client name = %q, want stackradar-cli", payload.Client.Name)
			}
			if payload.Client.Version != "dev" {
				t.Fatalf("client version = %q, want dev", payload.Client.Version)
			}
			if payload.Client.Integration != "stackradar-action@v1" {
				t.Fatalf("client integration = %q, want stackradar-action@v1", payload.Client.Integration)
			}
			if payload.Manifest.SchemaVersion != 1 {
				t.Fatalf("manifest schema version = %d, want 1", payload.Manifest.SchemaVersion)
			}
			if !payload.SkipIfAlreadyReceived {
				t.Fatal("expected the initialize payload to opt in to already received")
			}
			if payload.Manifest.FilesCount != 1 {
				t.Fatalf("manifest file count = %d, want 1", payload.Manifest.FilesCount)
			}
			if payload.Manifest.SHA256 == "" {
				t.Fatal("expected manifest sha256 to be populated")
			}
			if payload.Purpose != "pull_request" || payload.PullRequest == nil {
				t.Fatalf("pull request context = %#v, want attached context", payload.PullRequest)
			}
			if payload.Collection == nil || payload.Collection.Scope != "." || len(payload.Collection.ExpectedPaths) != 1 {
				t.Fatalf("collection context = %#v, want scoped inventory contract", payload.Collection)
			}
			if payload.PullRequest.Changes[0].PreviousPath == nil || *payload.PullRequest.Changes[0].PreviousPath != previousPath {
				t.Fatalf("previous path = %#v, want %q", payload.PullRequest.Changes[0].PreviousPath, previousPath)
			}
			if payload.PullRequest.MergeCommit == nil || payload.PullRequest.MergeCommit.ObjectBase64 != mergeCommitObject {
				t.Fatalf("merge commit = %#v, want forwarded proof", payload.PullRequest.MergeCommit)
			}

			writer.Header().Set("Content-Type", "application/json")
			writer.WriteHeader(http.StatusCreated)
			if _, err := writer.Write([]byte(`{
				"upload_id": "run-123",
				"artifact_id": "artifact-456",
				"status": "upload_pending",
				"upload": {
					"method": "PUT",
					"url": "` + serverURL + `/signed-upload",
					"headers": {"X-Upload-Token": "target-token"},
					"expires_at": "2026-07-06T12:00:00Z"
				}
			}`)); err != nil {
				t.Fatalf("write initialize response: %v", err)
			}

		case "/signed-upload":
			storeCalled = true
			assertRequestMethod(t, request, http.MethodPut)
			assertRequestHeader(t, request, "Content-Type", "application/zip")
			assertRequestHeader(t, request, "X-Upload-Token", "target-token")
			assertRequestHeader(t, request, "User-Agent", "stackradar-cli/dev")
			if request.ContentLength != int64(len(bundleBytes)) {
				t.Fatalf("content length = %d, want %d", request.ContentLength, len(bundleBytes))
			}

			body, err := io.ReadAll(request.Body)
			if err != nil {
				t.Fatalf("read upload body: %v", err)
			}
			if string(body) != string(bundleBytes) {
				t.Fatalf("upload body = %q, want %q", string(body), string(bundleBytes))
			}

			writer.Header().Set("Content-Type", "application/json")
			writer.WriteHeader(http.StatusAccepted)
			if _, err := writer.Write([]byte(`{
				"upload_id": "run-123",
				"artifact_id": "artifact-456",
				"status": "processing",
				"url": "https://stackradar.com/organizations/acme/projects/web"
			}`)); err != nil {
				t.Fatalf("write store response: %v", err)
			}

		default:
			t.Fatalf("unexpected request path %s", request.URL.Path)
		}
	}))
	defer server.Close()
	serverURL = server.URL

	result, err := UploadBundle(UploadOptions{
		APIURL:     server.URL,
		Token:      "secret-token",
		BundlePath: bundlePath,
		Context: &UploadContext{
			Purpose: "pull_request",
			Collection: &CollectionContext{
				Complete: true, ExpectedPaths: []string{"package.json"}, Errors: []string{}, Scope: ".",
			},
			PullRequest: &PullRequestUploadContext{
				Number:      42,
				Changes:     []PullRequestFileChange{{Path: "package-lock.json", PreviousPath: &previousPath, Status: "renamed"}},
				MergeCommit: &PullRequestMergeCommit{ObjectBase64: mergeCommitObject},
				Collection:  CollectionContext{Complete: true, ExpectedPaths: []string{"package.json"}, Errors: []string{}, Scope: "."},
			},
		},
		ClientName:    "stackradar-cli",
		ClientVersion: "dev",
		Integration:   "stackradar-action@v1",
		HTTPClient:    server.Client(),

		SkipIfAlreadyReceived: true,
	})

	if err != nil {
		t.Fatalf("expected upload to succeed, got %v", err)
	}

	if !initCalled {
		t.Fatal("expected initialize request")
	}
	if !storeCalled {
		t.Fatal("expected bundle store request")
	}
	if result.UploadID != "run-123" {
		t.Fatalf("upload ID = %q, want run-123", result.UploadID)
	}
	if result.ArtifactID != "artifact-456" {
		t.Fatalf("artifact ID = %q, want artifact-456", result.ArtifactID)
	}
	if result.Status != "processing" {
		t.Fatalf("status = %q, want processing", result.Status)
	}
	if result.URL != "https://stackradar.com/organizations/acme/projects/web" {
		t.Fatalf("URL = %q, want the project page", result.URL)
	}
}

func TestUploadBundleSignedUploadHeadersOverrideUserAgent(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "package.json", "{}\n")
	bundle, err := BuildBundle(root, []File{{Path: "package.json", Ecosystem: "npm"}})
	if err != nil {
		t.Fatalf("build bundle: %v", err)
	}
	bundlePath := filepath.Join(t.TempDir(), "stackradar.zip")
	if err := os.WriteFile(bundlePath, bundle.Bytes, 0o644); err != nil {
		t.Fatalf("write bundle: %v", err)
	}

	var serverURL string
	storeCalled := false
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/ingestions/evidence-uploads":
			assertRequestHeader(t, request, "User-Agent", "stackradar-cli/dev")
			writer.WriteHeader(http.StatusCreated)
			if _, err := writer.Write([]byte(`{
				"upload_id": "run-123",
				"upload": {
					"method": "PUT",
					"url": "` + serverURL + `/signed-upload",
					"headers": {"User-Agent": "signed-agent"}
				}
			}`)); err != nil {
				t.Fatalf("write initialize response: %v", err)
			}

		case "/signed-upload":
			storeCalled = true
			assertRequestHeader(t, request, "User-Agent", "signed-agent")
			writer.WriteHeader(http.StatusAccepted)
			if _, err := writer.Write([]byte(`{"upload_id": "run-123", "status": "processing"}`)); err != nil {
				t.Fatalf("write store response: %v", err)
			}

		default:
			t.Fatalf("unexpected request path %s", request.URL.Path)
		}
	}))
	defer server.Close()
	serverURL = server.URL

	result, err := UploadBundle(UploadOptions{
		APIURL:        server.URL,
		Token:         "secret-token",
		BundlePath:    bundlePath,
		ClientName:    "stackradar-cli",
		ClientVersion: "dev",
		HTTPClient:    server.Client(),
	})
	if err != nil {
		t.Fatalf("expected upload to succeed, got %v", err)
	}
	if !storeCalled {
		t.Fatal("expected bundle store request")
	}
	if result.URL != "" {
		t.Fatalf("URL = %q, want empty when the server sends none", result.URL)
	}
}

func TestUploadBundleOmitsEmptyIntegration(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "package.json", "{}\n")
	bundle, err := BuildBundle(root, []File{{Path: "package.json", Ecosystem: "npm"}})
	if err != nil {
		t.Fatalf("build bundle: %v", err)
	}
	bundlePath := filepath.Join(t.TempDir(), "stackradar.zip")
	if err := os.WriteFile(bundlePath, bundle.Bytes, 0o644); err != nil {
		t.Fatalf("write bundle: %v", err)
	}

	var client map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		assertRequestMethod(t, request, http.MethodPost)
		assertRequestHeader(t, request, "User-Agent", "stackradar-cli/1.2.3")

		var payload struct {
			Client map[string]any `json:"client"`
		}
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Fatalf("decode initialize payload: %v", err)
		}
		client = payload.Client

		writer.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()

	_, err = UploadBundle(UploadOptions{
		APIURL:        server.URL,
		Token:         "secret-token",
		BundlePath:    bundlePath,
		ClientName:    "stackradar-cli",
		ClientVersion: "1.2.3",
		HTTPClient:    server.Client(),
	})
	if err == nil {
		t.Fatal("expected upload error")
	}

	if client["name"] != "stackradar-cli" || client["version"] != "1.2.3" {
		t.Fatalf("client = %#v, want name and version", client)
	}
	if _, ok := client["integration"]; ok {
		t.Fatalf("client = %#v, want no integration key", client)
	}
}

func TestUploadBundleReturnsInitializeErrorWithoutTokenLeak(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "package.json", "{}\n")
	bundle, err := BuildBundle(root, []File{{Path: "package.json", Ecosystem: "npm"}})
	if err != nil {
		t.Fatalf("build bundle: %v", err)
	}
	bundlePath := filepath.Join(t.TempDir(), "stackradar.zip")
	if err := os.WriteFile(bundlePath, bundle.Bytes, 0o644); err != nil {
		t.Fatalf("write bundle: %v", err)
	}

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		assertRequestMethod(t, request, http.MethodPost)
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(http.StatusForbidden)
		if _, err := writer.Write([]byte(`{"message":"GitHub organization is not connected to StackRadar."}`)); err != nil {
			t.Fatalf("write initialize response: %v", err)
		}
	}))
	defer server.Close()

	_, err = UploadBundle(UploadOptions{
		APIURL:        server.URL,
		Token:         "secret-token",
		BundlePath:    bundlePath,
		ClientName:    "stackradar-cli",
		ClientVersion: "dev",
		HTTPClient:    server.Client(),
	})

	if err == nil {
		t.Fatal("expected upload error")
	}

	message := err.Error()
	if !strings.Contains(message, "403") {
		t.Fatalf("expected error to include status code, got %q", message)
	}
	if !strings.Contains(message, "GitHub organization is not connected to StackRadar.") {
		t.Fatalf("expected error to include server message, got %q", message)
	}
	if strings.Contains(message, "secret-token") {
		t.Fatalf("expected error not to leak token, got %q", message)
	}
}

func TestInspectBundleReturnsUploadMetadata(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, root, "package.json", "{}\n")
	bundle, err := BuildBundle(root, []File{{Path: "package.json", Ecosystem: "npm"}})
	if err != nil {
		t.Fatalf("build bundle: %v", err)
	}
	bundleBytes := bundle.Bytes
	bundlePath := filepath.Join(t.TempDir(), "stackradar.zip")
	if err := os.WriteFile(bundlePath, bundleBytes, 0o644); err != nil {
		t.Fatalf("write bundle: %v", err)
	}

	metadata, err := InspectBundle(bundlePath)

	if err != nil {
		t.Fatalf("expected inspect bundle to succeed, got %v", err)
	}

	wantSHA := sha256.Sum256(bundleBytes)
	if metadata.Format != "zip" {
		t.Fatalf("format = %q, want zip", metadata.Format)
	}
	if metadata.ContentType != "application/zip" {
		t.Fatalf("content type = %q, want application/zip", metadata.ContentType)
	}
	if metadata.SizeBytes != int64(len(bundleBytes)) {
		t.Fatalf("size = %d, want %d", metadata.SizeBytes, len(bundleBytes))
	}
	if metadata.SHA256 != hex.EncodeToString(wantSHA[:]) {
		t.Fatalf("sha256 = %q, want %q", metadata.SHA256, hex.EncodeToString(wantSHA[:]))
	}
}

func TestInspectBundleRejectsMissingManifest(t *testing.T) {
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	if err := addBundleEntry(writer, "package.json", []byte("{}\n")); err != nil {
		t.Fatalf("add bundle entry: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close bundle: %v", err)
	}

	bundlePath := filepath.Join(t.TempDir(), "stackradar.zip")
	if err := os.WriteFile(bundlePath, buffer.Bytes(), 0o644); err != nil {
		t.Fatalf("write bundle: %v", err)
	}

	_, err := InspectBundle(bundlePath)

	if err == nil {
		t.Fatal("expected missing manifest error")
	}
	if !strings.Contains(err.Error(), BundleManifestPath) {
		t.Fatalf("expected error to mention %s, got %q", BundleManifestPath, err.Error())
	}
}

func TestInspectBundleChecksTheManifestSize(t *testing.T) {
	manifest := `{"schema_version":1,"git":{},"files":[]}`
	for _, size := range []int{MaxManifestBytes, MaxManifestBytes + 1} {
		padded := manifest + strings.Repeat(" ", size-len(manifest)-1) + "\n"
		bundlePath := filepath.Join(t.TempDir(), "stackradar.zip")
		if err := os.WriteFile(bundlePath, zipWithManifest(t, padded), 0o644); err != nil {
			t.Fatalf("write bundle: %v", err)
		}

		_, err := InspectBundle(bundlePath)

		if size <= MaxManifestBytes && err != nil {
			t.Fatalf("manifest of %d bytes: expected inspect bundle to succeed, got %v", size, err)
		}
		if size > MaxManifestBytes && (err == nil || !strings.Contains(err.Error(), "-byte limit")) {
			t.Fatalf("manifest of %d bytes: err = %v, want the size limit error", size, err)
		}
	}
}

func TestUploadBundleRefusesAnOversizedManifestBeforeAnyRequest(t *testing.T) {
	manifest := `{"schema_version":1,"git":{},"files":[]}`
	padded := manifest + strings.Repeat(" ", MaxManifestBytes-len(manifest)) + "\n"
	bundlePath := filepath.Join(t.TempDir(), "stackradar.zip")
	if err := os.WriteFile(bundlePath, zipWithManifest(t, padded), 0o644); err != nil {
		t.Fatalf("write bundle: %v", err)
	}

	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		requests++
		writer.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	_, err := UploadBundle(UploadOptions{APIURL: server.URL, Token: "secret-token", BundlePath: bundlePath})

	if err == nil || !strings.Contains(err.Error(), "-byte limit") {
		t.Fatalf("err = %v, want the size limit error", err)
	}
	if requests != 0 {
		t.Fatalf("requests = %d, want none", requests)
	}
}

func assertRequestMethod(t *testing.T, request *http.Request, method string) {
	t.Helper()

	if request.Method != method {
		t.Fatalf("method = %s, want %s", request.Method, method)
	}
}

func assertRequestHeader(t *testing.T, request *http.Request, name string, value string) {
	t.Helper()

	if got := request.Header.Get(name); got != value {
		t.Fatalf("%s header = %q, want %q", name, got, value)
	}
}

func TestUploadBundleSkipsTheBundleTheServerAlreadyReceived(t *testing.T) {
	bundlePath := writeClientTestBundle(t)

	var unexpected atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/api/ingestions/evidence-uploads" {
			unexpected.Add(1)
			writer.WriteHeader(http.StatusNotFound)
			return
		}

		var payload map[string]any
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Fatalf("decode initialize payload: %v", err)
		}
		if payload["skip_if_already_received"] != true {
			t.Fatalf("skip_if_already_received = %#v, want true", payload["skip_if_already_received"])
		}

		writer.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(writer, `{"upload_id":"run-1","artifact_id":"artifact-1","status":"completed","url":"https://stackradar.com/x","pull_request_check_id":null,"already_received":true,"upload":null}`)
	}))
	defer server.Close()

	result, err := UploadBundle(UploadOptions{APIURL: server.URL, Token: "t", BundlePath: bundlePath, ClientName: "stackradar-cli", ClientVersion: "dev", SkipIfAlreadyReceived: true})
	if err != nil {
		t.Fatalf("expected upload to succeed, got %v", err)
	}
	if got := unexpected.Load(); got != 0 {
		t.Fatalf("expected only the initialize request, got %d more", got)
	}
	want := UploadResult{UploadID: "run-1", ArtifactID: "artifact-1", Status: "completed", URL: "https://stackradar.com/x", AlreadyReceived: true}
	if result != want {
		t.Fatalf("result = %+v, want %+v", result, want)
	}
}

func TestUploadBundleRefusesAnAmbiguousInitializeAnswer(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{
			name:   "200 without already_received",
			status: http.StatusOK,
			body:   `{"upload_id":"run-1","status":"completed","upload":null}`,
			want:   "initialize upload returned HTTP 200 without an existing upload",
		},
		{
			name:   "200 with already_received false",
			status: http.StatusOK,
			body:   `{"upload_id":"run-1","already_received":false,"upload":{"method":"PUT","url":"https://example.test/put","headers":{}}}`,
			want:   "initialize upload returned HTTP 200 without an existing upload",
		},
		{
			name:   "201 with already_received",
			status: http.StatusCreated,
			body:   `{"upload_id":"run-1","already_received":true,"upload":null}`,
			want:   "initialize upload returned HTTP 201 for an upload it already received",
		},
		{
			name:   "201 without an upload",
			status: http.StatusCreated,
			body:   `{"upload_id":"run-1","already_received":false,"upload":null}`,
			want:   "initialize upload did not return an upload URL",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			bundlePath := writeClientTestBundle(t)
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.URL.Path != "/api/ingestions/evidence-uploads" {
					t.Fatalf("unexpected request %s %s", request.Method, request.URL.Path)
				}
				writer.WriteHeader(test.status)
				_, _ = io.WriteString(writer, test.body)
			}))
			defer server.Close()

			_, err := UploadBundle(UploadOptions{APIURL: server.URL, Token: "t", BundlePath: bundlePath, SkipIfAlreadyReceived: true})
			if err == nil || err.Error() != test.want {
				t.Fatalf("error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestUploadBundleWithoutTheOptInRefusesAnAlreadyReceivedAnswer(t *testing.T) {
	bundlePath := writeClientTestBundle(t)

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var payload map[string]any
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Errorf("decode initialize payload: %v", err)
		}
		if _, ok := payload["skip_if_already_received"]; ok {
			t.Errorf("expected no skip_if_already_received, got %#v", payload["skip_if_already_received"])
		}

		writer.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(writer, `{"upload_id":"run-1","status":"succeeded","already_received":true,"upload":null}`)
	}))
	defer server.Close()

	_, err := UploadBundle(UploadOptions{APIURL: server.URL, Token: "t", BundlePath: bundlePath})
	if err == nil || err.Error() != "initialize upload failed with HTTP 200" {
		t.Fatalf("error = %v, want the 200 refused", err)
	}
}

func writeClientTestBundle(t *testing.T) string {
	t.Helper()

	root := t.TempDir()
	writeTestFile(t, root, "package.json", "{}\n")
	bundle, err := BuildBundle(root, []File{{Path: "package.json", Ecosystem: "npm"}})
	if err != nil {
		t.Fatalf("build bundle: %v", err)
	}
	bundlePath := filepath.Join(t.TempDir(), "stackradar.zip")
	if err := os.WriteFile(bundlePath, bundle.Bytes, 0o644); err != nil {
		t.Fatalf("write bundle: %v", err)
	}

	return bundlePath
}
