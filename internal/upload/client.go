package upload

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
)

const bundleContentType = "application/zip"

type UploadOptions struct {
	APIURL        string
	Token         string
	BundlePath    string
	ClientName    string
	ClientVersion string
	Integration   string
	HTTPClient    *http.Client
	Context       *UploadContext
	// SkipIfAlreadyReceived asks the server to answer with the existing upload,
	// instead of taking this bundle, when it already has one from the same CI run attempt.
	SkipIfAlreadyReceived bool
}

type UploadContext struct {
	Purpose     string                    `json:"purpose"`
	Collection  *CollectionContext        `json:"collection,omitempty"`
	PullRequest *PullRequestUploadContext `json:"pull_request,omitempty"`
}

type PullRequestUploadContext struct {
	Number           int                     `json:"number"`
	URL              string                  `json:"url"`
	HeadSHA          string                  `json:"head_sha"`
	HeadRef          string                  `json:"head_ref"`
	HeadRepositoryID string                  `json:"head_repository_id"`
	BaseSHA          string                  `json:"base_sha"`
	BaseRef          string                  `json:"base_ref"`
	DefaultBranch    string                  `json:"default_branch"`
	Changes          []PullRequestFileChange `json:"changes"`
	MergeCommit      *PullRequestMergeCommit `json:"merge_commit,omitempty"`
	Collection       CollectionContext       `json:"collection"`
}

type PullRequestMergeCommit struct {
	ObjectBase64 string `json:"object_base64"`
}

type PullRequestFileChange struct {
	Path         string  `json:"path"`
	PreviousPath *string `json:"previous_path"`
	Status       string  `json:"status"`
}

type CollectionContext struct {
	Complete      bool     `json:"complete"`
	ExpectedPaths []string `json:"expected_paths"`
	Errors        []string `json:"errors"`
	Scope         string   `json:"scope"`
}

type BundleMetadata struct {
	Format      string
	ContentType string
	SizeBytes   int64
	SHA256      string
}

type UploadResult struct {
	UploadID   string
	ArtifactID string
	Status     string
	URL        string
	// AlreadyReceived is true when the server already had this bundle, so it was not sent again.
	AlreadyReceived bool
}

type initializeUploadPayload struct {
	Bundle      initializeBundlePayload   `json:"bundle"`
	Client      initializeClientPayload   `json:"client"`
	Manifest    initializeManifestPayload `json:"manifest"`
	Purpose     string                    `json:"purpose,omitempty"`
	Collection  *CollectionContext        `json:"collection,omitempty"`
	PullRequest *PullRequestUploadContext `json:"pull_request,omitempty"`
	// SkipIfAlreadyReceived asks the server to answer with the existing upload
	// when it already has a bundle from the same CI run.
	SkipIfAlreadyReceived bool `json:"skip_if_already_received,omitempty"`
}

type initializeBundlePayload struct {
	Format      string `json:"format"`
	ContentType string `json:"content_type"`
	SizeBytes   int64  `json:"size_bytes"`
	SHA256      string `json:"sha256"`
}

type initializeClientPayload struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Integration string `json:"integration,omitempty"`
}

type initializeManifestPayload struct {
	SchemaVersion int               `json:"schema_version"`
	Git           BundleManifestGit `json:"git"`
	FilesCount    int               `json:"files_count"`
	SHA256        string            `json:"sha256"`
}

type initializeUploadResponse struct {
	UploadID        string        `json:"upload_id"`
	ArtifactID      string        `json:"artifact_id"`
	Status          string        `json:"status"`
	URL             string        `json:"url"`
	AlreadyReceived bool          `json:"already_received"`
	Upload          *uploadTarget `json:"upload"`
}

type uploadTarget struct {
	Method  string        `json:"method"`
	URL     string        `json:"url"`
	Headers uploadHeaders `json:"headers"`
}

type storeUploadResponse struct {
	UploadID   string `json:"upload_id"`
	ArtifactID string `json:"artifact_id"`
	Status     string `json:"status"`
	URL        string `json:"url"`
}

type uploadHeaders map[string]string

func UploadBundle(options UploadOptions) (UploadResult, error) {
	bundle, err := os.ReadFile(options.BundlePath)
	if err != nil {
		return UploadResult{}, err
	}

	return uploadBundleBytes(options, bundle)
}

func InspectBundle(bundlePath string) (BundleMetadata, error) {
	bundle, err := os.ReadFile(bundlePath)
	if err != nil {
		return BundleMetadata{}, err
	}

	if _, err := readManifestSummaryFromBundle(bundle); err != nil {
		return BundleMetadata{}, err
	}

	return bundleMetadata(bundle), nil
}

func uploadBundleBytes(options UploadOptions, bundle []byte) (UploadResult, error) {
	client := httpClient(options.HTTPClient)

	initialized, err := initializeUpload(client, options, bundle)
	if err != nil {
		return UploadResult{}, err
	}

	if initialized.AlreadyReceived {
		return UploadResult{
			UploadID:        initialized.UploadID,
			ArtifactID:      initialized.ArtifactID,
			Status:          initialized.Status,
			URL:             initialized.URL,
			AlreadyReceived: true,
		}, nil
	}

	stored, err := putSignedZip(client, *initialized.Upload, bundle, userAgent(options), "upload bundle")
	if err != nil {
		return UploadResult{}, err
	}

	return UploadResult{
		UploadID:   stored.UploadID,
		ArtifactID: stored.ArtifactID,
		Status:     stored.Status,
		URL:        stored.URL,
	}, nil
}

func initializeUpload(client *http.Client, options UploadOptions, bundle []byte) (initializeUploadResponse, error) {
	metadata := bundleMetadata(bundle)
	manifest, err := readManifestSummaryFromBundle(bundle)
	if err != nil {
		return initializeUploadResponse{}, err
	}

	payload := initializeUploadPayload{
		Bundle: initializeBundlePayload(metadata),
		Client: initializeClientPayload{
			Name:        options.ClientName,
			Version:     options.ClientVersion,
			Integration: options.Integration,
		},
		Manifest:              initializeManifestPayload(manifest),
		SkipIfAlreadyReceived: options.SkipIfAlreadyReceived,
	}
	if options.Context != nil {
		payload.Purpose = options.Context.Purpose
		payload.Collection = options.Context.Collection
		payload.PullRequest = options.Context.PullRequest
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return initializeUploadResponse{}, err
	}

	accepted := []int{http.StatusCreated}
	if options.SkipIfAlreadyReceived {
		accepted = append(accepted, http.StatusOK)
	}

	var decoded initializeUploadResponse
	status, err := postJSON(client, apiURL(options.APIURL, evidenceUploadsPath), options.Token, userAgent(options), body, &decoded, "initialize upload", accepted...)
	if err != nil {
		return initializeUploadResponse{}, err
	}

	// Only an explicit already_received answer skips the bundle; any other 200 is an error.
	if status == http.StatusOK {
		if !decoded.AlreadyReceived || decoded.UploadID == "" {
			return initializeUploadResponse{}, fmt.Errorf("initialize upload returned HTTP 200 without an existing upload")
		}

		return decoded, nil
	}
	if decoded.AlreadyReceived {
		return initializeUploadResponse{}, fmt.Errorf("initialize upload returned HTTP %d for an upload it already received", status)
	}

	if err := checkUploadTarget("initialize upload", decoded.Upload); err != nil {
		return initializeUploadResponse{}, err
	}

	return decoded, nil
}

// postJSON sends body to url with a bearer credential and decodes the answer
// into decoded when its status is one of accepted. It returns that status.
func postJSON(client *http.Client, url string, credential string, userAgent string, body []byte, decoded any, operation string, accepted ...int) (int, error) {
	request, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	request.Header.Set("Authorization", "Bearer "+credential)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", userAgent)

	return send(client, request, decoded, operation, accepted...)
}

func send(client *http.Client, request *http.Request, decoded any, operation string, accepted ...int) (int, error) {
	response, err := client.Do(request)
	if err != nil {
		return 0, err
	}
	defer func() {
		_ = response.Body.Close()
	}()

	if !slices.Contains(accepted, response.StatusCode) {
		return 0, responseError(operation, response)
	}

	if err := json.NewDecoder(response.Body).Decode(decoded); err != nil {
		return 0, fmt.Errorf("%s: decode response: %w", operation, err)
	}

	return response.StatusCode, nil
}

func checkUploadTarget(operation string, target *uploadTarget) error {
	if target == nil || target.URL == "" {
		return fmt.Errorf("%s did not return an upload URL", operation)
	}
	if strings.ToUpper(target.Method) != http.MethodPut {
		return fmt.Errorf("%s returned unsupported upload method %q", operation, target.Method)
	}

	return nil
}

// putSignedZip sends a zip to the signed URL an initialise call returned.
func putSignedZip(client *http.Client, target uploadTarget, body []byte, userAgent string, operation string) (storeUploadResponse, error) {
	request, err := http.NewRequest(http.MethodPut, target.URL, bytes.NewReader(body))
	if err != nil {
		return storeUploadResponse{}, err
	}
	request.Header.Set("Content-Type", bundleContentType)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", userAgent)
	request.ContentLength = int64(len(body))

	for name, value := range target.Headers {
		request.Header.Set(name, value)
	}

	var decoded storeUploadResponse
	if _, err := send(client, request, &decoded, operation, http.StatusAccepted); err != nil {
		return storeUploadResponse{}, err
	}

	return decoded, nil
}

func userAgent(options UploadOptions) string {
	return options.ClientName + "/" + options.ClientVersion
}

const (
	defaultAPIURL       = "https://stackradar.com"
	evidenceUploadsPath = "/api/ingestions/evidence-uploads"
)

func apiURL(base string, path string) string {
	base = strings.TrimRight(base, "/")
	if base == "" {
		base = defaultAPIURL
	}

	return base + path
}

func responseError(operation string, response *http.Response) error {
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return fmt.Errorf("%s failed with HTTP %d", operation, response.StatusCode)
	}

	var payload struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &payload); err == nil && payload.Message != "" {
		return fmt.Errorf("%s failed with HTTP %d: %s", operation, response.StatusCode, payload.Message)
	}

	return fmt.Errorf("%s failed with HTTP %d", operation, response.StatusCode)
}

func (headers *uploadHeaders) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "[]" || trimmed == "null" {
		*headers = uploadHeaders{}
		return nil
	}

	values := map[string]string{}
	if err := json.Unmarshal(data, &values); err != nil {
		return err
	}

	*headers = uploadHeaders(values)
	return nil
}

func bundleMetadata(bundle []byte) BundleMetadata {
	sum := sha256.Sum256(bundle)

	return BundleMetadata{
		Format:      "zip",
		ContentType: bundleContentType,
		SizeBytes:   int64(len(bundle)),
		SHA256:      hex.EncodeToString(sum[:]),
	}
}
