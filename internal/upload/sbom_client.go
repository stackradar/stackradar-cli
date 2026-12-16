package upload

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"path/filepath"
	"strings"
)

const (
	// DefaultIngestURL is where Ingest Key uploads go unless told otherwise.
	DefaultIngestURL = "https://ingest.stackradar.com"

	sbomUploadsPath       = "/api/ingestions/sbom-uploads"
	ingestSBOMUploadsPath = "/v1/sbom-uploads"
)

// SBOMUploadOptions configures an upload of SBOM files authenticated with a CI token.
type SBOMUploadOptions struct {
	APIURL        string
	Token         string
	Stream        string
	Zip           SBOMZip
	ClientName    string
	ClientVersion string
	HTTPClient    *http.Client
}

// SBOMUploadResult is the server's answer to an SBOM upload.
type SBOMUploadResult struct {
	UploadID string
	Status   string
	URL      string
}

type initializeSBOMUploadPayload struct {
	Stream    string `json:"stream"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256"`
	FileCount int    `json:"file_count"`
}

type initializeSBOMUploadResponse struct {
	UploadID string        `json:"upload_id"`
	Upload   *uploadTarget `json:"upload"`
}

// UploadSBOMZip sends a zip of SBOM files as one upload into one stream.
func UploadSBOMZip(options SBOMUploadOptions) (SBOMUploadResult, error) {
	client := httpClient(options.HTTPClient)
	agent := options.ClientName + "/" + options.ClientVersion

	body, err := json.Marshal(initializeSBOMUploadPayload{
		Stream:    options.Stream,
		SizeBytes: options.Zip.SizeBytes,
		SHA256:    options.Zip.SHA256,
		FileCount: len(options.Zip.Entries),
	})
	if err != nil {
		return SBOMUploadResult{}, err
	}

	var initialized initializeSBOMUploadResponse
	if _, err := postJSON(client, apiURL(options.APIURL, sbomUploadsPath), options.Token, agent, body, &initialized, "initialize SBOM upload", http.StatusCreated); err != nil {
		return SBOMUploadResult{}, err
	}
	if err := checkUploadTarget("initialize SBOM upload", initialized.Upload); err != nil {
		return SBOMUploadResult{}, err
	}

	stored, err := putSignedZip(client, *initialized.Upload, options.Zip.Bytes, agent, "upload SBOM files")
	if err != nil {
		return SBOMUploadResult{}, err
	}

	return SBOMUploadResult{UploadID: stored.UploadID, Status: stored.Status, URL: stored.URL}, nil
}

// IngestKeySBOMUploadOptions configures an upload of one SBOM file authenticated with an Ingest Key.
type IngestKeySBOMUploadOptions struct {
	IngestURL string
	IngestKey string
	Stream    string
	// ArtifactID names the build the SBOM describes, such as an image digest; empty sends none.
	ArtifactID    string
	File          SBOMFile
	ClientName    string
	ClientVersion string
	HTTPClient    *http.Client
}

// UploadSBOMWithIngestKey sends one SBOM file into a stream.
func UploadSBOMWithIngestKey(options IngestKeySBOMUploadOptions) (SBOMUploadResult, error) {
	client := httpClient(options.HTTPClient)

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.WriteField("stream", options.Stream); err != nil {
		return SBOMUploadResult{}, err
	}
	if options.ArtifactID != "" {
		if err := writer.WriteField("artifact_id", options.ArtifactID); err != nil {
			return SBOMUploadResult{}, err
		}
	}
	part, err := writer.CreateFormFile("sbom", filepath.Base(options.File.Path))
	if err != nil {
		return SBOMUploadResult{}, err
	}
	contents, err := readSBOMFile(options.File.Path)
	if err != nil {
		return SBOMUploadResult{}, err
	}
	if _, err := part.Write(contents); err != nil {
		return SBOMUploadResult{}, err
	}
	if err := writer.Close(); err != nil {
		return SBOMUploadResult{}, err
	}

	base := strings.TrimRight(options.IngestURL, "/")
	if base == "" {
		base = DefaultIngestURL
	}
	request, err := http.NewRequest(http.MethodPost, base+ingestSBOMUploadsPath, &body)
	if err != nil {
		return SBOMUploadResult{}, err
	}
	request.Header.Set("Authorization", "Bearer "+options.IngestKey)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", options.ClientName+"/"+options.ClientVersion)

	var decoded struct {
		UploadID string `json:"upload_id"`
		URL      string `json:"url"`
	}
	if _, err := send(client, request, &decoded, "upload SBOM", http.StatusAccepted); err != nil {
		return SBOMUploadResult{}, err
	}

	return SBOMUploadResult{UploadID: decoded.UploadID, URL: decoded.URL}, nil
}

func httpClient(client *http.Client) *http.Client {
	if client == nil {
		return http.DefaultClient
	}

	return client
}
