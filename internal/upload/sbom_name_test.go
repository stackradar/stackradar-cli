package upload

import (
	"path/filepath"
	"testing"
)

func TestSBOMStreamName(t *testing.T) {
	tests := []struct {
		name     string
		document string
		want     string
	}{
		{
			name:     "CycloneDX container image with a tag",
			document: `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"container","name":"rockylinux:9.2"}}}`,
			want:     "rockylinux",
		},
		{
			name:     "container type in another case",
			document: `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"Container","name":"alpine:3.20"}}}`,
			want:     "alpine",
		},
		{
			name:     "CycloneDX application keeps its name",
			document: `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","name":"web-api"}}}`,
			want:     "web-api",
		},
		{
			name:     "a colon outside a container image stays",
			document: `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","name":"acme:api"}}}`,
			want:     "acme:api",
		},
		{
			name:     "CycloneDX group",
			document: `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"library","group":" com.acme ","name":" api "}}}`,
			want:     "com.acme/api",
		},
		{
			name:     "empty CycloneDX group",
			document: `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"group":"  ","name":"api"}}}`,
			want:     "api",
		},
		{
			name:     "registry port stays",
			document: `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"container","name":"registry:5000/acme/api:1.2"}}}`,
			want:     "registry:5000/acme/api",
		},
		{
			name:     "registry port without a tag stays",
			document: `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"container","name":"registry:5000/acme/api"}}}`,
			want:     "registry:5000/acme/api",
		},
		{
			name:     "digest and tag",
			document: `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"container","name":"acme/api:1.2@sha256:0123456789abcdef"}}}`,
			want:     "acme/api",
		},
		{
			name:     "image scanned by its ID",
			document: `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"container","name":"sha256:0123456789ABCDEF"}}}`,
			want:     "",
		},
		{
			name:     "uppercase is lowercased",
			document: `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"container","name":" Acme/API:Latest "}}}`,
			want:     "acme/api",
		},
		{
			name:     "SPDX container image described by documentDescribes",
			document: `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"nginx:1.27.0","documentDescribes":["SPDXRef-Image"],"packages":[{"SPDXID":"SPDXRef-Image","name":"nginx:1.27.0","primaryPackagePurpose":"CONTAINER"}]}`,
			want:     "nginx",
		},
		{
			name:     "SPDX container image described by a relationship",
			document: `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"nginx:1.27.0","packages":[{"SPDXID":"SPDXRef-Image","primaryPackagePurpose":"container"}],"relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-Image"}]}`,
			want:     "nginx",
		},
		{
			name:     "SPDX relationship from the default document ID",
			document: `{"spdxVersion":"SPDX-2.3","name":"nginx:1.27.0","packages":[{"SPDXID":"SPDXRef-Image","primaryPackagePurpose":"CONTAINER"}],"relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"describes","relatedSpdxElement":"SPDXRef-Image"}]}`,
			want:     "nginx",
		},
		{
			name:     "SPDX container package the document does not describe",
			document: `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"nginx:1.27.0","documentDescribes":["SPDXRef-App"],"packages":[{"SPDXID":"SPDXRef-Image","primaryPackagePurpose":"CONTAINER"}]}`,
			want:     "nginx:1.27.0",
		},
		{
			name:     "SPDX document name",
			document: `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"Web-App","packages":[]}`,
			want:     "web-app",
		},
		{
			name:     "GitHub dependency graph export",
			document: `{"sbom":{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"com.github.acme/web","packages":[]}}`,
			want:     "com.github.acme/web",
		},
		{
			name:     "byte order mark",
			document: "\uFEFF" + `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"container","name":"rockylinux:9.2"}}}`,
			want:     "rockylinux",
		},
		{
			name:     "no name",
			document: `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`,
			want:     "",
		},
		{
			name:     "component name of another type falls back to the SPDX name",
			document: `{"spdxVersion":"SPDX-2.3","name":"web","metadata":{"component":{"name":7}}}`,
			want:     "web",
		},
		{
			name:     "null component name",
			document: `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"name":null}}}`,
			want:     "",
		},
		{
			name:     "values of other JSON types read as missing",
			document: `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":["container"],"group":5,"name":"acme:api"}}}`,
			want:     "acme:api",
		},
		{
			name:     "SPDX fields of other JSON types",
			document: `{"spdxVersion":"SPDX-2.3","SPDXID":4,"name":"nginx:1","documentDescribes":"SPDXRef-Image","packages":{"SPDXID":"SPDXRef-Image"},"relationships":[3]}`,
			want:     "nginx:1",
		},
		{
			name:     "SPDX version that is not a string",
			document: `{"spdxVersion":2.3,"name":"web"}`,
			want:     "",
		},
		{
			name:     "not an object",
			document: `["web"]`,
			want:     "",
		},
		{
			name:     "does not decode",
			document: `{"bomFormat":"CycloneDX",`,
			want:     "",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "sbom.json")
			writeTestFile(t, filepath.Dir(path), filepath.Base(path), test.document)

			if got := SBOMStreamName(path); got != test.want {
				t.Fatalf("SBOMStreamName() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestSBOMStreamNameOfAMissingFile(t *testing.T) {
	if got := SBOMStreamName(filepath.Join(t.TempDir(), "missing.json")); got != "" {
		t.Fatalf("SBOMStreamName() = %q, want none", got)
	}
}
