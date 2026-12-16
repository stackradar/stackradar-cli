package upload

import (
	"strings"
	"testing"
)

func FuzzExtractGitHubActionsUses(f *testing.F) {
	f.Add([]byte("jobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n  call:\n    uses: org/repo/.github/workflows/w.yml@main\n"), true)
	f.Add([]byte("runs:\n  using: composite\n  steps:\n    - uses: ./local\n"), false)
	f.Add([]byte("x: &a {uses: a@v1}\njobs:\n  j: {steps: [*a, *a]}\n"), true)
	f.Add([]byte("jobs: [\n"), true)
	f.Add([]byte("---\njobs: {}\n---\n: :\n"), true)

	f.Fuzz(func(t *testing.T, contents []byte, workflow bool) {
		if len(contents) > MaxGitHubActionsFileBytes {
			t.Skip()
		}

		kind := GitHubActionsAction
		if workflow {
			kind = GitHubActionsWorkflow
		}

		got := extractGitHubActionsUses("file.yml", kind, contents)

		if got.Uses == nil {
			t.Fatal("Uses is nil; want an empty list")
		}
		if got.ParseError && (len(got.Uses) != 0 || len(got.Warnings) == 0) {
			t.Fatalf("parse error with %d uses and warnings %#v; want no uses and a warning", len(got.Uses), got.Warnings)
		}
		if len(got.Uses) > MaxGitHubActionsUsesPerFile {
			t.Fatalf("%d uses; want at most %d", len(got.Uses), MaxGitHubActionsUsesPerFile)
		}
		for _, uses := range got.Uses {
			if len(uses) > MaxGitHubActionsUsesBytes {
				t.Fatalf("uses value of %d bytes; want at most %d", len(uses), MaxGitHubActionsUsesBytes)
			}
		}
	})
}

func FuzzSniffSBOM(f *testing.F) {
	f.Add([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`))
	f.Add([]byte(`{"spdxVersion":"SPDX-2.3"}`))
	f.Add([]byte(`{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld"}`))
	f.Add([]byte("\xef\xbb\xbf<bom/>"))
	f.Add([]byte("SPDXVersion: SPDX-2.3\n"))

	f.Fuzz(func(t *testing.T, head []byte) {
		got := SniffSBOM(head)

		switch got.Status {
		case SBOMUnknown:
			if got.Format != "" {
				t.Fatalf("unknown file with format %q; want none", got.Format)
			}
		case SBOMAccepted, SBOMUnsupported:
			if got.Format == "" {
				t.Fatalf("status %d without a format", got.Status)
			}
		default:
			t.Fatalf("status %d; want a known status", got.Status)
		}
	})
}

func FuzzSBOMStreamName(f *testing.F) {
	f.Add([]byte(`{"bomFormat":"CycloneDX","metadata":{"component":{"type":"container","name":"Registry:5000/Acme/API:1.2@sha256:ab"}}}`))
	f.Add([]byte(`{"bomFormat":"CycloneDX","metadata":{"component":{"group":" acme ","name":"api"}}}`))
	f.Add([]byte(`{"sbom":{"spdxVersion":"SPDX-2.3","name":"acme/api"}}`))
	f.Add([]byte(`{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"alpine:3.20","relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"p"}],"packages":[{"SPDXID":"p","primaryPackagePurpose":"CONTAINER"}]}`))
	f.Add([]byte(`{"metadata":null}`))

	f.Fuzz(func(t *testing.T, contents []byte) {
		got := sbomStreamName(contents)

		if got != strings.TrimSpace(got) {
			t.Fatalf("name %q has surrounding space", got)
		}
		if got != strings.ToLower(got) {
			t.Fatalf("name %q is not lowercase", got)
		}
	})
}
