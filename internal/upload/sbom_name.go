package upload

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
)

// jsonObject holds one level of an untrusted JSON document. Lookups of a
// missing key, or of a value of another JSON type, read as missing.
type jsonObject map[string]json.RawMessage

var imageIDPattern = regexp.MustCompile(`(?i)^sha(?:256|512):[0-9a-f]+$`)

// SBOMStreamName reads the name of an SBOM's root component, to name a stream
// after it: CycloneDX metadata.component (group/name when it has a group) or
// the SPDX document name, also inside GitHub's dependency graph export. A
// container image's tag or digest is left out, since it changes with every
// build. The name is trimmed and lowercased; it is empty when the file has none
// or cannot be read.
func SBOMStreamName(path string) string {
	contents, err := readSBOMFile(path)
	if err != nil {
		return ""
	}

	return sbomStreamName(contents)
}

func sbomStreamName(contents []byte) string {
	var document jsonObject
	if err := json.Unmarshal(bytes.TrimPrefix(contents, []byte("\uFEFF")), &document); err != nil {
		return ""
	}

	sbom := document
	if githubExport := document.object("sbom"); githubExport.has("spdxVersion") {
		sbom = githubExport
	}

	name := ""
	containerImage := false
	component := sbom.object("metadata").object("component")
	if componentName, ok := component.string("name"); ok {
		name = componentName
		if group, ok := component.string("group"); ok && strings.TrimSpace(group) != "" {
			name = strings.TrimSpace(group) + "/" + strings.TrimSpace(componentName)
		}
		containerImage = equalsIgnoringCase(component, "type", "container")
	} else if _, ok := sbom.string("spdxVersion"); ok {
		name, _ = sbom.string("name")
		containerImage = describesContainerImage(sbom)
	}

	if containerImage {
		name = imageNameWithoutTag(name)
	}

	return strings.ToLower(strings.TrimSpace(name))
}

// describesContainerImage reports whether an SPDX document describes a package
// whose primary purpose is a container image, as Trivy and Syft write it.
func describesContainerImage(sbom jsonObject) bool {
	documentID, ok := sbom.string("SPDXID")
	if !ok {
		documentID = "SPDXRef-DOCUMENT"
	}

	described := map[string]bool{}
	for _, raw := range sbom.array("documentDescribes") {
		var id string
		if json.Unmarshal(raw, &id) == nil {
			described[id] = true
		}
	}
	for _, raw := range sbom.array("relationships") {
		relationship := asJSONObject(raw)
		element, _ := relationship.string("spdxElementId")
		related, ok := relationship.string("relatedSpdxElement")
		if ok && element == documentID && equalsIgnoringCase(relationship, "relationshipType", "DESCRIBES") {
			described[related] = true
		}
	}

	for _, raw := range sbom.array("packages") {
		spdxPackage := asJSONObject(raw)
		id, ok := spdxPackage.string("SPDXID")
		if ok && described[id] && equalsIgnoringCase(spdxPackage, "primaryPackagePurpose", "CONTAINER") {
			return true
		}
	}

	return false
}

// imageNameWithoutTag drops a container image reference's digest, then its
// tag, keeping a registry port: registry:5000/acme/api:1.2 is
// registry:5000/acme/api. An image scanned by its ID has no name.
func imageNameWithoutTag(reference string) string {
	image := strings.TrimSpace(reference)
	if imageIDPattern.MatchString(image) {
		return ""
	}

	if digest := strings.Index(image, "@"); digest >= 0 {
		image = image[:digest]
	}
	if tag := strings.LastIndex(image, ":"); tag > strings.LastIndex(image, "/") {
		image = image[:tag]
	}

	return image
}

func asJSONObject(raw json.RawMessage) jsonObject {
	var object jsonObject
	if json.Unmarshal(raw, &object) != nil {
		return nil
	}

	return object
}

func (object jsonObject) has(key string) bool {
	_, ok := object[key]

	return ok
}

func (object jsonObject) object(key string) jsonObject {
	raw, ok := object[key]
	if !ok {
		return nil
	}

	return asJSONObject(raw)
}

func (object jsonObject) string(key string) (string, bool) {
	raw, ok := object[key]
	// null would decode into an empty string without an error.
	if !ok || string(bytes.TrimSpace(raw)) == "null" {
		return "", false
	}

	var value string
	if json.Unmarshal(raw, &value) != nil {
		return "", false
	}

	return value, true
}

func (object jsonObject) array(key string) []json.RawMessage {
	raw, ok := object[key]
	if !ok {
		return nil
	}

	var values []json.RawMessage
	if json.Unmarshal(raw, &values) != nil {
		return nil
	}

	return values
}

func equalsIgnoringCase(object jsonObject, key string, expected string) bool {
	value, ok := object.string(key)

	return ok && strings.EqualFold(value, expected)
}
