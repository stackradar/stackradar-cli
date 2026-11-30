package upload

import (
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Limits on GitHub Actions references, matching what the upload API accepts.
const (
	MaxGitHubActionsFiles        = 1000
	MaxGitHubActionsFileBytes    = 1 << 20
	MaxGitHubActionsUsesPerFile  = 1000
	MaxGitHubActionsUsesBytes    = 1024
	maxGitHubActionsPathLength   = 4096
	gitHubActionsWorkflowsPrefix = ".github/workflows/"
)

// GitHubActionsFileKind says which keys of a GitHub Actions file hold uses:
// references.
type GitHubActionsFileKind string

const (
	// GitHubActionsWorkflow is a workflow under .github/workflows.
	GitHubActionsWorkflow GitHubActionsFileKind = "workflow"
	// GitHubActionsAction is an action.yml or action.yaml metadata file.
	GitHubActionsAction GitHubActionsFileKind = "action"
)

// GitHubActionsFile is a workflow or action file whose uses: references are
// extracted. The file itself is never added to a bundle.
type GitHubActionsFile struct {
	Path      string
	Kind      GitHubActionsFileKind
	SizeBytes int64
}

var driveLetterPrefix = regexp.MustCompile(`^[A-Za-z]:`)

// gitHubActionsFileKind returns the kind of the file at relativePath, which
// is relative to the repository root and uses forward slashes.
func gitHubActionsFileKind(relativePath string) (GitHubActionsFileKind, bool) {
	if isYAMLFileName(relativePath) && strings.HasPrefix(relativePath, gitHubActionsWorkflowsPrefix) &&
		!strings.Contains(strings.TrimPrefix(relativePath, gitHubActionsWorkflowsPrefix), "/") {
		return GitHubActionsWorkflow, true
	}

	switch path.Base(relativePath) {
	case "action.yml", "action.yaml":
		return GitHubActionsAction, true
	}

	return "", false
}

func isYAMLFileName(name string) bool {
	return strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml")
}

// isUploadableManifestPath reports whether the upload API accepts relativePath
// as a manifest path.
func isUploadableManifestPath(relativePath string) bool {
	if relativePath == "" || len(relativePath) > maxGitHubActionsPathLength {
		return false
	}

	if strings.ContainsAny(relativePath, "\\\x00") || strings.HasPrefix(relativePath, "/") ||
		driveLetterPrefix.MatchString(relativePath) {
		return false
	}

	for _, segment := range strings.Split(relativePath, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}

	return true
}

// gitHubActionsExtraction is the outcome of reading one GitHub Actions file.
type gitHubActionsExtraction struct {
	Uses       []string
	ParseError bool
	Warnings   []string
}

// extractGitHubActionsFile reads the file at root/file.Path and returns its
// raw uses: values. It never fails: a file it cannot read or parse is
// reported with ParseError and a warning.
func extractGitHubActionsFile(root string, file GitHubActionsFile) gitHubActionsExtraction {
	contents, err := readGitHubActionsFile(root, file.Path)
	if err != nil {
		return gitHubActionsExtraction{
			Uses:       []string{},
			ParseError: true,
			Warnings:   []string{fmt.Sprintf("%s: %v; sending it without references", file.Path, err)},
		}
	}

	return extractGitHubActionsUses(file.Path, file.Kind, contents)
}

func readGitHubActionsFile(root string, relativePath string) ([]byte, error) {
	sourcePath := filepath.Join(root, filepath.FromSlash(relativePath))
	info, err := os.Lstat(sourcePath)
	if err != nil {
		return nil, err
	}

	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}

	if info.Size() > MaxGitHubActionsFileBytes {
		return nil, fmt.Errorf("larger than %d bytes", MaxGitHubActionsFileBytes)
	}

	handle, err := os.Open(sourcePath)
	if err != nil {
		return nil, err
	}

	contents, readErr := io.ReadAll(io.LimitReader(handle, MaxGitHubActionsFileBytes+1))
	closeErr := handle.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}

	if len(contents) > MaxGitHubActionsFileBytes {
		return nil, fmt.Errorf("larger than %d bytes", MaxGitHubActionsFileBytes)
	}

	return contents, nil
}

// extractGitHubActionsUses parses contents and returns the uses: values of a
// workflow (jobs.*.uses and jobs.*.steps[].uses) or an action file
// (runs.steps[].uses), exactly as written and in document order.
func extractGitHubActionsUses(relativePath string, kind GitHubActionsFileKind, contents []byte) gitHubActionsExtraction {
	result := gitHubActionsExtraction{Uses: []string{}}

	var document yaml.Node
	if err := yaml.Unmarshal(contents, &document); err != nil {
		result.ParseError = true
		result.Warnings = append(result.Warnings, fmt.Sprintf("%s: invalid YAML (%v); sending it without references", relativePath, err))

		return result
	}

	collector := usesCollector{path: relativePath}
	root := &document
	if root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		root = root.Content[0]
	}

	switch kind {
	case GitHubActionsWorkflow:
		collector.collectWorkflow(root)
	case GitHubActionsAction:
		collector.collectSteps(mappingValue(mappingValue(root, "runs"), "steps"))
	}

	result.Warnings = collector.warnings
	if collector.tooMany {
		result.ParseError = true
		result.Warnings = append(result.Warnings, fmt.Sprintf("%s: more than %d uses: references; sending it without references", relativePath, MaxGitHubActionsUsesPerFile))

		return result
	}

	result.Uses = append(result.Uses, collector.uses...)

	return result
}

type usesCollector struct {
	path     string
	uses     []string
	warnings []string
	tooMany  bool
}

func (collector *usesCollector) collectWorkflow(root *yaml.Node) {
	jobs := mappingValue(root, "jobs")
	if jobs == nil {
		return
	}

	for index := 1; index < len(jobs.Content) && !collector.tooMany; index += 2 {
		job := resolveAlias(jobs.Content[index])
		if job == nil || job.Kind != yaml.MappingNode {
			continue
		}

		for keyIndex := 0; keyIndex+1 < len(job.Content) && !collector.tooMany; keyIndex += 2 {
			switch job.Content[keyIndex].Value {
			case "uses":
				collector.add(job.Content[keyIndex+1])
			case "steps":
				collector.collectSteps(resolveAlias(job.Content[keyIndex+1]))
			}
		}
	}
}

func (collector *usesCollector) collectSteps(steps *yaml.Node) {
	if steps == nil || steps.Kind != yaml.SequenceNode {
		return
	}

	for _, step := range steps.Content {
		if collector.tooMany {
			return
		}

		if uses := mappingValue(resolveAlias(step), "uses"); uses != nil {
			collector.add(uses)
		}
	}
}

func (collector *usesCollector) add(node *yaml.Node) {
	node = resolveAlias(node)
	if node == nil || node.Kind != yaml.ScalarNode || node.ShortTag() != "!!str" {
		return
	}

	if len(node.Value) > MaxGitHubActionsUsesBytes {
		collector.warnings = append(collector.warnings, fmt.Sprintf("%s:%d: uses: value longer than %d bytes; dropping it", collector.path, node.Line, MaxGitHubActionsUsesBytes))

		return
	}

	if len(collector.uses) == MaxGitHubActionsUsesPerFile {
		collector.tooMany = true

		return
	}

	collector.uses = append(collector.uses, node.Value)
}

// mappingValue returns the value of key in a mapping node, following aliases,
// or nil when node is not a mapping or has no such key.
func mappingValue(node *yaml.Node, key string) *yaml.Node {
	node = resolveAlias(node)
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}

	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Kind == yaml.ScalarNode && node.Content[index].Value == key {
			return resolveAlias(node.Content[index+1])
		}
	}

	return nil
}

// resolveAlias follows an alias to its anchored node. An anchor cannot point
// at another alias, so one step is enough.
func resolveAlias(node *yaml.Node) *yaml.Node {
	if node != nil && node.Kind == yaml.AliasNode {
		return node.Alias
	}

	return node
}
