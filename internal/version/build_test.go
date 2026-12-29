package version

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", path))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

// The programs and the image must not be built with different Go versions:
// the vulnerability check only looks at the one in go.mod.
func TestOneGoVersion(t *testing.T) {
	mod := regexp.MustCompile(`(?m)^toolchain go(\d+\.\d+\.\d+)$`).FindStringSubmatch(read(t, "go.mod"))
	image := regexp.MustCompile(`(?m)^FROM .*golang:(\d+\.\d+\.\d+)-alpine@sha256:[0-9a-f]{64} `).FindStringSubmatch(read(t, "Dockerfile"))
	if mod == nil || image == nil {
		t.Fatalf("no exact Go version: go.mod %q, Dockerfile %q", mod, image)
	}
	if mod[1] != image[1] {
		t.Errorf("go.mod builds with Go %s, the Dockerfile with %s", mod[1], image[1])
	}
}

// A tag can be moved to other code; a commit or digest cannot.
func TestBuildToolsArePinned(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", ".github", "workflows", "*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatal(files, err)
	}
	pinned := regexp.MustCompile(`^(\./\S+|\S+@[0-9a-f]{40} # v\d+\.\d+\.\d+)$`)
	for _, f := range files {
		for _, m := range regexp.MustCompile(`(?m)\buses:[ \t]*(.+)$`).FindAllStringSubmatch(read(t, filepath.Join(".github", "workflows", filepath.Base(f))), -1) {
			if !pinned.MatchString(m[1]) {
				t.Errorf("%s: %q is not pinned to a commit", filepath.Base(f), m[1])
			}
		}
	}
	for _, m := range regexp.MustCompile(`(?m)^FROM (.+)$`).FindAllStringSubmatch(read(t, "Dockerfile"), -1) {
		if !strings.Contains(m[1], "@sha256:") {
			t.Errorf("Dockerfile: %q is not pinned to a digest", m[1])
		}
	}
}
