package sandbox_test

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	data, err := os.ReadFile("../" + rel)
	if err != nil {
		t.Skipf("%s is not available from the test directory: %v", rel, err)
	}
	return string(data)
}

// The workflow must not be able to go green on a runner that skips the whole
// escape suite, and must take its Go version from go.mod.
func TestCIWorkflowRequiresTheSuiteToRun(t *testing.T) {
	wf := readRepoFile(t, ".github/workflows/ci.yml")
	if !strings.Contains(wf, "SANDBOX_TEST_REQUIRE_RUN") {
		t.Error("ci.yml does not set SANDBOX_TEST_REQUIRE_RUN, so an all-skipped escape suite would pass")
	}
	if !strings.Contains(wf, "go-version-file: go.mod") {
		t.Error("ci.yml does not take the Go version from go.mod")
	}
	if !strings.Contains(wf, "go vet ./...") || !strings.Contains(wf, "go test ./...") {
		t.Error("ci.yml must run go vet ./... and go test ./...")
	}
}

// The Go version in go.mod and in the README must agree.
func TestGoVersionIsConsistent(t *testing.T) {
	mod := readRepoFile(t, "go.mod")
	m := regexp.MustCompile(`(?m)^go (\d+\.\d+)`).FindStringSubmatch(mod)
	if m == nil {
		t.Fatal("go.mod has no go directive")
	}
	readme := readRepoFile(t, "README.md")
	if !strings.Contains(readme, "Go "+m[1]) {
		t.Errorf("README.md does not state the Go version %s that go.mod requires", m[1])
	}
}
