package sandbox_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hairglasses-studio/sandbox-run/sandbox"
)

// TestCommonToolsStillRun runs everyday programs under the default profile
// (system directories bound read-only, the whole deny-list in force). It is
// the evidence for keeping the deny-list as long as it is: if a tool needed a
// denied call, it would fail here, or be killed by a signal.
func TestCommonToolsStillRun(t *testing.T) {
	requireSandbox(t)
	cases := [][]string{
		{"/usr/bin/ls", "/"},
		{"/usr/bin/id"},
		{"/usr/bin/find", "/work", "-maxdepth", "1"},
		{"/usr/bin/stat", "/work"},
		{"/usr/bin/date"},
		{"/usr/bin/sort", "/dev/null"},
		{"/usr/bin/cat", "/proc/self/status"},
		{"/usr/bin/sh", "-c", "echo a | sort | cat >/work/out && cat /work/out"},
		{"/usr/bin/ps", "-e"},
		{"/usr/bin/free"},
		{"/usr/bin/git", "--version"},
		{"/usr/bin/sh", "-c", "cd /work && git init -q r && cd r && git status --short && echo ok"},
		{"/usr/bin/go", "version"},
	}
	ran := 0
	for _, argv := range cases {
		if _, err := os.Stat(argv[0]); err != nil {
			continue
		}
		ran++
		t.Run(argv[0], func(t *testing.T) {
			res, err := sandbox.Run(&sandbox.Profile{Version: 1, WorkDir: t.TempDir(), TimeoutMS: 5000}, argv, sandbox.Options{})
			if err != nil {
				t.Fatal(err)
			}
			if res.Refused || res.Error != "" {
				t.Fatalf("refused=%v error=%q", res.RefusedReason, res.Error)
			}
			if res.Signal != "" || res.ExitCode == nil || *res.ExitCode != 0 {
				t.Fatalf("%v: signal %q exit %v stderr %q", argv, res.Signal, deref(res.ExitCode), res.Stderr)
			}
		})
	}
	if ran == 0 {
		skipf(t, "none of the common tools is installed under /usr/bin")
	}
}

// TestGoTestRunsInsideTheSandbox runs "go test" on a one-test module. Go is
// the heaviest everyday tool (many threads, a build cache), so this is the
// strictest check that the masked /proc files and the deny-list leave real
// toolchains working.
func TestGoTestRunsInsideTheSandbox(t *testing.T) {
	requireSandbox(t)
	if _, err := os.Stat("/usr/bin/go"); err != nil {
		skipf(t, "no /usr/bin/go on this host")
	}
	dir := t.TempDir()
	for name, body := range map[string]string{
		"go.mod":    "module probe\n\ngo 1.21\n",
		"x_test.go": "package probe\n\nimport \"testing\"\n\nfunc TestX(t *testing.T) {}\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p := &sandbox.Profile{
		Version: 1, WorkDir: dir, TimeoutMS: 120000,
		Limits: sandbox.Limits{CPUSeconds: 200, MemoryBytes: 2 << 30, MaxProcesses: 2048, TmpBytes: 512 << 20},
		Env: sandbox.EnvPolicy{Set: map[string]string{
			"GOCACHE": "/tmp/gocache", "GOPATH": "/tmp/gopath", "GOTOOLCHAIN": "local", "GOFLAGS": "-mod=mod", "GOTMPDIR": "/tmp",
		}},
	}
	res, err := sandbox.Run(p, []string{"/usr/bin/sh", "-c", "cd /work && go test ./..."}, sandbox.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Refused || res.Error != "" || res.Signal != "" || res.ExitCode == nil || *res.ExitCode != 0 {
		t.Fatalf("refused=%q error=%q signal=%q exit=%v\nstdout %.300s\nstderr %.600s", res.RefusedReason, res.Error, res.Signal, deref(res.ExitCode), res.Stdout, res.Stderr)
	}
}
