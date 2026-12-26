package sandbox_test

import (
	"os"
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
