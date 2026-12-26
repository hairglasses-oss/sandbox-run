package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func leftovers(t *testing.T, tmp string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(tmp, "sandbox-run-root-*"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// survivors counts processes whose command line contains marker.
func survivors(marker string) int {
	ents, _ := os.ReadDir("/proc")
	n := 0
	for _, e := range ents {
		data, err := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		if err == nil && strings.Contains(strings.ReplaceAll(string(data), "\x00", " "), marker) {
			n++
		}
	}
	return n
}

// A SIGTERM, SIGINT, SIGHUP or SIGQUIT to the runner must still clean up: the
// sandbox is killed and the root directory it made is removed, the runner
// exits 128 plus the signal it received, and the result record names it. SIGKILL cannot be
// handled; the child's parent-death signal still takes the sandbox down, but
// an empty root directory stays behind (see the README).
func TestTerminationSignalsCleanUp(t *testing.T) {
	requireUsable(t)
	need(t, "/usr/bin/sleep")
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP, syscall.SIGQUIT} {
		t.Run(sig.String(), func(t *testing.T) {
			tmp := t.TempDir()
			// A distinct duration per signal makes the process findable.
			arg := fmt.Sprintf("31.%02d", int(sig))
			marker := "sleep " + arg
			resultFile := filepath.Join(t.TempDir(), "r.json")
			cmd := exec.Command(os.Args[0], "run", "--work", t.TempDir(), "--result", resultFile, "--timeout-ms", "60000", "--", "/usr/bin/sleep", arg)
			cmd.Env = []string{"SANDBOX_TEST_CLI=1", "TMPDIR=" + tmp}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			t.Cleanup(func() { _ = cmd.Process.Kill() })

			deadline := time.Now().Add(5 * time.Second)
			for len(leftovers(t, tmp)) == 0 || survivors(marker) == 0 {
				if time.Now().After(deadline) {
					t.Fatal("the sandbox never started")
				}
				time.Sleep(20 * time.Millisecond)
			}
			if err := cmd.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				var ee *exec.ExitError
				code := 0
				if errors.As(err, &ee) {
					code = ee.ExitCode()
				}
				if want := 128 + int(sig); code != want {
					t.Errorf("runner exit code %d after %v, want %d", code, sig, want)
				}
				var rec struct {
					RunnerSignal string `json:"runner_signal"`
				}
				data, rerr := os.ReadFile(resultFile)
				if rerr != nil || json.Unmarshal(data, &rec) != nil || rec.RunnerSignal != "SIG"+strings.ToUpper(strings.TrimPrefix(map[syscall.Signal]string{syscall.SIGTERM: "TERM", syscall.SIGINT: "INT", syscall.SIGHUP: "HUP", syscall.SIGQUIT: "QUIT"}[sig], "SIG")) {
					t.Errorf("result record runner_signal = %q (%v), want the signal name", rec.RunnerSignal, rerr)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the runner did not exit after the signal")
			}
			if left := leftovers(t, tmp); len(left) != 0 {
				t.Errorf("the runner left %v behind after %v", left, sig)
			}
			time.Sleep(100 * time.Millisecond)
			if n := survivors(marker); n != 0 {
				t.Errorf("%d process(es) survived %v", n, sig)
			}
		})
	}
}
