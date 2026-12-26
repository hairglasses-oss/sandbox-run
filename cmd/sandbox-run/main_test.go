package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hairglasses-studio/sandbox-run/sandbox"
)

func TestMain(m *testing.M) {
	sandbox.MaybeRunInit()
	os.Exit(m.Run())
}

func invoke(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var o, e bytes.Buffer
	code = run(args, &o, &e)
	return code, o.String(), e.String()
}

func requireUsable(t *testing.T) {
	t.Helper()
	code, out, errOut := invoke(t, "check")
	if code != 0 {
		t.Skipf("the default sandbox cannot be established on this kernel without root (exit %d): %s%s", code, out, errOut)
	}
}

func need(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); err != nil {
		t.Skipf("%s is not present on this host", path)
	}
}

func TestExampleProfileParses(t *testing.T) {
	code, out, _ := invoke(t, "example")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	if _, err := sandbox.ParseProfile([]byte(out)); err != nil {
		t.Fatalf("example profile does not parse: %v\n%s", err, out)
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{nil, {"bogus"}, {"run"}, {"run", "--work", t.TempDir()}} {
		if code, _, _ := invoke(t, args...); code != sandbox.ExitError {
			t.Errorf("run(%v) exit = %d, want %d", args, code, sandbox.ExitError)
		}
	}
}

func TestInvalidProfileIsAnError(t *testing.T) {
	dir := t.TempDir()
	prof := filepath.Join(dir, "p.json")
	os.WriteFile(prof, []byte(`{"version":1,"required":["seccomp"],"disable":["seccomp"]}`), 0o644)
	code, _, errOut := invoke(t, "run", "--profile", prof, "--work", dir, "--", "/usr/bin/true")
	if code != sandbox.ExitError || !strings.Contains(errOut, "both required and disabled") {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
}

func TestRunWritesResultRecord(t *testing.T) {
	requireUsable(t)
	need(t, "/usr/bin/echo")
	dir := t.TempDir()
	res := filepath.Join(dir, "result.json")
	code, out, errOut := invoke(t, "run", "--work", dir, "--result", res, "--", "/usr/bin/echo", "hello")
	if code != 0 || out != "hello\n" {
		t.Fatalf("exit %d stdout %q stderr %q", code, out, errOut)
	}
	data, err := os.ReadFile(res)
	if err != nil {
		t.Fatal(err)
	}
	var r sandbox.Result
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	if r.Schema != sandbox.ResultSchema || r.Refused || r.TimedOut || r.ExitCode == nil || *r.ExitCode != 0 {
		t.Fatalf("unexpected record: %s", data)
	}
	for _, m := range sandbox.DefaultRequired {
		if r.Mechanisms[m].State != sandbox.Active {
			t.Errorf("%s = %s in the record", m, r.Mechanisms[m].State)
		}
	}
	if r.Kernel == "" {
		t.Error("the record has no kernel release")
	}
}

func TestRunTimeoutExitCode(t *testing.T) {
	requireUsable(t)
	need(t, "/usr/bin/sleep")
	code, _, errOut := invoke(t, "run", "--work", t.TempDir(), "--timeout-ms", "300", "--", "/usr/bin/sleep", "5")
	if code != sandbox.ExitTimedOut {
		t.Fatalf("exit %d, want %d (stderr %q)", code, sandbox.ExitTimedOut, errOut)
	}
}

func TestRunPropagatesExitStatus(t *testing.T) {
	requireUsable(t)
	need(t, "/usr/bin/sh")
	code, _, _ := invoke(t, "run", "--work", t.TempDir(), "--", "/usr/bin/sh", "-c", "exit 7")
	if code != 7 {
		t.Fatalf("exit %d, want 7", code)
	}
}

func TestCheckJSONHasEveryMechanism(t *testing.T) {
	requireUsable(t)
	code, out, _ := invoke(t, "check", "--json")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	var r sandbox.Result
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	if !r.DryRun {
		t.Error("check must report dry_run")
	}
	for _, m := range sandbox.AllMechanisms {
		if _, ok := r.Mechanisms[m]; !ok {
			t.Errorf("mechanism %s missing", m)
		}
	}
}
