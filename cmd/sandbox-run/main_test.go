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
	if os.Getenv("SANDBOX_TEST_CLI") != "" {
		// The test binary doubles as the command line, for tests that need a
		// separate process to signal.
		os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
	}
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
	switch code {
	case 0:
	case sandbox.ExitRefused:
		t.Skipf("the default sandbox cannot be established on this kernel without root (exit %d): %s%s", code, out, errOut)
	default:
		t.Fatalf("check exited %d on the default profile, want 0 or %d: %s%s", code, sandbox.ExitRefused, out, errOut)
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

func TestCheckExitIsRefusedWhenEvidenceIsMissing(t *testing.T) {
	full := &sandbox.Result{Mechanisms: map[string]sandbox.Mechanism{}}
	for _, m := range sandbox.AllMechanisms {
		full.Mechanisms[m] = sandbox.Mechanism{State: sandbox.Active}
	}
	var sink bytes.Buffer
	if code := checkExit(full, &sink); code != 0 {
		t.Fatalf("complete evidence: exit %d, want 0", code)
	}
	delete(full.Mechanisms, sandbox.MechSeccomp)
	if code := checkExit(full, &sink); code != sandbox.ExitRefused {
		t.Fatalf("seccomp has no evidence: exit %d, want %d (stderr %q)", code, sandbox.ExitRefused, sink.String())
	}
	if !strings.Contains(sink.String(), "seccomp") {
		t.Fatalf("the message does not name the mechanism: %q", sink.String())
	}
}

// resultOf runs the CLI with --result and returns its code and the record.
func resultOf(t *testing.T, args ...string) (int, string, sandbox.Result) {
	t.Helper()
	res := filepath.Join(t.TempDir(), "r.json")
	code, _, errOut := invoke(t, append([]string{"run", "--result", res}, args...)...)
	var r sandbox.Result
	if data, err := os.ReadFile(res); err == nil {
		if err := json.Unmarshal(data, &r); err != nil {
			t.Fatalf("result record: %v", err)
		}
	}
	return code, errOut, r
}

// A profile alone may weaken cgroup and nothing else. Every other mechanism
// that a profile lists in optional or disable, or that --disable names, or
// seccomp "none", is refused (123) before anything runs.
func TestWeakeningNeedsAllowDegraded(t *testing.T) {
	requireUsable(t)
	need(t, "/usr/bin/true")
	for _, m := range sandbox.AllMechanisms {
		if m == sandbox.MechCgroup || m == sandbox.MechOutputCap || m == sandbox.MechTimeoutKill {
			continue
		}
		for _, field := range []string{"optional", "disable"} {
			t.Run(field+"-"+m, func(t *testing.T) {
				dir := t.TempDir()
				prof := filepath.Join(dir, "p.json")
				marker := filepath.Join(dir, "ran")
				os.WriteFile(prof, []byte(`{"version":1,"`+field+`":["`+m+`"]}`), 0o644)
				code, errOut, r := resultOf(t, "--profile", prof, "--work", dir, "--", "/usr/bin/touch", "/work/ran")
				if code != sandbox.ExitRefused || !r.Refused || !strings.Contains(r.RefusedReason, m) {
					t.Fatalf("exit %d refused=%v reason=%q stderr=%q; want a refusal naming %s", code, r.Refused, r.RefusedReason, errOut, m)
				}
				if _, err := os.Stat(marker); err == nil {
					t.Fatal("the command ran")
				}
			})
		}
		t.Run("flag-disable-"+m, func(t *testing.T) {
			dir := t.TempDir()
			code, _, _ := resultOf(t, "--work", dir, "--disable", m, "--", "/usr/bin/touch", "/work/ran")
			if code != sandbox.ExitRefused {
				t.Fatalf("--disable %s without --allow-degraded: exit %d, want %d", m, code, sandbox.ExitRefused)
			}
		})
	}
	t.Run("seccomp-none", func(t *testing.T) {
		dir := t.TempDir()
		prof := filepath.Join(dir, "p.json")
		os.WriteFile(prof, []byte(`{"version":1,"seccomp":"none"}`), 0o644)
		if code, _, r := resultOf(t, "--profile", prof, "--work", dir, "--", "/usr/bin/true"); code != sandbox.ExitRefused || !r.Refused {
			t.Fatalf("exit %d refused=%v", code, r.Refused)
		}
	})
}

// With --allow-degraded the run goes ahead, the record says degraded and
// lists the mechanisms, the exit code is 122 when the command itself
// succeeded, and the command's own non-zero code is kept.
func TestAllowDegradedRunsAndSaysSo(t *testing.T) {
	requireUsable(t)
	need(t, "/usr/bin/true")
	need(t, "/usr/bin/false")
	for _, m := range []string{sandbox.MechSeccomp, sandbox.MechRlimits, sandbox.MechUTSNS} {
		t.Run(m, func(t *testing.T) {
			code, errOut, r := resultOf(t, "--work", t.TempDir(), "--disable", m, "--allow-degraded", "--", "/usr/bin/true")
			if code != sandbox.ExitDegraded {
				t.Fatalf("exit %d (stderr %q), want %d", code, errOut, sandbox.ExitDegraded)
			}
			if !r.Degraded || len(r.DegradedMechanisms) != 1 || r.DegradedMechanisms[0] != m {
				t.Fatalf("degraded=%v list=%v, want exactly [%s]", r.Degraded, r.DegradedMechanisms, m)
			}
			if n := strings.Count(errOut, "warning: degraded: "+m+" is DISABLED"); n != 1 {
				t.Fatalf("want one warning line for %s, got %d in %q", m, n, errOut)
			}
			if strings.Contains(errOut, "warning: degraded: user_ns") || strings.Contains(errOut, "cgroup") {
				t.Fatalf("only the degraded mechanism may be reported: %q", errOut)
			}
			// The command's own failure is not replaced by 122.
			if code, _, r := resultOf(t, "--work", t.TempDir(), "--disable", m, "--allow-degraded", "--", "/usr/bin/false"); code != 1 || !r.Degraded {
				t.Fatalf("command exit 1 under a degraded run: code %d degraded=%v, want 1 and true", code, r.Degraded)
			}
		})
	}
}

// cgroup is best effort: a profile alone may list it as optional or disable
// it, and neither is a degraded run nor writes a byte to stderr.
func TestCgroupWeakeningStaysQuiet(t *testing.T) {
	requireUsable(t)
	need(t, "/usr/bin/true")
	for _, field := range []string{"optional", "disable"} {
		dir := t.TempDir()
		prof := filepath.Join(dir, "p.json")
		os.WriteFile(prof, []byte(`{"version":1,"`+field+`":["cgroup"]}`), 0o644)
		code, errOut, r := resultOf(t, "--profile", prof, "--work", dir, "--", "/usr/bin/true")
		if code != 0 || errOut != "" || r.Degraded {
			t.Fatalf("%s cgroup: exit %d stderr %q degraded=%v, want 0, empty, false", field, code, errOut, r.Degraded)
		}
	}
}

// A default run on a host with no delegated cgroup adds nothing to stderr:
// the cgroup state is in the result record, not on the command's stream.
func TestDefaultRunAddsNothingToStderr(t *testing.T) {
	requireUsable(t)
	need(t, "/usr/bin/true")
	code, errOut, r := resultOf(t, "--work", t.TempDir(), "--", "/usr/bin/true")
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d, stderr %q (%d bytes), want 0 and no bytes", code, errOut, len(errOut))
	}
	if r.Degraded || r.Mechanisms[sandbox.MechCgroup].State == "" {
		t.Fatalf("degraded=%v cgroup=%+v", r.Degraded, r.Mechanisms[sandbox.MechCgroup])
	}
}

func TestWarningLinesNamesProcMaskFailure(t *testing.T) {
	r := &sandbox.Result{ProcMask: &sandbox.ProcMask{State: sandbox.Unavailable, Detail: "1 of 3 files could not be masked", Failed: []string{"loadavg"}}}
	lines := warningLines(r)
	if len(lines) != 1 || !strings.Contains(lines[0], "proc_mask is UNAVAILABLE") || !strings.Contains(lines[0], "loadavg") {
		t.Fatalf("lines = %q", lines)
	}
	r.ProcMask = &sandbox.ProcMask{State: sandbox.Active}
	if lines := warningLines(r); len(lines) != 0 {
		t.Fatalf("an active mask must be quiet: %q", lines)
	}
}

func TestProfileWithoutNameReportsDefault(t *testing.T) {
	requireUsable(t)
	need(t, "/usr/bin/true")
	dir := t.TempDir()
	prof := filepath.Join(dir, "p.json")
	os.WriteFile(prof, []byte(`{"version":1}`), 0o644)
	res := filepath.Join(dir, "r.json")
	if code, _, errOut := invoke(t, "run", "--profile", prof, "--work", dir, "--result", res, "--", "/usr/bin/true"); code != 0 {
		t.Fatalf("exit %d (stderr %q)", code, errOut)
	}
	data, _ := os.ReadFile(res)
	var r sandbox.Result
	if err := json.Unmarshal(data, &r); err != nil || r.Profile != "default" {
		t.Fatalf("profile name %q (%v), want \"default\"", r.Profile, err)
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

func TestDuplicateKeyAndRepeatedProfileAreExit125(t *testing.T) {
	dir := t.TempDir()
	dup := filepath.Join(dir, "dup.json")
	one := filepath.Join(dir, "one.json")
	os.WriteFile(dup, []byte(`{"version":1,"timeout_ms":1000,"timeout_ms":2000}`), 0o644)
	os.WriteFile(one, []byte(`{"version":1}`), 0o644)
	for _, sub := range []string{"run", "check"} {
		args := func(extra ...string) []string {
			a := append([]string{sub}, extra...)
			if sub == "run" {
				a = append(a, "--", "/usr/bin/true")
			}
			return a
		}
		code, _, errOut := invoke(t, args("--profile", dup, "--work", dir)...)
		if code != sandbox.ExitError || !strings.Contains(errOut, `duplicate key "timeout_ms"`) {
			t.Errorf("%s with a duplicate key: exit %d stderr %q, want %d and the key named", sub, code, errOut, sandbox.ExitError)
		}
		code, _, errOut = invoke(t, args("--profile", one, "--profile", one, "--work", dir)...)
		if code != sandbox.ExitError || !strings.Contains(errOut, "--profile was given twice") {
			t.Errorf("%s with --profile twice: exit %d stderr %q, want %d and a clear message", sub, code, errOut, sandbox.ExitError)
		}
	}
}

// The exit code alone is not proof of full isolation for a run made with
// --allow-degraded: a command that fails keeps its own code, and a command
// may itself exit 122. The result record is what says "degraded".
func TestDegradedFlagIsInTheRecordWhenTheCommandFails(t *testing.T) {
	requireUsable(t)
	need(t, "/usr/bin/sh")
	res := filepath.Join(t.TempDir(), "r.json")
	code, _, _ := invoke(t, "run", "--work", t.TempDir(), "--disable", "seccomp", "--allow-degraded", "--result", res, "--", "/usr/bin/sh", "-c", "exit 3")
	data, err := os.ReadFile(res)
	if err != nil {
		t.Fatal(err)
	}
	if code != 3 || !strings.Contains(string(data), `"degraded": true`) {
		t.Fatalf("exit %d, want the command's 3; record has degraded:true = %v", code, strings.Contains(string(data), `"degraded": true`))
	}
	// A command that exits 122 by itself is indistinguishable by code alone.
	code, _, _ = invoke(t, "run", "--work", t.TempDir(), "--result", res, "--", "/usr/bin/sh", "-c", "exit 122")
	data, _ = os.ReadFile(res)
	if code != sandbox.ExitDegraded || !strings.Contains(string(data), `"degraded": false`) {
		t.Fatalf("a full-isolation run whose command exits 122: exit %d, record %.80s", code, data)
	}
}

// --allow-degraded permits weakening; "degraded" reports whether it
// happened. A mechanism listed as optional that turns out ACTIVE is not
// degraded, and the exit code is the command's.
func TestAllowDegradedWithActiveOptionalMechanismIsNotDegraded(t *testing.T) {
	requireUsable(t)
	need(t, "/usr/bin/true")
	dir := t.TempDir()
	prof := filepath.Join(dir, "p.json")
	os.WriteFile(prof, []byte(`{"version":1,"optional":["seccomp"]}`), 0o644)
	code, errOut, r := resultOf(t, "--profile", prof, "--work", dir, "--allow-degraded", "--", "/usr/bin/true")
	if code != 0 || errOut != "" || r.Degraded || r.Mechanisms[sandbox.MechSeccomp].State != sandbox.Active {
		t.Fatalf("exit %d stderr %q degraded=%v seccomp=%+v, want 0, empty, false, ACTIVE", code, errOut, r.Degraded, r.Mechanisms[sandbox.MechSeccomp])
	}
}
