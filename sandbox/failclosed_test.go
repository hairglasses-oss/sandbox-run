package sandbox_test

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/hairglasses-studio/sandbox-run/sandbox"
)

func osKill(pid int) error { return syscall.Kill(pid, syscall.SIGKILL) }

// TestBaselineInsideView reads back, from inside the sandbox, what the
// mechanisms did, and checks the sandbox reports the same as ACTIVE.
func TestBaselineInsideView(t *testing.T) {
	esc(t, "inside-view", func(t *testing.T) {
		res, kv := runProbe(t, "baseline", nil, nil)
		want := map[string]string{
			"uid": "0", "pid": "1", "hostname": "sandbox", "cwd": "/work",
			"nonewprivs": "1", "seccomp": "2",
			"cap_eff": "0000000000000000", "cap_bnd": "0000000000000000",
			"write:/escape": "EROFS", "write:/work/ok": "ok", "write:/tmp/ok": "ok",
			"dev_null": "ok", "proc": "ok",
		}
		for k, v := range want {
			if kv[k] != v {
				t.Errorf("%s = %q, want %q", k, kv[k], v)
			}
		}
		for _, fd := range strings.Split(kv["fds"], ",") {
			num, target, _ := strings.Cut(fd, "->")
			if num == "0" || num == "1" || num == "2" {
				continue
			}
			// An empty target is the descriptor of the directory being listed.
			if target != "" && !strings.HasPrefix(target, "anon_inode:") && !strings.HasPrefix(target, "/proc/") {
				t.Errorf("unexpected open descriptor %s (all: %s)", fd, kv["fds"])
			}
		}
		for _, m := range sandbox.DefaultRequired {
			if res.Mechanisms[m].State != sandbox.Active {
				t.Errorf("mechanism %s is %s, want ACTIVE (%s)", m, res.Mechanisms[m].State, res.Mechanisms[m].Detail)
			}
		}
		for _, m := range sandbox.AllMechanisms {
			if _, ok := res.Mechanisms[m]; !ok {
				t.Errorf("mechanism %s has no entry in the result", m)
			}
		}
		stoppedBy(t, "all required mechanisms read back ACTIVE from inside")
	})
}

// TestFailClosed shows that a required mechanism that is not ACTIVE stops the
// run before the command starts, with a distinct exit code, and that a
// mechanism that is not required only degrades the report.
func TestFailClosed(t *testing.T) {
	marker := func(p *sandbox.Profile) string { return filepath.Join(p.WorkDir, "ran") }
	run := func(t *testing.T, mut func(*sandbox.Profile), sim ...string) (*sandbox.Result, string) {
		p := probeProfile(t, "touch", nil)
		if mut != nil {
			mut(p)
		}
		res, err := sandbox.Run(p, []string{"/probe"}, sandbox.Options{SimulateUnavailable: sim, AllowDegraded: true})
		if err != nil {
			t.Fatal(err)
		}
		return res, marker(p)
	}
	esc(t, "required-seccomp-unavailable-refuses", func(t *testing.T) {
		res, ran := run(t, nil, sandbox.MechSeccomp)
		if !res.Refused || res.ShellExitCode() != sandbox.ExitRefused {
			t.Fatalf("refused=%v exit=%d, want a refusal with exit %d", res.Refused, res.ShellExitCode(), sandbox.ExitRefused)
		}
		if _, err := os.Stat(ran); err == nil {
			t.Fatal("the command ran although a required mechanism was unavailable")
		}
		if res.ExitCode != nil || res.Stdout != "" {
			t.Fatalf("a refused run must have no exit code or output: %+v", res)
		}
		t.Logf("reason: %s", res.RefusedReason)
		stoppedBy(t, "fail-closed refusal (exit 123)")
	})
	esc(t, "required-namespace-unavailable-refuses-before-spawn", func(t *testing.T) {
		res, ran := run(t, nil, sandbox.MechNetNS)
		if !res.Refused || !strings.Contains(res.RefusedReason, "net_ns") {
			t.Fatalf("refused=%v reason=%q", res.Refused, res.RefusedReason)
		}
		if _, err := os.Stat(ran); err == nil {
			t.Fatal("the command ran")
		}
		stoppedBy(t, "fail-closed refusal (exit 123)")
	})
	esc(t, "not-required-unavailable-degrades-and-says-so", func(t *testing.T) {
		res, ran := run(t, func(p *sandbox.Profile) {
			p.Optional = []string{sandbox.MechSeccomp}
		}, sandbox.MechSeccomp)
		if res.Refused {
			t.Fatalf("refused: %s", res.RefusedReason)
		}
		if res.Mechanisms[sandbox.MechSeccomp].State != sandbox.Unavailable {
			t.Fatalf("seccomp state = %s, want UNAVAILABLE", res.Mechanisms[sandbox.MechSeccomp].State)
		}
		if _, err := os.Stat(ran); err != nil {
			t.Fatalf("the command should have run: %v", err)
		}
	})
	// These two make a mechanism fail for real, inside the child, through its
	// own error path (SimulateUnavailable skips the mechanism instead).
	runFault := func(t *testing.T, mut func(*sandbox.Profile), opts sandbox.Options) (*sandbox.Result, string) {
		p := probeProfile(t, "touch", nil)
		if mut != nil {
			mut(p)
		}
		opts.AllowDegraded = true
		res, err := sandbox.Run(p, []string{"/probe"}, opts)
		if err != nil {
			t.Fatal(err)
		}
		return res, marker(p)
	}
	esc(t, "seccomp-rejected-by-the-kernel-refuses", func(t *testing.T) {
		res, ran := runFault(t, nil, sandbox.Options{FaultInject: []string{"seccomp"}})
		if !res.Refused || res.ShellExitCode() != sandbox.ExitRefused {
			t.Fatalf("refused=%v exit=%d: %+v", res.Refused, res.ShellExitCode(), res.Mechanisms[sandbox.MechSeccomp])
		}
		m := res.Mechanisms[sandbox.MechSeccomp]
		if m.State != sandbox.Unavailable || !strings.Contains(m.Detail, "seccomp(SET_MODE_FILTER)") {
			t.Fatalf("seccomp = %+v, want UNAVAILABLE with the kernel's error", m)
		}
		if _, err := os.Stat(ran); err == nil {
			t.Fatal("the command ran after the seccomp filter was rejected")
		}
		stoppedBy(t, "fail-closed refusal (a real seccomp(2) failure)")
	})
	esc(t, "seccomp-rejected-but-optional-runs-and-says-so", func(t *testing.T) {
		res, ran := runFault(t, func(p *sandbox.Profile) { p.Optional = []string{sandbox.MechSeccomp} }, sandbox.Options{FaultInject: []string{"seccomp"}})
		if res.Refused {
			t.Fatalf("refused: %s", res.RefusedReason)
		}
		if res.Mechanisms[sandbox.MechSeccomp].State != sandbox.Unavailable {
			t.Fatalf("seccomp = %+v", res.Mechanisms[sandbox.MechSeccomp])
		}
		if _, err := os.Stat(ran); err != nil {
			t.Fatalf("the command should have run: %v", err)
		}
	})
	// The child leaves one required mechanism out of its report. The refusal
	// must come from the real run path (the final check in runChild), not from
	// a unit test of refusalReason.
	esc(t, "child-report-missing-a-required-mechanism-refuses", func(t *testing.T) {
		res, ran := runFault(t, nil, sandbox.Options{FaultInject: []string{"omit:seccomp"}})
		if !res.Refused || res.ShellExitCode() != sandbox.ExitRefused {
			t.Fatalf("refused=%v exit=%d, want a refusal; seccomp=%+v", res.Refused, res.ShellExitCode(), res.Mechanisms[sandbox.MechSeccomp])
		}
		if !strings.Contains(res.RefusedReason, "seccomp") || !strings.Contains(res.RefusedReason, "no evidence") {
			t.Fatalf("reason %q does not name the mechanism with missing evidence", res.RefusedReason)
		}
		if _, err := os.Stat(ran); err == nil {
			t.Fatal("the command ran although a required mechanism had no evidence")
		}
		stoppedBy(t, "fail-closed refusal on missing evidence (the real run path)")
	})
	esc(t, "proc-mask-failure-is-a-recorded-state", func(t *testing.T) {
		res, ran := runFault(t, nil, sandbox.Options{FaultInject: []string{"procmask"}})
		if res.Refused {
			t.Fatalf("refused: %s", res.RefusedReason)
		}
		pm := res.ProcMask
		if pm == nil || pm.State != sandbox.Unavailable || len(pm.Failed) == 0 || pm.Masked != 0 {
			t.Fatalf("proc_mask = %+v, want UNAVAILABLE with the failed names", pm)
		}
		if _, err := os.Stat(ran); err != nil {
			t.Fatalf("a mask failure is information, not a refusal; the command should have run: %v", err)
		}
	})
	esc(t, "proc-mask-state-is-active-when-masking-works", func(t *testing.T) {
		res, _ := runFault(t, nil, sandbox.Options{})
		if pm := res.ProcMask; pm == nil || pm.State != sandbox.Active || pm.Masked < 8 || len(pm.Failed) != 0 {
			t.Fatalf("proc_mask = %+v", pm)
		}
	})
	esc(t, "rlimit-rejected-by-the-kernel-refuses", func(t *testing.T) {
		// A descriptor limit far above the kernel's maximum: setrlimit fails.
		res, ran := runFault(t, func(p *sandbox.Profile) { p.Limits.MaxOpenFiles = 1 << 40 }, sandbox.Options{})
		if !res.Refused {
			t.Fatalf("not refused; rlimits = %+v", res.Mechanisms[sandbox.MechRlimits])
		}
		if m := res.Mechanisms[sandbox.MechRlimits]; m.State != sandbox.Unavailable {
			t.Fatalf("rlimits = %+v, want UNAVAILABLE", m)
		}
		if _, err := os.Stat(ran); err == nil {
			t.Fatal("the command ran although a resource limit could not be set")
		}
		stoppedBy(t, "fail-closed refusal (a real setrlimit failure)")
	})
	esc(t, "empty-required-list-does-not-weaken-the-profile", func(t *testing.T) {
		res, ran := run(t, func(p *sandbox.Profile) { p.Required = []string{} }, sandbox.MechNetNS)
		if !res.Refused || !strings.Contains(res.RefusedReason, "net_ns") {
			t.Fatalf("refused=%v reason=%q: an empty required list must not switch the default set off", res.Refused, res.RefusedReason)
		}
		if _, err := os.Stat(ran); err == nil {
			t.Fatal("the command ran with no isolation")
		}
		res2, _ := runProbe(t, "procs", map[string]string{"PROBE_HOSTPID": "1"}, func(p *sandbox.Profile) { p.Required = []string{} })
		if kv := parseKV(res2.Stdout); kv["self"] != "1" {
			t.Fatalf("with required=[] the command is not in its own PID namespace: %v", kv)
		}
		stoppedBy(t, "default set is always required (required can only add)")
	})
	esc(t, "cgroup-state-is-reported", func(t *testing.T) {
		res, _ := run(t, nil)
		m := res.Mechanisms[sandbox.MechCgroup]
		if m.State != sandbox.Active && m.State != sandbox.Unavailable {
			t.Fatalf("cgroup state = %s", m.State)
		}
		if m.State == sandbox.Unavailable {
			found := false
			for _, n := range res.Notes {
				found = found || strings.Contains(n, "rlimits only")
			}
			if !found {
				t.Fatalf("cgroup unavailable but the result does not say limits are rlimits-only: %v", res.Notes)
			}
		}
		t.Logf("cgroup: %s %s", m.State, m.Detail)
	})
}
