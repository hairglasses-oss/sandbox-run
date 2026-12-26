package sandbox_test

import (
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/hairglasses-studio/sandbox-run/sandbox"
)

// TestMain does three jobs. The test binary is the in-sandbox init (see
// sandbox.MaybeRunInit) and, when SANDBOX_PROBE is set, the probe program
// that the escape tests run inside the sandbox. Otherwise it runs the tests
// and prints how many escape tests ran and how many were skipped.
func TestMain(m *testing.M) {
	sandbox.MaybeRunInit()
	if name := os.Getenv("SANDBOX_PROBE"); name != "" {
		os.Exit(probeMain(name))
	}
	code := m.Run()
	ran := printSummary()
	code, msg := finishCode(code, ran, os.Getenv("SANDBOX_TEST_REQUIRE_RUN") != "")
	if msg != "" {
		fmt.Println(msg)
	}
	os.Exit(code)
}

// finishCode turns an escape suite that ran no case at all into a failure when
// the environment demands that it run (CI sets SANDBOX_TEST_REQUIRE_RUN=1). A
// green run in which every escape test skipped proves nothing about the
// sandbox, and on CI that must not look like a pass.
func finishCode(code, ran int, require bool) (int, string) {
	if require && ran == 0 && code == 0 {
		return 1, "escape suite: run=0 and SANDBOX_TEST_REQUIRE_RUN is set: no escape test ran. " +
			"This runner forbids unprivileged user namespaces (or the sandbox cannot be established), " +
			"so nothing was tested. Allow them (for example kernel.apparmor_restrict_unprivileged_userns=0, " +
			"kernel.unprivileged_userns_clone=1) or run on a host that does."
	}
	return code, ""
}

type row struct {
	name, result, mechanism, note string
}

var (
	rowsMu  sync.Mutex
	rows    []row
	notes   sync.Map // test name -> skip reason
	mechFor sync.Map // test name -> mechanism that stopped the attempt
)

// stoppedBy records, for the summary table, the mechanism that blocked an attempt.
func stoppedBy(t *testing.T, mechanism string) {
	t.Helper()
	mechFor.Store(t.Name(), mechanism)
	t.Logf("attempt stopped by: %s", mechanism)
}

// skipf skips the test and remembers the reason for the summary.
func skipf(t *testing.T, format string, args ...any) {
	t.Helper()
	reason := fmt.Sprintf(format, args...)
	notes.Store(t.Name(), reason)
	t.Skip(reason)
}

// esc runs one escape-test case as a subtest and records its outcome.
func esc(t *testing.T, name string, fn func(t *testing.T)) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		t.Cleanup(func() {
			r := row{name: t.Name(), result: "PASS"}
			switch {
			case t.Failed():
				r.result = "FAIL"
			case t.Skipped():
				r.result = "SKIP"
			}
			if v, ok := notes.Load(t.Name()); ok {
				r.note = v.(string)
			}
			if v, ok := mechFor.Load(t.Name()); ok {
				r.mechanism = v.(string)
			}
			rowsMu.Lock()
			rows = append(rows, r)
			rowsMu.Unlock()
		})
		requireSandbox(t)
		fn(t)
	})
}

// printSummary prints one line per case and the tally, and returns how many
// cases ran (were not skipped).
func printSummary() int {
	rowsMu.Lock()
	defer rowsMu.Unlock()
	if len(rows) == 0 {
		return 0
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].name < rows[j].name })
	var ran, skipped, failed int
	for _, r := range rows {
		switch r.result {
		case "SKIP":
			skipped++
		case "FAIL":
			failed++
			ran++
		default:
			ran++
		}
		line := fmt.Sprintf("ESCAPE-RESULT %-4s %s", r.result, r.name)
		if r.mechanism != "" {
			line += "  stopped-by=" + r.mechanism
		}
		if r.note != "" {
			line += "  reason=" + r.note
		}
		fmt.Println(line)
	}
	fmt.Printf("escape suite: run=%d skipped=%d failed=%d (cases: %d)\n", ran, skipped, failed, len(rows))
	return ran
}

func TestRequireRunTurnsAnAllSkippedSuiteIntoAFailure(t *testing.T) {
	if code, msg := finishCode(0, 0, true); code == 0 || !strings.Contains(msg, "forbids unprivileged user namespaces") {
		t.Fatalf("run=0 with the requirement set: code=%d msg=%q", code, msg)
	}
	if code, _ := finishCode(0, 0, false); code != 0 {
		t.Fatal("without the requirement an all-skipped suite is not a failure")
	}
	if code, _ := finishCode(0, 5, true); code != 0 {
		t.Fatal("a suite that ran must pass")
	}
	if code, _ := finishCode(1, 5, true); code != 1 {
		t.Fatal("a failing suite keeps failing")
	}
}

var (
	baseOnce   sync.Once
	baseReason string
)

// requireSandbox skips the test, with a printed reason, when this kernel or
// environment cannot establish the full default sandbox without root.
func requireSandbox(t *testing.T) {
	t.Helper()
	baseOnce.Do(func() {
		var sim []string
		if os.Getenv("SANDBOX_TEST_SIMULATE_NO_USERNS") != "" {
			// Exercises the skip path on a kernel that does have user namespaces.
			sim = []string{sandbox.MechUserNS}
		}
		res, err := sandbox.Run(&sandbox.Profile{
			Version: 1, WorkDir: os.TempDir(), TimeoutMS: 5000,
			ROBinds:      []string{},
			ExtraROBinds: []sandbox.Bind{{Src: exePath(), Dst: "/probe"}},
			Env:          sandbox.EnvPolicy{Set: map[string]string{"SANDBOX_PROBE": "noop"}},
		}, []string{"/probe"}, sandbox.Options{SimulateUnavailable: sim})
		switch {
		case err != nil:
			baseReason = "cannot run a sandbox here: " + err.Error()
		case res.Refused:
			baseReason = "the full default sandbox cannot be established without root on this kernel: " + res.RefusedReason
		case res.Error != "":
			baseReason = "sandbox error: " + res.Error
		case res.ExitCode == nil || *res.ExitCode != 0:
			baseReason = fmt.Sprintf("baseline probe failed inside the sandbox: %+v stderr=%q", res.ExitCode, res.Stderr)
		}
	})
	if baseReason != "" {
		skipf(t, "%s", baseReason)
	}
}

func exePath() string {
	p, err := os.Executable()
	if err != nil {
		return os.Args[0]
	}
	return p
}

// probeProfile returns a profile that runs this test binary, bind-mounted at
// /probe, as the probe program named by SANDBOX_PROBE. Every probe is bounded
// by a short timeout and small limits, in the red-control variants too.
func probeProfile(t *testing.T, probe string, env map[string]string) *sandbox.Profile {
	t.Helper()
	set := map[string]string{"SANDBOX_PROBE": probe}
	for k, v := range env {
		set[k] = v
	}
	return &sandbox.Profile{
		Version: 1, Name: "escape-" + probe, WorkDir: t.TempDir(),
		ROBinds:      []string{},
		ExtraROBinds: []sandbox.Bind{{Src: exePath(), Dst: "/probe"}},
		TimeoutMS:    8000,
		Limits: sandbox.Limits{
			CPUSeconds: 10, MemoryBytes: 256 << 20, MaxProcesses: 128,
			MaxFileBytes: 64 << 20, MaxOutputBytes: 1 << 20,
		},
		Env: sandbox.EnvPolicy{Set: set},
	}
}

// runProbe runs a probe under the profile as modified by mut.
func runProbe(t *testing.T, probe string, env map[string]string, mut func(*sandbox.Profile)) (*sandbox.Result, map[string]string) {
	t.Helper()
	p := probeProfile(t, probe, env)
	if mut != nil {
		mut(p)
	}
	cmd := "/probe"
	if slices.Contains(p.Disable, sandbox.MechPivotRoot) || slices.Contains(p.Disable, sandbox.MechMountNS) {
		cmd = exePath()
	}
	res, err := sandbox.Run(p, []string{cmd}, sandbox.Options{AllowDegraded: true})
	if err != nil {
		t.Fatalf("run %s: %v", probe, err)
	}
	if res.Refused {
		t.Fatalf("run %s was refused: %s", probe, res.RefusedReason)
	}
	if res.Error != "" {
		t.Fatalf("run %s: %s (stderr %q)", probe, res.Error, res.Stderr)
	}
	t.Logf("%s: exit=%v signal=%q timed_out=%v wall=%dms", probe, deref(res.ExitCode), res.Signal, res.TimedOut, res.WallMS)
	if res.Stderr != "" {
		t.Logf("%s stderr: %.400s", probe, res.Stderr)
	}
	return res, parseKV(res.Stdout)
}

func deref(p *int) any {
	if p == nil {
		return nil
	}
	return *p
}

func parseKV(out string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			m[k] = v
		}
	}
	return m
}

func disable(names ...string) func(*sandbox.Profile) {
	return func(p *sandbox.Profile) { p.Disable = append(p.Disable, names...) }
}
