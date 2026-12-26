package sandbox

import (
	"encoding/binary"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Unit tests that need no kernel support: they always run.

// evalFilter is a tiny classic-BPF interpreter, enough for the filter this
// package builds (LD ABS, JEQ K, JSET K, RET K).
func evalFilter(t *testing.T, prog []unix.SockFilter, nr, arch uint32, args [6]uint64) uint32 {
	t.Helper()
	data := make([]byte, 64)
	binary.LittleEndian.PutUint32(data[0:], nr)
	binary.LittleEndian.PutUint32(data[4:], arch)
	for i, a := range args {
		binary.LittleEndian.PutUint64(data[16+8*i:], a)
	}
	var acc uint32
	for pc := 0; pc < len(prog); {
		in := prog[pc]
		pc++
		switch in.Code {
		case bpfLD | bpfW | bpfABS:
			acc = binary.LittleEndian.Uint32(data[in.K:])
		case bpfJMP | bpfJEQ | bpfK:
			if acc == in.K {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case bpfJMP | bpfJST | bpfK:
			if acc&in.K != 0 {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case bpfRET | bpfK:
			return in.K
		default:
			t.Fatalf("unsupported opcode %#x at %d", in.Code, pc-1)
		}
	}
	t.Fatal("filter ran off the end")
	return 0
}

func TestFilterBothArchitectures(t *testing.T) {
	const (
		cloneThread = 0x7d0f00 // CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|SETTLS|PARENT_SETTID|CHILD_CLEARTID
		sigchld     = 17
		newUser     = 0x10000000
		newNet      = 0x40000000
		newNS       = 0x00020000
	)
	read := map[string]uint32{"x86_64": 0, "arm64": 63}
	for _, a := range []archInfo{archAMD64, archARM64} {
		t.Run(a.name, func(t *testing.T) {
			prog, err := buildFilter(a)
			if err != nil {
				t.Fatal(err)
			}
			ev := func(nr, arch uint32, flags uint64) uint32 {
				return evalFilter(t, prog, nr, arch, [6]uint64{flags})
			}
			eperm, enosys := errnoRet(unix.EPERM), errnoRet(unix.ENOSYS)
			for _, n := range requiredDenied {
				nr, ok := a.nr[n]
				if !ok {
					t.Errorf("%s: no syscall number for required deny %q", a.name, n)
					continue
				}
				if got := ev(nr, a.audit, 0); got != eperm {
					t.Errorf("%s: %s returns %#x, want EPERM %#x", a.name, n, got, eperm)
				}
			}
			if got := ev(read[a.name], a.audit, 0); got != retAllow {
				t.Errorf("read returns %#x, want ALLOW", got)
			}
			if got := ev(a.nr["clone3"], a.audit, 0); got != enosys {
				t.Errorf("clone3 returns %#x, want ENOSYS", got)
			}
			clone := a.nr["clone"]
			if got := ev(clone, a.audit, cloneThread); got != retAllow {
				t.Errorf("clone(thread flags) returns %#x, want ALLOW", got)
			}
			if got := ev(clone, a.audit, sigchld); got != retAllow {
				t.Errorf("clone(SIGCHLD) returns %#x, want ALLOW", got)
			}
			for _, f := range []uint64{newUser | sigchld, newNet, newNS | cloneThread} {
				if got := ev(clone, a.audit, f); got != eperm {
					t.Errorf("clone(flags %#x) returns %#x, want EPERM", f, got)
				}
			}
			other := uint32(auditArchAarch64)
			if a.audit == auditArchAarch64 {
				other = auditArchX86_64
			}
			if got := ev(read[a.name], other, 0); got != retKillProcess {
				t.Errorf("foreign architecture returns %#x, want KILL_PROCESS", got)
			}
			if a.x32 {
				if got := ev(read[a.name]|x32Bit, a.audit, 0); got != retKillProcess {
					t.Errorf("x32 syscall returns %#x, want KILL_PROCESS", got)
				}
			}
		})
	}
}

func TestSyscallTablesCoverDenyList(t *testing.T) {
	for _, a := range []archInfo{archAMD64, archARM64} {
		prog, err := buildFilter(a)
		if err != nil {
			t.Fatal(err)
		}
		eperm := errnoRet(unix.EPERM)
		for _, n := range denyEPERM {
			nr, ok := a.nr[n]
			if !ok {
				if only := archOnly[n]; only != "" && only != a.name {
					continue // the call does not exist on this architecture
				}
				t.Errorf("%s: deny-list name %q has no syscall number", a.name, n)
				continue
			}
			if got := evalFilter(t, prog, nr, a.audit, [6]uint64{}); got != eperm {
				t.Errorf("%s: %s returns %#x, want EPERM", a.name, n, got)
			}
		}
	}
}

// A name on the deny-list that an architecture table lacks must fail the
// build of the filter, not be skipped.
func TestUnknownDenyNameFailsTheBuild(t *testing.T) {
	saved := denyEPERM
	t.Cleanup(func() { denyEPERM = saved })
	denyEPERM = append(append([]string(nil), saved...), "no_such_syscall")
	if _, err := buildFilter(archAMD64); err == nil || !strings.Contains(err.Error(), "no_such_syscall") {
		t.Fatalf("buildFilter accepted a deny-list name with no number: %v", err)
	}
}

func TestDenyListCoversTheExtraCalls(t *testing.T) {
	for _, n := range []string{"kcmp", "pidfd_getfd", "quotactl_fd", "name_to_handle_at"} {
		found := false
		for _, d := range denyEPERM {
			found = found || d == n
		}
		if !found {
			t.Errorf("%s is not on the deny-list", n)
		}
	}
}

func TestProfileDefaults(t *testing.T) {
	p := (&Profile{Version: 1, WorkDir: t.TempDir()}).WithDefaults()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if p.Network != NetNone || p.Seccomp != SeccompDefault || p.TimeoutMS == 0 {
		t.Fatalf("defaults not filled: %+v", p)
	}
	if len(p.Required) != len(DefaultRequired) {
		t.Fatalf("required = %v, want the full default set", p.Required)
	}
	q := (&Profile{Version: 1, WorkDir: p.WorkDir, Disable: []string{MechSeccomp, MechNetNS}}).WithDefaults()
	for _, r := range q.Required {
		if r == MechSeccomp || r == MechNetNS {
			t.Fatalf("disabled mechanism %s is still required", r)
		}
	}
	if p.Name != "default" {
		t.Fatalf("a profile without a name reports %q, want \"default\"", p.Name)
	}
}

// TestRequiredCanOnlyAdd pins the semantics of "required": an explicit list
// never removes a default mechanism. Dropping one takes "optional".
func TestRequiredCanOnlyAdd(t *testing.T) {
	dir := t.TempDir()
	has := func(list []string, m string) bool {
		for _, x := range list {
			if x == m {
				return true
			}
		}
		return false
	}
	for name, req := range map[string][]string{
		"empty":   {},
		"one":     {MechUserNS},
		"nil":     nil,
		"foreign": {MechCgroup},
	} {
		p := (&Profile{Version: 1, WorkDir: dir, Required: req}).WithDefaults()
		if err := p.Validate(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, m := range DefaultRequired {
			if !has(p.Required, m) {
				t.Errorf("%s: required list %v lost the default mechanism %s", name, p.Required, m)
			}
		}
	}
	if q := (&Profile{Version: 1, WorkDir: dir}).WithDefaults(); has(q.Required, MechCgroup) {
		t.Error("cgroup must be optional by default")
	}
	if q := (&Profile{Version: 1, WorkDir: dir, Required: []string{MechCgroup}}).WithDefaults(); !has(q.Required, MechCgroup) {
		t.Error("an explicit required cgroup must be honoured")
	}
	opt := (&Profile{Version: 1, WorkDir: dir, Optional: []string{MechSeccomp}}).WithDefaults()
	if err := opt.Validate(); err != nil {
		t.Fatal(err)
	}
	if has(opt.Required, MechSeccomp) || !has(opt.Required, MechUserNS) {
		t.Errorf("optional seccomp must drop only seccomp: %v", opt.Required)
	}
	again := opt.WithDefaults()
	if strings.Join(again.Required, ",") != strings.Join(opt.Required, ",") {
		t.Errorf("WithDefaults is not idempotent: %v then %v", opt.Required, again.Required)
	}
}

func TestProfileValidation(t *testing.T) {
	dir := t.TempDir()
	base := func() *Profile { return &Profile{Version: 1, WorkDir: dir} }
	cases := []struct {
		name string
		mut  func(*Profile)
		want string
	}{
		{"bad network", func(p *Profile) { p.Network = "host" }, "network"},
		{"bad seccomp", func(p *Profile) { p.Seccomp = "allow-all" }, "seccomp"},
		{"required and disabled", func(p *Profile) { p.Required = []string{MechSeccomp}; p.Disable = []string{MechSeccomp} }, "both required and disabled"},
		{"unknown mechanism", func(p *Profile) { p.Required = []string{"magic"} }, "unknown mechanism"},
		{"required and optional", func(p *Profile) { p.Required = []string{MechSeccomp}; p.Optional = []string{MechSeccomp} }, "both required and optional"},
		{"unknown optional", func(p *Profile) { p.Optional = []string{"magic"} }, "unknown mechanism"},
		{"always-on optional", func(p *Profile) { p.Optional = []string{MechOutputCap} }, "always on"},
		{"always-on", func(p *Profile) { p.Disable = []string{MechTimeoutKill} }, "always on"},
		{"relative work dir", func(p *Profile) { p.WorkDir = "work" }, "absolute"},
		{"reserved destination", func(p *Profile) { p.ExtraROBinds = []Bind{{Src: "/usr", Dst: "/proc/x"}} }, "reserved"},
		{"bad env name", func(p *Profile) { p.Env.Allow = []string{"A=B"} }, "variable name"},
		{"relative ro bind", func(p *Profile) { p.ROBinds = []string{"usr"} }, "absolute"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := base()
			c.mut(p)
			err := p.WithDefaults().Validate()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want an error containing %q", err, c.want)
			}
		})
	}
	if _, err := ParseProfile([]byte(`{"version":1,"surprise":true}`)); err == nil {
		t.Fatal("an unknown field must be rejected")
	}
}

func TestOutputBudgetIsShared(t *testing.T) {
	b := &budget{limit: 10}
	so, se := &stream{b: b}, &stream{b: b}
	so.Write([]byte("123456"))
	se.Write([]byte("abcdefgh"))
	if b.used != 10 || !b.wasTruncated() {
		t.Fatalf("used=%d truncated=%v", b.used, b.wasTruncated())
	}
	if so.dropped || !se.dropped {
		t.Fatalf("dropped: stdout=%v stderr=%v", so.dropped, se.dropped)
	}
	if got := so.String(); got != "123456" {
		t.Fatalf("stdout %q", got)
	}
	if got := se.String(); !strings.HasPrefix(got, "abcd") || !strings.Contains(got, "output truncated at 10 bytes") {
		t.Fatalf("stderr %q", got)
	}
}

func TestBuildEnvInheritsNothingByDefault(t *testing.T) {
	lookup := func(k string) (string, bool) { return "from-parent", true }
	p := &Profile{Env: EnvPolicy{Set: map[string]string{"A": "1"}}}
	for _, kv := range buildEnv(p, lookup) {
		if strings.HasPrefix(kv, "SECRET") || strings.HasPrefix(kv, "USER=") {
			t.Fatalf("unexpected variable %q", kv)
		}
	}
	p.Env.Allow = []string{"B"}
	env := strings.Join(buildEnv(p, lookup), "\n")
	if !strings.Contains(env, "B=from-parent") || !strings.Contains(env, "A=1") || !strings.Contains(env, "PATH=") {
		t.Fatalf("env = %q", env)
	}
}

// A required mechanism with no evidence in the result is a refusal, not a pass.
func TestMissingEvidenceRefuses(t *testing.T) {
	p := (&Profile{Version: 1, WorkDir: t.TempDir()}).WithDefaults()
	res := &Result{Mechanisms: map[string]Mechanism{}}
	if r := refusalReason(p, res, false); r != "" {
		t.Fatalf("before the child reports, only known states count: %q", r)
	}
	r := refusalReason(p, res, true)
	if r == "" || !strings.Contains(r, "no evidence") || !strings.Contains(r, MechSeccomp) {
		t.Fatalf("a required mechanism without evidence must refuse, got %q", r)
	}
	for _, m := range p.Required {
		res.setMech(m, Active, "ok")
	}
	if r := refusalReason(p, res, true); r != "" {
		t.Fatalf("all required ACTIVE must not refuse: %q", r)
	}
}

func TestWeakeningsOnlyCgroupIsFree(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name string
		p    Profile
		want []string
	}{
		{"none", Profile{Version: 1, WorkDir: dir}, nil},
		{"cgroup optional", Profile{Version: 1, WorkDir: dir, Optional: []string{MechCgroup}}, nil},
		{"cgroup disabled", Profile{Version: 1, WorkDir: dir, Disable: []string{MechCgroup}}, nil},
		{"required only adds", Profile{Version: 1, WorkDir: dir, Required: []string{MechCgroup}}, nil},
		{"seccomp none", Profile{Version: 1, WorkDir: dir, Seccomp: SeccompNone}, []string{MechSeccomp}},
		{"optional and disable", Profile{Version: 1, WorkDir: dir, Optional: []string{MechNetNS, MechCgroup}, Disable: []string{MechPivotRoot, MechNetNS}}, []string{MechNetNS, MechPivotRoot}},
	}
	for _, c := range cases {
		got := c.p.WithDefaults().Weakenings()
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s: Weakenings = %v, want %v", c.name, got, c.want)
		}
	}
	for _, m := range AllMechanisms {
		if m == MechCgroup || m == MechOutputCap || m == MechTimeoutKill {
			continue
		}
		res, err := Run((&Profile{Version: 1, WorkDir: dir, Optional: []string{m}}), []string{"/bin/true"}, Options{})
		if err != nil || !res.Refused || res.ShellExitCode() != ExitRefused || res.Command == nil {
			t.Errorf("optional %s without AllowDegraded: err=%v res=%+v, want a refusal", m, err, res)
		}
	}
}

func TestDegradedExitCode(t *testing.T) {
	zero, one := 0, 1
	r := &Result{ExitCode: &zero, Degraded: true}
	if r.ShellExitCode() != ExitDegraded {
		t.Errorf("degraded success = %d, want %d", r.ShellExitCode(), ExitDegraded)
	}
	r.ExitCode = &one
	if r.ShellExitCode() != 1 {
		t.Errorf("degraded failure = %d, want the command's 1", r.ShellExitCode())
	}
	r = &Result{RunnerSignal: "SIGQUIT", Signal: "SIGKILL"}
	if r.ShellExitCode() != 131 {
		t.Errorf("runner SIGQUIT = %d, want 131", r.ShellExitCode())
	}
	for sig, want := range map[string]int{"SIGTERM": 143, "SIGINT": 130, "SIGHUP": 129} {
		if got := (&Result{RunnerSignal: sig}).ShellExitCode(); got != want {
			t.Errorf("runner %s = %d, want %d", sig, got, want)
		}
	}
}

func TestDuplicateJSONKeysAreRejected(t *testing.T) {
	bad := map[string]string{
		"top level":           `{"version":1,"network":"none","network":"loopback-only"}`,
		"case-insensitive":    `{"version":1,"network":"none","Network":"loopback-only"}`,
		"nested":              `{"version":1,"limits":{"cpu_seconds":1,"cpu_seconds":2}}`,
		"inside an array":     `{"version":1,"extra_ro_binds":[{"src":"/a","src":"/b","dst":"/x"}]}`,
		"required twice":      `{"version":1,"required":["seccomp"],"required":[]}`,
		"env.set exact twice": `{"version":1,"env":{"set":{"A":"1","A":"2"}}}`,
	}
	for name, doc := range bad {
		_, err := ParseProfile([]byte(doc))
		if err == nil || !strings.Contains(err.Error(), "duplicate key") {
			t.Errorf("%s: err = %v, want a duplicate key error", name, err)
		}
	}
	good := map[string]string{
		"env names differ by case": `{"version":1,"env":{"set":{"Path":"1","PATH":"2"}}}`,
		"same key in two objects":  `{"version":1,"limits":{"cpu_seconds":1},"extra_ro_binds":[{"src":"/a","dst":"/x"},{"src":"/b","dst":"/y"}]}`,
		"case-insensitive match":   `{"VERSION":1,"Network":"none"}`,
	}
	for name, doc := range good {
		if _, err := ParseProfile([]byte(doc)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
