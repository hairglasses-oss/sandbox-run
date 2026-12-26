package sandbox

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

const initEnv = "SANDBOX_RUN_INIT"

// File descriptors the parent passes to the child init.
const (
	fdConfig = 3 // parent -> child: the JSON config, then EOF
	fdStatus = 4 // child -> parent: JSON report lines; closes on exec
	fdGo     = 5 // parent -> child: one byte to proceed, EOF to abort
)

// childConfig is everything the child init needs. It crosses a pipe, not the
// environment, so the sandboxed command never sees it.
type childConfig struct {
	Profile             Profile           `json:"profile"`
	Command             []string          `json:"command"`
	Env                 []string          `json:"env"`
	RootDir             string            `json:"root_dir"`
	ParentNS            map[string]string `json:"parent_ns"`
	NSPlan              map[string]string `json:"ns_plan"`
	NSDetail            map[string]string `json:"ns_detail"`
	SimulateUnavailable []string          `json:"simulate_unavailable,omitempty"`
	FaultInject         []string          `json:"fault_inject,omitempty"`
	DryRun              bool              `json:"dry_run,omitempty"`
}

const (
	planRequest     = "request"
	planUnavailable = "unavailable"
	planDisabled    = "disabled"
)

// childReport is what the child tells the parent.
type childReport struct {
	Mechanisms map[string]Mechanism `json:"mechanisms,omitempty"`
	Notes      []string             `json:"notes,omitempty"`
	Error      string               `json:"error,omitempty"`
	ExecError  string               `json:"exec_error,omitempty"`
	ProcMask   *ProcMask            `json:"proc_mask,omitempty"`
}

// MaybeRunInit must be the first call of main (and of TestMain). When the
// process was started as the in-sandbox init it applies the isolation and
// executes the command, and never returns. Otherwise it returns at once.
func MaybeRunInit() {
	switch os.Getenv(initEnv) {
	case "":
		return
	case "probe":
		os.Exit(0)
	}
	os.Exit(childMain())
}

func childMain() int {
	runtime.LockOSThread()
	cfgF := os.NewFile(fdConfig, "config")
	statusF := os.NewFile(fdStatus, "status")
	goF := os.NewFile(fdGo, "go")
	if cfgF == nil || statusF == nil || goF == nil {
		fmt.Fprintln(os.Stderr, "sandbox init: control descriptors are missing")
		return 125
	}
	for _, fd := range []int{fdConfig, fdStatus, fdGo} {
		syscall.CloseOnExec(fd)
	}
	enc := json.NewEncoder(statusF)
	fail := func(format string, args ...any) int {
		_ = enc.Encode(childReport{Error: fmt.Sprintf(format, args...)})
		return 125
	}

	var cfg childConfig
	if err := json.NewDecoder(cfgF).Decode(&cfg); err != nil {
		return fail("read config: %v", err)
	}
	cfgF.Close()

	rep := childReport{Mechanisms: map[string]Mechanism{}}
	set := func(name string, s State, detail string) {
		rep.Mechanisms[name] = Mechanism{State: s, Detail: detail}
	}
	p := &cfg.Profile
	sim := map[string]bool{}
	for _, n := range cfg.SimulateUnavailable {
		sim[n] = true
	}
	inject := map[string]bool{}
	for _, n := range cfg.FaultInject {
		inject[n] = true
	}

	for _, name := range nsOrder {
		switch cfg.NSPlan[name] {
		case planDisabled:
			set(name, Disabled, "switched off by the profile")
		case planUnavailable:
			set(name, Unavailable, cfg.NSDetail[name])
		default:
			if id, err := verifyNS(cfg.ParentNS, name); err != nil {
				set(name, Unavailable, err.Error())
			} else {
				set(name, Active, "new "+id)
			}
		}
	}
	nsActive := func(n string) bool { return rep.Mechanisms[n].State == Active }

	if nsActive(MechUTSNS) {
		if err := setHostname("sandbox"); err != nil {
			rep.Notes = append(rep.Notes, "hostname not set: "+err.Error())
		}
	}

	pivoted := false
	switch {
	case !p.enabled(MechPivotRoot):
		set(MechPivotRoot, Disabled, "switched off by the profile")
	case sim[MechPivotRoot]:
		set(MechPivotRoot, Unavailable, "simulated unavailable (test hook)")
	case !nsActive(MechMountNS):
		set(MechPivotRoot, Unavailable, "needs an active mount namespace")
	default:
		rr, err := buildRoot(rootSpec{
			NewRoot: cfg.RootDir, WorkDir: p.WorkDir, ROBinds: p.ROBinds,
			Extra: p.ExtraROBinds, TmpBytes: p.Limits.TmpBytes, OwnPIDNS: nsActive(MechPIDNS), MaskSource: maskSource(inject),
		})
		if err == nil {
			err = verifyRoot(rr.ProcOK)
		}
		if err != nil {
			set(MechPivotRoot, Unavailable, err.Error())
			break
		}
		pivoted = true
		rep.ProcMask = rr.procMaskState()
		rep.Notes = append(rep.Notes, rr.Notes...)
		if len(rr.Skipped) > 0 {
			rep.Notes = append(rep.Notes, "read-only binds skipped: "+strings.Join(rr.Skipped, ", "))
		}
		set(MechPivotRoot, Active, fmt.Sprintf("read-only tmpfs root, %d read-only binds, writable /work and /tmp, fresh /proc=%v (%d host-describing files masked), read-only /dev", rr.Binds, rr.ProcOK, rr.Masked))
	}
	if !pivoted && nsActive(MechMountNS) {
		_ = unixPrivateRoot()
	}

	if nsActive(MechNetNS) && p.Network == NetLoopbackOnly {
		if err := bringUpLoopback(); err != nil {
			return failReport(enc, "network is loopback-only but lo could not be brought up: %v", err)
		}
		m := rep.Mechanisms[MechNetNS]
		m.Detail += "; lo up (loopback-only)"
		rep.Mechanisms[MechNetNS] = m
	}

	switch {
	case !p.enabled(MechRlimits):
		set(MechRlimits, Disabled, "switched off by the profile")
	case sim[MechRlimits]:
		set(MechRlimits, Unavailable, "simulated unavailable (test hook)")
	default:
		var bad error
		for _, s := range rlimitPlan(p.Limits) {
			if bad = applyRlimit(s); bad != nil {
				break
			}
		}
		if bad != nil {
			set(MechRlimits, Unavailable, bad.Error())
		} else {
			set(MechRlimits, Active, "cpu, data (memory), fsize, nofile, core set; nproc applied last")
		}
	}

	switch {
	case !p.enabled(MechNoNewPrivs):
		set(MechNoNewPrivs, Disabled, "switched off by the profile")
	case sim[MechNoNewPrivs]:
		set(MechNoNewPrivs, Unavailable, "simulated unavailable (test hook)")
	default:
		if err := setNoNewPrivs(); err != nil {
			set(MechNoNewPrivs, Unavailable, err.Error())
		} else {
			set(MechNoNewPrivs, Active, "PR_SET_NO_NEW_PRIVS reads back 1")
		}
	}

	switch {
	case !p.enabled(MechSeccomp):
		set(MechSeccomp, Disabled, "switched off by the profile")
	case sim[MechSeccomp]:
		set(MechSeccomp, Unavailable, "simulated unavailable (test hook)")
	default:
		install := installSeccomp
		if inject["seccomp"] {
			install = func() error { return loadSeccompProgram(rejectedProgram()) }
		}
		if err := install(); err != nil {
			set(MechSeccomp, Unavailable, err.Error())
		} else {
			a, _ := nativeArch()
			set(MechSeccomp, Active, fmt.Sprintf("deny-list filter for %s, mode 2 reads back", a.name))
		}
	}

	switch {
	case !p.enabled(MechDropCaps):
		set(MechDropCaps, Disabled, "switched off by the profile")
	case sim[MechDropCaps]:
		set(MechDropCaps, Unavailable, "simulated unavailable (test hook)")
	default:
		err := dropAllCaps()
		if err == nil {
			err = verifyNoCaps()
		}
		if err != nil {
			set(MechDropCaps, Unavailable, err.Error())
		} else {
			set(MechDropCaps, Active, "ambient, bounding, effective, permitted and inheritable sets are empty; securebits locked")
		}
	}

	for n := range inject {
		if name, ok := strings.CutPrefix(n, "omit:"); ok {
			delete(rep.Mechanisms, name)
		}
	}
	if err := enc.Encode(rep); err != nil {
		return 125
	}
	if cfg.DryRun {
		return 0
	}

	buf := make([]byte, 1)
	if n, _ := goF.Read(buf); n != 1 {
		return 0
	}
	goF.Close()

	return execCommand(enc, &cfg, pivoted, rep.Mechanisms[MechRlimits].State == Active)
}

func failReport(enc *json.Encoder, format string, args ...any) int {
	_ = enc.Encode(childReport{Error: fmt.Sprintf(format, args...)})
	return 125
}

func execCommand(enc *json.Encoder, cfg *childConfig, pivoted, limitProcs bool) int {
	execFail := func(format string, args ...any) int {
		_ = enc.Encode(childReport{ExecError: fmt.Sprintf(format, args...)})
		return 127
	}
	dir := cfg.Profile.WorkDir
	if pivoted {
		dir = "/work"
	}
	if err := os.Chdir(dir); err != nil {
		return execFail("chdir %s: %v", dir, err)
	}
	if limitProcs {
		if err := applyRlimit(nprocLimit(cfg.Profile.Limits)); err != nil {
			return execFail("%v", err)
		}
	}
	path, err := lookInEnv(cfg.Command[0], cfg.Env)
	if err != nil {
		return execFail("%v", err)
	}
	if err := sealDescriptors(); err != nil {
		return execFail("%v", err)
	}
	if err := syscall.Exec(path, cfg.Command, cfg.Env); err != nil {
		return execFail("exec %s: %v", path, err)
	}
	return 127
}

// lookInEnv resolves a command name with the PATH of the sandbox environment,
// inside the (new) root.
func lookInEnv(name string, env []string) (string, error) {
	if strings.Contains(name, "/") {
		return name, nil
	}
	path := "/usr/bin:/bin"
	for _, e := range env {
		if strings.HasPrefix(e, "PATH=") {
			path = e[5:]
		}
	}
	for _, d := range strings.Split(path, ":") {
		if d == "" {
			continue
		}
		c := filepath.Join(d, name)
		if fi, err := os.Stat(c); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return c, nil
		}
	}
	return "", fmt.Errorf("executable %q not found in PATH=%s", name, path)
}
