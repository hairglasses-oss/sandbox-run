package sandbox

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Options tune one run. The zero value is the normal, safe behavior.
type Options struct {
	// Getenv looks up caller variables named by env.allow. Default os.LookupEnv.
	Getenv func(string) (string, bool)
	// SimulateUnavailable makes the named mechanisms report UNAVAILABLE
	// without being applied. It exists to test fail-closed behavior.
	SimulateUnavailable []string
	// FaultInject makes a mechanism fail for real, through its own code path:
	// "seccomp" loads a filter the kernel rejects, so the actual error handling
	// runs (unlike SimulateUnavailable, which skips the mechanism). For tests.
	FaultInject []string
	// DryRun applies every mechanism, reports the evidence and stops before
	// the command would run. Used by "sandbox-run check".
	DryRun bool
	// AllowDegraded lets a profile weaken the sandbox: list a mechanism other
	// than cgroup in optional or disable, or set seccomp to none. Without it
	// such a profile is refused before anything runs. A run that then ends
	// with such a mechanism not ACTIVE is marked degraded.
	AllowDegraded bool
}

const setupTimeout = 15 * time.Second

// Run runs argv under the profile and returns the record of the run.
//
// An error is returned only when no record can be made (an invalid profile
// or no command). Every other outcome, including a refusal because a
// required mechanism is not ACTIVE, is a Result.
func Run(profile *Profile, argv []string, opts Options) (*Result, error) {
	p := profile.WithDefaults()
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if len(argv) == 0 && !opts.DryRun {
		return nil, errors.New("sandbox: no command given")
	}
	if len(argv) > 0 && argv[0] == "" {
		return nil, errors.New("sandbox: empty command name")
	}
	if opts.Getenv == nil {
		opts.Getenv = os.LookupEnv
	}
	// Pdeathsig fires when the thread that started the child exits, so keep
	// this goroutine on one thread for the whole run.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	w := watchSignals()
	defer w.stop()

	res := &Result{
		Schema: ResultSchema, Profile: p.Name, Command: argv, DryRun: opts.DryRun,
		Mechanisms: map[string]Mechanism{}, Kernel: kernelRelease(),
	}
	if weak := p.Weakenings(); len(weak) > 0 && !opts.AllowDegraded {
		res.Refused = true
		res.RefusedReason = "profile weakens isolation (optional, disable or seccomp none for " + strings.Join(weak, ", ") +
			"); only cgroup may be weakened by a profile alone, anything else needs the caller's allow-degraded"
		return res, nil
	}
	sim := map[string]bool{}
	for _, n := range opts.SimulateUnavailable {
		sim[n] = true
	}
	for _, n := range AllMechanisms {
		if !p.enabled(n) {
			res.setMech(n, Disabled, "switched off by the profile")
		}
	}
	res.setMech(MechOutputCap, Active, fmt.Sprintf("stdout and stderr share a %d byte budget", p.Limits.MaxOutputBytes))
	res.setMech(MechTimeoutKill, Active, fmt.Sprintf("wall-clock timeout %d ms; kills the process group and the PID namespace", p.TimeoutMS))

	plan, detail, flags := planNamespaces(p, sim)
	for _, n := range nsOrder {
		if plan[n] == planUnavailable {
			res.setMech(n, Unavailable, detail[n])
		}
	}

	var cg *cgroupHandle
	switch {
	case !p.enabled(MechCgroup):
	case sim[MechCgroup]:
		res.setMech(MechCgroup, Unavailable, "simulated unavailable (test hook)")
	default:
		h, err := newCgroup(p.Limits)
		if err != nil {
			res.setMech(MechCgroup, Unavailable, err.Error())
		} else {
			cg = h
			defer cg.remove()
		}
	}
	if cg == nil && p.enabled(MechCgroup) {
		res.note("cgroup v2 limits are not in force: memory and process limits are enforced by rlimits only")
	}

	if reason := refusalReason(p, res, false); reason != "" {
		res.Refused, res.RefusedReason = true, reason
		return res, nil
	}

	rootDir, err := os.MkdirTemp("", "sandbox-run-root-")
	if err != nil {
		res.Error = "make root directory: " + err.Error()
		return res, nil
	}
	defer os.Remove(rootDir)

	cfg := childConfig{
		Profile: *p, Command: argv, Env: buildEnv(p, opts.Getenv), RootDir: rootDir,
		ParentNS: nsSnapshot(), NSPlan: plan, NSDetail: detail,
		SimulateUnavailable: opts.SimulateUnavailable, FaultInject: opts.FaultInject, DryRun: opts.DryRun,
	}
	if s := w.hit(); s != "" {
		res.RunnerSignal = s
		res.Error = "interrupted by " + s + " before the sandbox started"
		return res, nil
	}
	runChild(p, &cfg, flags, cg, res, opts.DryRun, w)
	if s := w.hit(); s != "" {
		res.RunnerSignal = s
		if res.Error == "" {
			res.Error = "interrupted by " + s + "; the sandbox was killed and cleaned up"
		}
	}
	if !res.Refused && res.Error == "" {
		res.markDegraded()
	}
	return res, nil
}

// planNamespaces decides, per namespace, whether to request it, and returns
// the clone flags for the ones requested.
func planNamespaces(p *Profile, sim map[string]bool) (plan, detail map[string]string, flags uintptr) {
	plan, detail = map[string]string{}, map[string]string{}
	userUsable := p.enabled(MechUserNS) && !sim[MechUserNS] && probeNS(MechUserNS, false).OK
	for _, n := range nsOrder {
		switch {
		case !p.enabled(n):
			plan[n] = planDisabled
		case sim[n]:
			plan[n], detail[n] = planUnavailable, "simulated unavailable (test hook)"
		default:
			av := probeNS(n, userUsable && n != MechUserNS)
			if !av.OK {
				plan[n], detail[n] = planUnavailable, av.Detail
				continue
			}
			plan[n] = planRequest
			flags |= nsFlag[n]
		}
	}
	return plan, detail, flags
}

// refusalReason returns why the run must not start, or "". A mechanism the
// profile requires that is not ACTIVE blocks the run: never less isolation
// than was asked for. Once the child has reported (final), a required
// mechanism that has no entry at all counts as UNAVAILABLE; before that, only
// the mechanisms already decided can be judged.
func refusalReason(p *Profile, res *Result, final bool) string {
	var bad []string
	for _, n := range p.Required {
		m, ok := res.Mechanisms[n]
		if !ok {
			if final {
				bad = append(bad, fmt.Sprintf("%s is %s (no evidence was reported for it)", n, Unavailable))
			}
			continue
		}
		if m.State != Active {
			bad = append(bad, fmt.Sprintf("%s is %s (%s)", n, m.State, m.Detail))
		}
	}
	if len(bad) == 0 {
		return ""
	}
	return "required mechanism not active: " + strings.Join(bad, "; ")
}

func runChild(p *Profile, cfg *childConfig, flags uintptr, cg *cgroupHandle, res *Result, dry bool, w *interruptWatcher) {
	cfgR, cfgW, _ := os.Pipe()
	stR, stW, _ := os.Pipe()
	goR, goW, _ := os.Pipe()
	outR, outW, _ := os.Pipe()
	errR, errW, _ := os.Pipe()
	closeAll := func(fs ...*os.File) {
		for _, f := range fs {
			f.Close()
		}
	}
	defer closeAll(cfgW, stR, goW, outR, errR)

	cmd := exec.Command("/proc/self/exe")
	cmd.Args = []string{"sandbox-run-init"}
	cmd.Env = []string{initEnv + "=1"}
	cmd.Stdout, cmd.Stderr = outW, errW
	cmd.ExtraFiles = []*os.File{cfgR, stW, goR}
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: flags, Setsid: true, Pdeathsig: syscall.SIGKILL}
	if flags&syscall.CLONE_NEWUSER != 0 {
		cmd.SysProcAttr.UidMappings, cmd.SysProcAttr.GidMappings = idMaps()
	}
	startErr := cmd.Start()
	closeAll(cfgR, stW, goR, outW, errW)
	if startErr != nil {
		res.Error = "start child init: " + startErr.Error()
		return
	}
	k := &killer{pid: cmd.Process.Pid, cg: cg}
	w.attach(k)
	reaped := false
	reap := func() {
		if !reaped {
			reaped = true
			_ = cmd.Wait()
		}
	}
	abort := func(msg string) {
		res.Error = msg
		k.finish()
		reap()
	}

	go func() {
		_ = json.NewEncoder(cfgW).Encode(cfg)
		cfgW.Close()
	}()

	type statusLine struct {
		rep childReport
		err error
	}
	br := bufio.NewReader(stR)
	first := make(chan statusLine, 1)
	go func() {
		line, err := br.ReadBytes('\n')
		var rep childReport
		if err == nil || len(line) > 0 {
			if jerr := json.Unmarshal(line, &rep); jerr != nil {
				err = jerr
			} else {
				err = nil
			}
		}
		first <- statusLine{rep, err}
	}()
	var sl statusLine
	select {
	case sl = <-first:
	case <-time.After(setupTimeout):
		abort("child init did not report within " + setupTimeout.String())
		return
	}
	if sl.err != nil || sl.rep.Error != "" {
		msg := sl.rep.Error
		if msg == "" {
			msg = "child init exited before reporting: " + errString(sl.err)
		}
		abort("child init: " + msg)
		return
	}
	for n, m := range sl.rep.Mechanisms {
		res.Mechanisms[n] = m
	}
	for _, n := range sl.rep.Notes {
		res.note("%s", n)
	}
	res.ProcMask = sl.rep.ProcMask

	if cg != nil {
		if err := cg.attach(cmd.Process.Pid); err != nil {
			res.setMech(MechCgroup, Unavailable, "attach failed: "+err.Error())
			res.note("cgroup v2 limits are not in force: memory and process limits are enforced by rlimits only")
		} else {
			res.setMech(MechCgroup, Active, cg.detail())
		}
	}

	if reason := refusalReason(p, res, true); reason != "" {
		res.Refused, res.RefusedReason = true, reason
		goW.Close()
		k.finish()
		reap()
		return
	}
	if dry {
		goW.Close()
		k.finish()
		reap()
		return
	}

	start := time.Now()
	if _, err := goW.Write([]byte{1}); err != nil {
		abort("signal child init: " + err.Error())
		return
	}
	goW.Close()

	var timedOut atomic.Bool
	timer := time.AfterFunc(time.Duration(p.TimeoutMS)*time.Millisecond, func() { k.expire(&timedOut) })

	bud := &budget{limit: p.Limits.MaxOutputBytes}
	so, se := &stream{b: bud}, &stream{b: bud}
	var copies sync.WaitGroup
	copies.Add(2)
	go func() { defer copies.Done(); _, _ = io.Copy(so, outR) }()
	go func() { defer copies.Done(); _, _ = io.Copy(se, errR) }()

	var execErr string
	execDone := make(chan struct{})
	go func() {
		defer close(execDone)
		rest, _ := io.ReadAll(br)
		var rep childReport
		if json.Unmarshal(rest, &rep) == nil {
			execErr = rep.ExecError
		}
	}()

	// Wait for the exit without reaping, sweep the group and the cgroup while
	// the pid is still reserved by the zombie, and only then reap. A signal
	// sent to a pid after Wait could hit an unrelated process that reused it.
	_ = waitExit(cmd.Process.Pid)
	timer.Stop()
	res.WallMS = time.Since(start).Milliseconds()
	k.finish()
	waitErr := cmd.Wait()
	reaped = true
	<-execDone

	drained := make(chan struct{})
	go func() { copies.Wait(); close(drained) }()
	select {
	case <-drained:
	case <-time.After(400 * time.Millisecond):
		outR.Close()
		errR.Close()
		<-drained
		res.note("a process outside the kill set kept the output pipes open; output was cut at process exit")
	}
	res.Stdout, res.Stderr = so.String(), se.String()
	res.OutputTruncated = bud.wasTruncated()
	res.TimedOut = timedOut.Load()
	if execErr != "" {
		res.Error = "exec: " + execErr
	}

	if ps := cmd.ProcessState; ps != nil {
		res.CPUUserMS = ps.UserTime().Milliseconds()
		res.CPUSysMS = ps.SystemTime().Milliseconds()
		if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			res.Signal = signalName(ws.Signal())
		} else {
			code := ps.ExitCode()
			res.ExitCode = &code
		}
	} else if waitErr != nil {
		res.Error = "wait: " + waitErr.Error()
	}
}

func errString(err error) string {
	if err == nil {
		return "no data"
	}
	return err.Error()
}
