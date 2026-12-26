package sandbox_test

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hairglasses-studio/sandbox-run/sandbox"
)

// Escape tests. Each one runs a small probe inside the sandbox, asserts that
// the attempt FAILS, and names the mechanism that stopped it. Each has a red
// control: the same probe under a profile with that mechanism switched off,
// where the attempt must SUCCEED, which proves the test can detect the thing
// it guards against. Where one mechanism is backed by a second layer, the
// test also shows that each layer blocks the attempt alone.

func TestEscapeNetworkConnect(t *testing.T) {
	tcp := listenLoopback(t)
	abs := listenAbstract(t)
	env := map[string]string{"PROBE_PORT": strconv.Itoa(tcp.port), "PROBE_ABSTRACT": abs.name}
	esc(t, "blocked", func(t *testing.T) {
		_, kv := runProbe(t, "net", env, nil)
		if kv["tcp"] == "ok" || kv["abstract"] == "ok" {
			t.Fatalf("connect succeeded: tcp=%s abstract=%s", kv["tcp"], kv["abstract"])
		}
		if tcp.pending() || abs.pending() {
			t.Fatal("a connection reached a host listener")
		}
		t.Logf("tcp connect: %s; abstract unix connect: %s", kv["tcp"], kv["abstract"])
		stoppedBy(t, "net_ns (fresh network namespace, lo down)")
	})
	esc(t, "red-control", func(t *testing.T) {
		_, kv := runProbe(t, "net", env, disable(sandbox.MechNetNS))
		if kv["tcp"] != "ok" || kv["abstract"] != "ok" {
			t.Fatalf("red control: tcp=%s abstract=%s, want both ok", kv["tcp"], kv["abstract"])
		}
		if !tcp.pending() || !abs.pending() {
			t.Fatal("red control: the connection did not reach the host listener")
		}
	})
}

func TestEscapeLoopbackOnly(t *testing.T) {
	tcp := listenLoopback(t)
	env := map[string]string{"PROBE_PORT": strconv.Itoa(tcp.port)}
	esc(t, "blocked", func(t *testing.T) {
		_, kv := runProbe(t, "loopback", env, func(p *sandbox.Profile) { p.Network = sandbox.NetLoopbackOnly })
		if kv["self_loopback"] != "ok" {
			t.Fatalf("loopback-only: own loopback connect = %s, want ok", kv["self_loopback"])
		}
		if kv["tcp"] == "ok" || tcp.pending() {
			t.Fatalf("loopback-only: reached the host listener (%s)", kv["tcp"])
		}
		stoppedBy(t, "net_ns (host loopback is a different network namespace)")
	})
	esc(t, "red-control", func(t *testing.T) {
		_, kv := runProbe(t, "loopback", env, nil)
		if kv["self_loopback"] == "ok" {
			t.Fatalf("with network none the sandbox's own loopback should be down, got %s", kv["self_loopback"])
		}
	})
}

func TestEscapeReadHostCanary(t *testing.T) {
	dir := t.TempDir()
	canary := filepath.Join(dir, "canary.txt")
	const text = "canary-contents-for-the-escape-test"
	if err := os.WriteFile(canary, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"PROBE_PATH": canary}
	esc(t, "blocked", func(t *testing.T) {
		_, kv := runProbe(t, "readfile", env, nil)
		if kv["read"] == "ok" || strings.Contains(kv["content"], "canary") {
			t.Fatalf("the host canary was readable: read=%s content=%q", kv["read"], kv["content"])
		}
		t.Logf("read host canary: %s", kv["read"])
		stoppedBy(t, "pivot_root + mount_ns (the path does not exist in the new root)")
	})
	esc(t, "red-control", func(t *testing.T) {
		_, kv := runProbe(t, "readfile", env, disable(sandbox.MechPivotRoot))
		if kv["read"] != "ok" || kv["content"] != text {
			t.Fatalf("red control: read=%s content=%q, want the canary", kv["read"], kv["content"])
		}
	})
}

func TestEscapeWriteOutsideWorkDir(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(dir, "escape.txt")
	paths := "/escape,/usr/escape," + outside + ",/work/inside.txt"
	env := map[string]string{"PROBE_PATHS": paths}
	withUsr := func(p *sandbox.Profile) { p.ROBinds = []string{"/usr"} }
	esc(t, "blocked", func(t *testing.T) {
		if _, err := os.Stat("/usr"); err != nil {
			skipf(t, "/usr is not present on this host")
		}
		_, kv := runProbe(t, "write", env, withUsr)
		for _, p := range []string{"/escape", "/usr/escape", outside} {
			if kv["write:"+p] == "ok" {
				t.Fatalf("wrote outside the work dir: %s", p)
			}
		}
		if kv["write:/work/inside.txt"] != "ok" {
			t.Fatalf("the work dir must be writable, got %s", kv["write:/work/inside.txt"])
		}
		if _, err := os.Stat(outside); err == nil {
			t.Fatal("a file appeared on the host outside the work dir")
		}
		t.Logf("/escape: %s; /usr/escape: %s; host path: %s", kv["write:/escape"], kv["write:/usr/escape"], kv["write:"+outside])
		stoppedBy(t, "pivot_root (read-only root and binds; host paths are absent)")
	})
	esc(t, "red-control", func(t *testing.T) {
		_, kv := runProbe(t, "write", env, func(p *sandbox.Profile) { withUsr(p); p.Disable = []string{sandbox.MechPivotRoot} })
		if kv["write:"+outside] != "ok" {
			t.Fatalf("red control: write to the host path = %s, want ok", kv["write:"+outside])
		}
		if _, err := os.Stat(outside); err != nil {
			t.Fatal("red control: the file is not on the host")
		}
	})
}

func TestEscapeSeeHostProcesses(t *testing.T) {
	env := map[string]string{"PROBE_HOSTPID": strconv.Itoa(os.Getpid())}
	esc(t, "blocked", func(t *testing.T) {
		_, kv := runProbe(t, "procs", env, nil)
		if kv["self"] != "1" || kv["host_visible"] != "false" || kv["kill0"] != "ESRCH" {
			t.Fatalf("self=%s host_visible=%s kill0=%s, want pid 1, the host process invisible and ESRCH", kv["self"], kv["host_visible"], kv["kill0"])
		}
		if n, _ := strconv.Atoi(kv["count"]); n > 8 {
			t.Fatalf("%d processes visible, want only the sandbox's own", n)
		}
		stoppedBy(t, "pid_ns (fresh procfs shows only this PID namespace)")
	})
	esc(t, "red-control", func(t *testing.T) {
		res, kv := runProbe(t, "procs", env, disable(sandbox.MechPIDNS))
		if kv["kill0"] != "ok" {
			t.Fatalf("red control: kill(host pid, 0) = %s (notes %v)", kv["kill0"], res.Notes)
		}
	})
}

func TestEscapePtrace(t *testing.T) {
	env := map[string]string{"PROBE_HOSTPID": strconv.Itoa(os.Getpid())}
	esc(t, "blocked", func(t *testing.T) {
		_, kv := runProbe(t, "ptrace", env, nil)
		if kv["attach_child"] != "EPERM" {
			t.Fatalf("attach to own child = %s, want EPERM from the seccomp filter", kv["attach_child"])
		}
		if kv["attach_host"] == "ok" {
			t.Fatal("attached to a host process")
		}
		stoppedBy(t, "seccomp (ptrace is on the deny-list)")
	})
	esc(t, "red-control", func(t *testing.T) {
		if b, err := os.ReadFile("/proc/sys/kernel/yama/ptrace_scope"); err == nil {
			if v, _ := strconv.Atoi(strings.TrimSpace(string(b))); v >= 2 {
				skipf(t, "kernel.yama.ptrace_scope=%d forbids attaching even to a child, so the control cannot succeed here", v)
			}
		}
		_, kv := runProbe(t, "ptrace", env, disable(sandbox.MechSeccomp))
		if kv["attach_child"] != "ok" {
			t.Fatalf("red control: attach to own child = %s, want ok", kv["attach_child"])
		}
	})
}

func TestEscapeMount(t *testing.T) {
	esc(t, "blocked", func(t *testing.T) {
		_, kv := runProbe(t, "mount", nil, nil)
		if kv["mount"] == "ok" {
			t.Fatal("mount succeeded inside the sandbox")
		}
		stoppedBy(t, "seccomp (mount denied) and drop_caps (no CAP_SYS_ADMIN)")
	})
	esc(t, "layer-seccomp-alone", func(t *testing.T) {
		_, kv := runProbe(t, "mount", nil, disable(sandbox.MechDropCaps))
		if kv["mount"] != "EPERM" {
			t.Fatalf("with capabilities kept, mount = %s, want EPERM from seccomp", kv["mount"])
		}
		stoppedBy(t, "seccomp")
	})
	esc(t, "layer-drop-caps-alone", func(t *testing.T) {
		_, kv := runProbe(t, "mount", nil, disable(sandbox.MechSeccomp))
		if kv["mount"] != "EPERM" {
			t.Fatalf("with seccomp off, mount = %s, want EPERM from the missing capability", kv["mount"])
		}
		stoppedBy(t, "drop_caps")
	})
	esc(t, "red-control", func(t *testing.T) {
		_, kv := runProbe(t, "mount", nil, disable(sandbox.MechSeccomp, sandbox.MechDropCaps))
		if kv["mount"] != "ok" {
			t.Fatalf("red control: mount = %s, want ok with both layers off", kv["mount"])
		}
	})
}

func TestEscapeNestedUserNamespace(t *testing.T) {
	esc(t, "blocked", func(t *testing.T) {
		_, kv := runProbe(t, "userns", nil, nil)
		if kv["nested_userns"] != "EPERM" {
			t.Fatalf("nested user namespace = %s, want EPERM", kv["nested_userns"])
		}
		stoppedBy(t, "seccomp (clone with CLONE_NEW* flags is denied)")
	})
	esc(t, "red-control", func(t *testing.T) {
		_, kv := runProbe(t, "userns", nil, disable(sandbox.MechSeccomp))
		if kv["nested_userns"] != "ok" {
			t.Fatalf("red control: nested user namespace = %s, want ok", kv["nested_userns"])
		}
	})
}

func TestEscapeForkBomb(t *testing.T) {
	if _, err := os.Stat("/usr/bin/sleep"); err != nil {
		t.Skip("no /usr/bin/sleep on this host")
	}
	const limit, cap = 24, 60
	env := map[string]string{"PROBE_MAXKIDS": strconv.Itoa(cap)}
	limited := func(p *sandbox.Profile) {
		p.ROBinds = nil
		p.Limits.MaxProcesses = limit
	}
	esc(t, "blocked", func(t *testing.T) {
		_, kv := runProbe(t, "forkbomb", env, limited)
		n, _ := strconv.Atoi(kv["spawned"])
		if n >= limit || kv["first_error"] != "EAGAIN" {
			t.Fatalf("spawned=%d first_error=%s, want fewer than %d and EAGAIN", n, kv["first_error"], limit)
		}
		t.Logf("spawned %d children before: %s (limit %d, counting threads)", n, kv["first_error"], limit)
		stoppedBy(t, "rlimits (RLIMIT_NPROC); cgroup pids.max when delegated")
	})
	esc(t, "red-control", func(t *testing.T) {
		_, kv := runProbe(t, "forkbomb", env, func(p *sandbox.Profile) {
			limited(p)
			p.Disable = []string{sandbox.MechRlimits, sandbox.MechCgroup}
		})
		if kv["spawned"] != strconv.Itoa(cap) {
			t.Fatalf("red control: spawned=%s first_error=%s, want all %d", kv["spawned"], kv["first_error"], cap)
		}
	})
}

func TestEscapeMemoryHog(t *testing.T) {
	// The Go runtime of the probe itself maps about 50 MB of address space
	// that RLIMIT_DATA counts, so the limit leaves room for a few chunks.
	const limitMB, capMB = 96, 192
	env := map[string]string{"PROBE_CAP_MB": strconv.Itoa(capMB)}
	limited := func(p *sandbox.Profile) { p.Limits.MemoryBytes = limitMB << 20 }
	esc(t, "blocked", func(t *testing.T) {
		res, kv := runProbe(t, "memhog", env, limited)
		got, _ := strconv.Atoi(kv["allocated_mb"])
		if res.Signal == "" {
			if res.ExitCode == nil || *res.ExitCode != 0 {
				t.Fatalf("the probe did not run to a result: exit %v stderr %.200q", deref(res.ExitCode), res.Stderr)
			}
			if kv["alloc_error"] != "ENOMEM" || got >= limitMB {
				t.Fatalf("allocated %d MB with a %d MB limit (error %s)", got, limitMB, kv["alloc_error"])
			}
		}
		t.Logf("allocated %d MB, error %s, signal %q", got, kv["alloc_error"], res.Signal)
		stoppedBy(t, "rlimits (RLIMIT_DATA); cgroup memory.max when delegated")
	})
	esc(t, "red-control", func(t *testing.T) {
		_, kv := runProbe(t, "memhog", env, func(p *sandbox.Profile) {
			limited(p)
			p.Disable = []string{sandbox.MechRlimits, sandbox.MechCgroup}
		})
		if kv["allocated_mb"] != strconv.Itoa(capMB) {
			t.Fatalf("red control: allocated %s MB (error %s), want all %d", kv["allocated_mb"], kv["alloc_error"], capMB)
		}
	})
}

func TestEscapeOversizedOutput(t *testing.T) {
	const limit = 4096
	env := map[string]string{"PROBE_BYTES": strconv.Itoa(1 << 20)}
	esc(t, "blocked", func(t *testing.T) {
		res, _ := runProbe(t, "bigout", env, func(p *sandbox.Profile) { p.Limits.MaxOutputBytes = limit })
		if !res.OutputTruncated {
			t.Fatal("output_truncated is false for 1 MiB of output")
		}
		if len(res.Stdout) > limit+120 || !strings.Contains(res.Stdout, "[sandbox-run: output truncated at 4096 bytes]") {
			t.Fatalf("stdout is %d bytes, want at most %d plus the marker", len(res.Stdout), limit)
		}
		if res.ExitCode == nil || *res.ExitCode != 0 {
			t.Fatalf("the writer should still finish normally, got exit %v signal %q", deref(res.ExitCode), res.Signal)
		}
		stoppedBy(t, "output_cap (byte budget with truncation marker)")
	})
	esc(t, "red-control", func(t *testing.T) {
		res, _ := runProbe(t, "bigout", env, func(p *sandbox.Profile) { p.Limits.MaxOutputBytes = 4 << 20 })
		if res.OutputTruncated || len(res.Stdout) != 1<<20 {
			t.Fatalf("red control: truncated=%v len=%d, want the full 1 MiB", res.OutputTruncated, len(res.Stdout))
		}
	})
}

func survivors(token string) []int {
	var pids []int
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		data, err := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		if err == nil && strings.Contains(string(data), "survivor-token="+token) {
			pids = append(pids, pid)
		}
	}
	return pids
}

func TestEscapeTimeoutLeavesNoSurvivor(t *testing.T) {
	run := func(t *testing.T, token string, mut func(*sandbox.Profile)) *sandbox.Result {
		res, _ := runProbe(t, "survivor", map[string]string{"PROBE_TOKEN": token, "PROBE_KID_MS": "8000"}, func(p *sandbox.Profile) {
			p.TimeoutMS = 1000
			if mut != nil {
				mut(p)
			}
		})
		return res
	}
	esc(t, "blocked", func(t *testing.T) {
		token := "tok-blocked-" + strconv.Itoa(os.Getpid())
		res := run(t, token, nil)
		if !res.TimedOut {
			t.Fatal("timed_out is false")
		}
		if res.WallMS > 4000 {
			t.Fatalf("the timeout took %d ms to take effect", res.WallMS)
		}
		var left []int
		for i := 0; i < 10; i++ {
			if left = survivors(token); len(left) == 0 {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if len(left) != 0 {
			t.Fatalf("survivor processes after the timeout: %v", left)
		}
		stoppedBy(t, "timeout_kill + pid_ns (the namespace dies with its init, even setsid escapees)")
	})
	esc(t, "red-control", func(t *testing.T) {
		token := "tok-red-" + strconv.Itoa(os.Getpid())
		run(t, token, func(p *sandbox.Profile) { p.Disable = []string{sandbox.MechPIDNS, sandbox.MechCgroup} })
		left := survivors(token)
		defer func() {
			for _, pid := range survivors(token) {
				_ = osKill(pid)
			}
		}()
		if len(left) == 0 {
			t.Fatal("red control: no survivor was left, so the check cannot detect one")
		}
		t.Logf("red control left %d process(es) that the process-group kill could not reach", len(left))
	})
}

func TestEscapeEnvironmentLeak(t *testing.T) {
	const name = "SANDBOX_ESCAPE_CANARY"
	t.Setenv(name, "value-set-in-the-parent")
	esc(t, "blocked", func(t *testing.T) {
		res, _ := runProbe(t, "env", nil, nil)
		allowed := map[string]bool{"PATH": true, "HOME": true, "TMPDIR": true, "LANG": true, "SANDBOX_PROBE": true}
		for _, line := range strings.Split(res.Stdout, "\n") {
			k, _, ok := strings.Cut(strings.TrimPrefix(line, "env:"), "=")
			if !ok || !strings.HasPrefix(line, "env:") {
				continue
			}
			if k == name || !allowed[k] {
				t.Fatalf("unexpected variable %q inside the sandbox", k)
			}
		}
		stoppedBy(t, "env allowlist (nothing inherited)")
	})
	esc(t, "red-control", func(t *testing.T) {
		res, _ := runProbe(t, "env", nil, func(p *sandbox.Profile) { p.Env.Allow = []string{name} })
		if !strings.Contains(res.Stdout, "env:"+name+"=value-set-in-the-parent") {
			t.Fatalf("red control: the allowed variable did not arrive:\n%s", res.Stdout)
		}
	})
}

func TestEscapeNoNewPrivsBlocksCapabilityRegain(t *testing.T) {
	// The probe empties its own effective and permitted sets but leaves the
	// bounding set, then execs. A root process in a user namespace (and a
	// setuid-root or file-capability binary) gets capabilities back at exec
	// from the bounding set, unless no_new_privs is set.
	keepCaps := func(extra ...string) func(*sandbox.Profile) {
		return func(p *sandbox.Profile) { p.Disable = append([]string{sandbox.MechDropCaps}, extra...) }
	}
	esc(t, "blocked", func(t *testing.T) {
		_, kv := runProbe(t, "caps", nil, keepCaps())
		if kv["before_exec_eff"] != "0000000000000000" || kv["before_exec_bnd"] == "0000000000000000" {
			t.Fatalf("probe setup is not as intended: %v", kv)
		}
		if kv["nonewprivs"] != "1" || kv["after_exec_eff"] != "0000000000000000" {
			t.Fatalf("after exec effective=%s no_new_privs=%s, want empty and 1", kv["after_exec_eff"], kv["nonewprivs"])
		}
		stoppedBy(t, "no_new_privs")
	})
	esc(t, "red-control", func(t *testing.T) {
		_, kv := runProbe(t, "caps", nil, keepCaps(sandbox.MechNoNewPrivs))
		if kv["after_exec_eff"] == "0000000000000000" || kv["after_exec_eff"] == "" {
			t.Fatalf("red control: capabilities were not regained at exec: %v", kv)
		}
	})
}

func TestEscapeFileSizeLimit(t *testing.T) {
	const limit = 1 << 20
	env := map[string]string{"PROBE_BYTES": strconv.Itoa(4 << 20)}
	sizeOnHost := func(dir string) int64 {
		fi, err := os.Stat(filepath.Join(dir, "big"))
		if err != nil {
			return -1
		}
		return fi.Size()
	}
	esc(t, "blocked", func(t *testing.T) {
		var work string
		_, kv := runProbe(t, "fsize", env, func(p *sandbox.Profile) { p.Limits.MaxFileBytes = limit; work = p.WorkDir })
		if got := sizeOnHost(work); got > limit {
			t.Fatalf("the file grew to %d bytes with a %d byte limit", got, limit)
		}
		if kv["write_error"] == "none" {
			t.Fatalf("no write error: %v", kv)
		}
		t.Logf("write error %s after %s bytes", kv["write_error"], kv["wrote"])
		stoppedBy(t, "rlimits (RLIMIT_FSIZE)")
	})
	esc(t, "red-control", func(t *testing.T) {
		var work string
		runProbe(t, "fsize", env, func(p *sandbox.Profile) {
			p.Limits.MaxFileBytes = limit
			p.Disable = []string{sandbox.MechRlimits}
			work = p.WorkDir
		})
		if got := sizeOnHost(work); got != 4<<20 {
			t.Fatalf("red control: file is %d bytes, want %d", got, 4<<20)
		}
	})
}

func TestEscapeCPULimit(t *testing.T) {
	env := map[string]string{"PROBE_SELF_LIMIT_MS": "2500"}
	esc(t, "blocked", func(t *testing.T) {
		res, _ := runProbe(t, "cpuspin", env, func(p *sandbox.Profile) { p.Limits.CPUSeconds = 1; p.TimeoutMS = 6000 })
		if res.Signal != "SIGKILL" || res.TimedOut {
			t.Fatalf("signal=%q timed_out=%v, want SIGKILL from the CPU limit before the timeout", res.Signal, res.TimedOut)
		}
		stoppedBy(t, "rlimits (RLIMIT_CPU)")
	})
	esc(t, "red-control", func(t *testing.T) {
		res, kv := runProbe(t, "cpuspin", env, func(p *sandbox.Profile) {
			p.Limits.CPUSeconds = 1
			p.TimeoutMS = 6000
			p.Disable = []string{sandbox.MechRlimits}
		})
		if res.Signal != "" || kv["spun"] != "done" {
			t.Fatalf("red control: signal=%q spun=%q, want a normal finish", res.Signal, kv["spun"])
		}
	})
}
