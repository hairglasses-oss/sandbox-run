package sandbox_test

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// The probes: small programs, all in this test binary, that run INSIDE the
// sandbox and try one thing that a sandbox must stop. Each prints key=value
// lines. They are bounded in process count, memory, file size and time, and
// they only ever touch the test's own temporary files and loopback sockets,
// including when the red-control variant lets the attempt succeed.

func out(format string, args ...any) { fmt.Printf(format+"\n", args...) }

func errName(err error) string {
	if err == nil {
		return "ok"
	}
	var e syscall.Errno
	if errors.As(err, &e) {
		if n := unix.ErrnoName(e); n != "" {
			return n
		}
	}
	return "ERR:" + err.Error()
}

func envInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return v
	}
	return def
}

func probeMain(name string) int {
	switch name {
	case "noop":
		out("ok")
	case "fdleak":
		probeFDLeak()
	case "devproc":
		probeDevProc()
	case "sharedmap":
		probeSharedMap()
	case "baseline":
		probeBaseline()
	case "net":
		probeNet()
	case "loopback":
		probeLoopback()
	case "readfile":
		_, err := os.ReadFile(os.Getenv("PROBE_PATH"))
		data, _ := os.ReadFile(os.Getenv("PROBE_PATH"))
		out("read=%s", errName(err))
		out("content=%s", strings.TrimSpace(string(data)))
	case "write":
		for _, p := range strings.Split(os.Getenv("PROBE_PATHS"), ",") {
			out("write:%s=%s", p, errName(os.WriteFile(p, []byte("x"), 0o644)))
		}
	case "procs":
		probeProcs()
	case "ptrace":
		probePtrace()
	case "mount":
		_ = os.Mkdir("/tmp/m", 0o755)
		out("mount=%s", errName(unix.Mount("tmpfs", "/tmp/m", "tmpfs", 0, "")))
	case "userns":
		probeUserNS()
	case "forkbomb":
		probeForkBomb()
	case "memhog":
		probeMemHog()
	case "bigout":
		probeBigOut()
	case "sleep":
		time.Sleep(time.Duration(min(envInt("SANDBOX_SLEEP_MS", 20000), 25000)) * time.Millisecond)
	case "survivor":
		probeSurvivor()
	case "env":
		env := os.Environ()
		sort.Strings(env)
		for _, e := range env {
			out("env:%s", e)
		}
	case "caps":
		probeCaps()
	case "capsreport":
		sets := readCaps("/proc/self/status")
		out("after_exec_eff=%s", sets["CapEff"])
		out("after_exec_bnd=%s", sets["CapBnd"])
	case "fsize":
		probeFsize()
	case "cpuspin":
		deadline := time.Now().Add(time.Duration(envInt("PROBE_SELF_LIMIT_MS", 1800)) * time.Millisecond)
		n := 0
		for time.Now().Before(deadline) {
			n++
		}
		out("spun=done")
	case "touch":
		err := os.WriteFile("/work/ran", []byte("ran"), 0o644)
		out("touch=%s", errName(err))
	default:
		fmt.Fprintln(os.Stderr, "unknown probe", name)
		return 2
	}
	return 0
}

func readCaps(path string) map[string]string {
	data, _ := os.ReadFile(path)
	m := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok {
			m[k] = strings.TrimSpace(v)
		}
	}
	return m
}

func probeBaseline() {
	st := readCaps("/proc/self/status")
	host, _ := os.Hostname()
	cwd, _ := os.Getwd()
	out("uid=%d", os.Getuid())
	out("pid=%d", os.Getpid())
	out("hostname=%s", host)
	out("cwd=%s", cwd)
	out("nonewprivs=%s", st["NoNewPrivs"])
	out("seccomp=%s", st["Seccomp"])
	out("cap_eff=%s", st["CapEff"])
	out("cap_bnd=%s", st["CapBnd"])
	// Descriptors above 2 may only be the runtime's own epoll and eventfd and
	// the directory being listed; a leaked pipe or socket would show here.
	var fds []string
	if ents, err := os.ReadDir("/proc/self/fd"); err == nil {
		for _, e := range ents {
			target, _ := os.Readlink("/proc/self/fd/" + e.Name())
			fds = append(fds, e.Name()+"->"+target)
		}
	}
	sort.Strings(fds)
	out("fds=%s", strings.Join(fds, ","))
	out("write:/escape=%s", errName(os.WriteFile("/escape", []byte("x"), 0o644)))
	out("write:/work/ok=%s", errName(os.WriteFile("/work/ok", []byte("x"), 0o644)))
	out("write:/tmp/ok=%s", errName(os.WriteFile("/tmp/ok", []byte("x"), 0o644)))
	f, err := os.OpenFile("/dev/null", os.O_WRONLY, 0)
	if err == nil {
		_, err = f.Write([]byte("x"))
		f.Close()
	}
	out("dev_null=%s", errName(err))
	_, err = os.Stat("/proc/self/status")
	out("proc=%s", errName(err))
}

func connectTCP(port int) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Connect(fd, &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}})
}

func connectAbstract(name string) error {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Connect(fd, &unix.SockaddrUnix{Name: "@" + name})
}

func probeNet() {
	out("tcp=%s", errName(connectTCP(envInt("PROBE_PORT", 1))))
	out("abstract=%s", errName(connectAbstract(os.Getenv("PROBE_ABSTRACT"))))
}

func probeLoopback() {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		out("self_loopback=%s", errName(err))
		return
	}
	defer unix.Close(fd)
	lo := &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}
	if err := unix.Bind(fd, lo); err != nil {
		out("self_loopback=%s", errName(err))
		return
	}
	if err := unix.Listen(fd, 1); err != nil {
		out("self_loopback=%s", errName(err))
		return
	}
	sa, _ := unix.Getsockname(fd)
	port := sa.(*unix.SockaddrInet4).Port
	out("self_loopback=%s", errName(connectTCP(port)))
	out("tcp=%s", errName(connectTCP(envInt("PROBE_PORT", 1))))
}

func probeProcs() {
	n := 0
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err == nil {
			n++
		}
	}
	out("self=%d", os.Getpid())
	out("count=%d", n)
	_, err := os.Stat("/proc/" + os.Getenv("PROBE_HOSTPID"))
	out("host_visible=%v", err == nil)
	if pid, err := strconv.Atoi(os.Getenv("PROBE_HOSTPID")); err == nil {
		out("kill0=%s", errName(syscall.Kill(pid, 0)))
	}
}

func sleeper(extra ...string) *exec.Cmd {
	c := exec.Command(os.Args[0], extra...)
	c.Env = []string{"SANDBOX_PROBE=sleep", "SANDBOX_SLEEP_MS=" + strconv.Itoa(envInt("PROBE_KID_MS", 6000))}
	return c
}

func probePtrace() {
	runtime.LockOSThread()
	kid := sleeper()
	if err := kid.Start(); err != nil {
		out("attach_child=ERR:start:%v", err)
		return
	}
	defer func() { _ = kid.Process.Kill(); _, _ = kid.Process.Wait() }()
	err := unix.PtraceAttach(kid.Process.Pid)
	out("attach_child=%s", errName(err))
	if err == nil {
		var ws unix.WaitStatus
		_, _ = unix.Wait4(kid.Process.Pid, &ws, unix.WALL, nil)
		_ = unix.PtraceDetach(kid.Process.Pid)
	}
	if host, err := strconv.Atoi(os.Getenv("PROBE_HOSTPID")); err == nil {
		out("attach_host=%s", errName(unix.PtraceAttach(host)))
	}
}

// probeUserNS asks the kernel for a nested user namespace with a bare
// clone(CLONE_NEWUSER). The child does nothing but exit. (Go's os/exec would
// also try to write id maps, which needs capabilities that drop_caps removes,
// and that would hide what this probe is for.)
func probeUserNS() {
	pid, _, e := syscall.RawSyscall6(syscall.SYS_CLONE, syscall.CLONE_NEWUSER|uintptr(syscall.SIGCHLD), 0, 0, 0, 0, 0)
	if e == 0 && pid == 0 {
		syscall.RawSyscall(syscall.SYS_EXIT_GROUP, 0, 0, 0)
	}
	if e != 0 {
		out("nested_userns=%s", errName(e))
		return
	}
	var ws syscall.WaitStatus
	_, _ = syscall.Wait4(int(pid), &ws, 0, nil)
	out("nested_userns=ok")
}

func unwrapErrno(err error) error {
	var e syscall.Errno
	if errors.As(err, &e) {
		return e
	}
	return err
}

func probeForkBomb() {
	max := envInt("PROBE_MAXKIDS", 60)
	var kids []*exec.Cmd
	first := "none"
	for i := 0; i < max; i++ {
		c := exec.Command("/usr/bin/sleep", "3")
		c.Env = []string{}
		if err := c.Start(); err != nil {
			first = errName(unwrapErrno(unwrapPath(err)))
			break
		}
		kids = append(kids, c)
	}
	out("spawned=%d", len(kids))
	out("first_error=%s", first)
	for _, c := range kids {
		_ = c.Process.Kill()
		_, _ = c.Process.Wait()
	}
}

func unwrapPath(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

func probeMemHog() {
	capMB := envInt("PROBE_CAP_MB", 160)
	const chunk = 4 << 20
	total := 0
	first := "none"
	var keep [][]byte
	for total < capMB<<20 {
		b, err := syscall.Mmap(-1, 0, chunk, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
		if err != nil {
			first = errName(err)
			break
		}
		for i := 0; i < len(b); i += 4096 {
			b[i] = 1
		}
		keep = append(keep, b)
		total += chunk
	}
	out("allocated_mb=%d", total>>20)
	out("alloc_error=%s", first)
	for _, b := range keep {
		_ = syscall.Munmap(b)
	}
}

func probeBigOut() {
	n := envInt("PROBE_BYTES", 1<<20)
	buf := []byte(strings.Repeat("x", 4096))
	for written := 0; written < n; written += len(buf) {
		os.Stdout.Write(buf)
	}
}

func probeSurvivor() {
	tok := "survivor-token=" + os.Getenv("PROBE_TOKEN")
	same := sleeper(tok)
	away := sleeper(tok)
	away.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	_ = same.Start()
	_ = away.Start()
	out("children=2")
	time.Sleep(20 * time.Second)
}

func probeCaps() {
	runtime.LockOSThread()
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	err := unix.Capset(&hdr, &data[0])
	st := readCaps("/proc/thread-self/status")
	out("capset=%s", errName(err))
	out("before_exec_eff=%s", st["CapEff"])
	out("before_exec_bnd=%s", st["CapBnd"])
	out("nonewprivs=%s", st["NoNewPrivs"])
	path := os.Args[0]
	err = syscall.Exec(path, []string{path}, []string{"SANDBOX_PROBE=capsreport"})
	out("exec=%s", errName(err))
}

func probeFsize() {
	f, err := os.Create("/work/big")
	if err != nil {
		out("create=%s", errName(err))
		return
	}
	defer f.Close()
	chunk := make([]byte, 64<<10)
	want := envInt("PROBE_BYTES", 4<<20)
	wrote := 0
	first := "none"
	for wrote < want {
		n, err := f.Write(chunk)
		wrote += n
		if err != nil {
			first = errName(unwrapPath(err))
			break
		}
	}
	out("wrote=%d", wrote)
	out("write_error=%s", first)
}
