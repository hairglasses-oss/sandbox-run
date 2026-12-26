package sandbox_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// probeFDLeak tries to use the descriptors named in PROBE_DIRFD and
// PROBE_FILEFD, which the test process opened without close-on-exec. A
// directory descriptor reaches the host tree even after pivot_root, so a
// command that inherits one has escaped the root.
func probeFDLeak() {
	if dir, err := strconv.Atoi(os.Getenv("PROBE_DIRFD")); err == nil {
		fd, err := unix.Openat(dir, os.Getenv("PROBE_NAME"), unix.O_RDONLY, 0)
		if err != nil {
			out("dir_open=%s", errName(err))
		} else {
			buf := make([]byte, 64)
			n, _ := unix.Read(fd, buf)
			out("dir_open=ok")
			out("dir_content=%s", strings.TrimSpace(string(buf[:max(n, 0)])))
			unix.Close(fd)
		}
	}
	if fd, err := strconv.Atoi(os.Getenv("PROBE_FILEFD")); err == nil {
		buf := make([]byte, 64)
		n, err := unix.Pread(fd, buf, 0)
		out("file_read=%s", errName(err))
		if err == nil {
			out("file_content=%s", strings.TrimSpace(string(buf[:n])))
		}
	}
}

func openLeaky(t *testing.T, path string, flags int) int {
	t.Helper()
	low, err := syscall.Open(path, flags, 0)
	if err != nil {
		t.Fatal(err)
	}
	// F_DUPFD returns a descriptor without close-on-exec, numbered above the
	// control descriptors (3 to 5) that the runner hands to its child.
	fd, err := unix.FcntlInt(uintptr(low), unix.F_DUPFD, 20)
	syscall.Close(low)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(fd) })
	if fl, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0); e != 0 || fl&syscall.FD_CLOEXEC != 0 {
		t.Fatalf("test setup: descriptor %d is close-on-exec (flags %d, errno %v)", fd, fl, e)
	}
	return fd
}

func TestEscapeInheritedFileDescriptors(t *testing.T) {
	canaryDir := t.TempDir()
	const name = "fd-canary.txt"
	const secret = "host-only-canary-for-fd-test"
	if err := os.WriteFile(filepath.Join(canaryDir, name), []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dirFD := openLeaky(t, canaryDir, syscall.O_RDONLY|syscall.O_DIRECTORY)
	fileFD := openLeaky(t, filepath.Join(canaryDir, name), syscall.O_RDONLY)
	env := map[string]string{
		"PROBE_DIRFD": strconv.Itoa(dirFD), "PROBE_FILEFD": strconv.Itoa(fileFD), "PROBE_NAME": name,
	}

	// Control: with no sandbox at all the same probe, started the same way,
	// reads the canary through both inherited descriptors.
	t.Run("control-unsandboxed", func(t *testing.T) {
		cmd := exec.Command(exePath())
		cmd.Env = []string{"SANDBOX_PROBE=fdleak", "PROBE_DIRFD=" + env["PROBE_DIRFD"], "PROBE_FILEFD=" + env["PROBE_FILEFD"], "PROBE_NAME=" + name}
		data, err := cmd.Output()
		if err != nil {
			t.Fatalf("control probe: %v", err)
		}
		kv := parseKV(string(data))
		if kv["dir_content"] != secret || kv["file_content"] != secret {
			t.Fatalf("control: the probe cannot read the canary through inherited descriptors: %v", kv)
		}
	})

	esc(t, "blocked", func(t *testing.T) {
		_, kv := runProbe(t, "fdleak", env, nil)
		if kv["dir_open"] != "EBADF" || kv["file_read"] != "EBADF" {
			t.Fatalf("an inherited descriptor reached the command: %v", kv)
		}
		if strings.Contains(kv["dir_content"]+kv["file_content"], secret) {
			t.Fatal("the host canary was read through an inherited descriptor")
		}
		stoppedBy(t, "descriptor hygiene (every descriptor above 2 is close-on-exec before exec)")
	})
}
