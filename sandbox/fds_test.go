package sandbox

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func leakyFD(t *testing.T) int {
	t.Helper()
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	if fl, _ := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); fl&unix.FD_CLOEXEC != 0 {
		t.Fatal("test setup: descriptor is already close-on-exec")
	}
	return fd
}

func isCloexec(t *testing.T, fd int) bool {
	t.Helper()
	fl, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil {
		t.Fatal(err)
	}
	return fl&unix.FD_CLOEXEC != 0
}

func TestSealDescriptorsBothRoutes(t *testing.T) {
	if _, err := os.Stat("/proc/self/fd"); err != nil {
		t.Skip("no /proc/self/fd on this host")
	}
	t.Run("proc-walk", func(t *testing.T) {
		fd := leakyFD(t)
		if err := sealWithProcWalk(); err != nil {
			t.Fatal(err)
		}
		if !isCloexec(t, fd) {
			t.Fatal("the /proc walk left a descriptor inheritable")
		}
	})
	t.Run("close-range", func(t *testing.T) {
		fd := leakyFD(t)
		if err := sealWithCloseRange(); err != nil {
			t.Skipf("close_range with CLOEXEC is not available here: %v", err)
		}
		if !isCloexec(t, fd) {
			t.Fatal("close_range left a descriptor inheritable")
		}
	})
	t.Run("either", func(t *testing.T) {
		fd := leakyFD(t)
		if err := sealDescriptors(); err != nil {
			t.Fatal(err)
		}
		if !isCloexec(t, fd) {
			t.Fatal("sealDescriptors left a descriptor inheritable")
		}
	})
}
