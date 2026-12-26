package sandbox

import (
	"fmt"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

const closeRangeCloexec = 1 << 2 // CLOSE_RANGE_CLOEXEC

// sealDescriptors marks every descriptor above 2 close-on-exec, so that
// nothing the caller of sandbox-run left open (a directory descriptor, an open
// file, a socket) is still there when the command starts. A directory
// descriptor would be a way around pivot_root: openat on it reaches the host
// tree. The runner's own control descriptors are already close-on-exec and
// stay usable until the exec, which is how an exec failure is reported.
//
// It uses close_range(2) and falls back to walking /proc/self/fd. When neither
// works it returns an error, and the run fails closed.
func sealDescriptors() error {
	if err := sealWithCloseRange(); err == nil {
		return nil
	}
	if err := sealWithProcWalk(); err != nil {
		return fmt.Errorf("cannot make inherited descriptors close-on-exec: %w", err)
	}
	return nil
}

func sealWithCloseRange() error {
	return unix.CloseRange(3, ^uint(0), closeRangeCloexec)
}

func sealWithProcWalk() error {
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return err
	}
	for _, e := range ents {
		fd, err := strconv.Atoi(e.Name())
		if err != nil || fd < 3 {
			continue
		}
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if err == unix.EBADF {
			continue // the directory handle of this very listing
		}
		if err != nil {
			return err
		}
		if flags&unix.FD_CLOEXEC != 0 {
			continue
		}
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, flags|unix.FD_CLOEXEC); err != nil && err != unix.EBADF {
			return err
		}
	}
	return nil
}
