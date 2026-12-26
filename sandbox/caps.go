package sandbox

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// Two small mechanisms live here.
//
// no_new_privs (PR_SET_NO_NEW_PRIVS) makes execve unable to grant privilege
// that the caller does not already have: setuid and setgid bits and file
// capabilities stop working, and a process that is root inside the user
// namespace cannot regain capabilities from the bounding set by exec'ing.
//
// drop_caps removes every capability: the ambient set, the whole bounding
// set, and the effective, permitted and inheritable sets. It also locks the
// securebits so a later exec as uid 0 does not hand capabilities back.

const (
	secbitNoRoot                 = 1 << 0
	secbitNoRootLocked           = 1 << 1
	secbitNoCapAmbientRaise      = 1 << 6
	secbitNoCapAmbientRaiseLockd = 1 << 7

	secbitsWanted = secbitNoRoot | secbitNoRootLocked | secbitNoCapAmbientRaise | secbitNoCapAmbientRaiseLockd
)

func setNoNewPrivs() error {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", err)
	}
	v, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	if err != nil || v != 1 {
		return fmt.Errorf("no_new_privs reads back %d (%v)", v, err)
	}
	return nil
}

func dropAllCaps() error {
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil {
		return fmt.Errorf("clear ambient caps: %w", err)
	}
	for c := 0; c < 64; c++ {
		err := unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(c), 0, 0, 0)
		if err == unix.EINVAL {
			break
		}
		if err != nil {
			return fmt.Errorf("drop bounding cap %d: %w", c, err)
		}
	}
	if err := unix.Prctl(unix.PR_SET_SECUREBITS, uintptr(secbitsWanted), 0, 0, 0); err != nil {
		return fmt.Errorf("set securebits: %w", err)
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capset(&hdr, &data[0]); err != nil {
		return fmt.Errorf("capset: %w", err)
	}
	return nil
}

// verifyNoCaps reads the capability state back with capget and prctl, which
// work without /proc.
func verifyNoCaps() error {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return fmt.Errorf("capget: %w", err)
	}
	for i, d := range data {
		if d.Effective != 0 || d.Permitted != 0 || d.Inheritable != 0 {
			return fmt.Errorf("capability word %d reads back eff=%#x perm=%#x inh=%#x", i, d.Effective, d.Permitted, d.Inheritable)
		}
	}
	for c := 0; c < 64; c++ {
		in, err := unix.PrctlRetInt(unix.PR_CAPBSET_READ, uintptr(c), 0, 0, 0)
		if err == unix.EINVAL {
			break
		}
		if err != nil || in != 0 {
			return fmt.Errorf("capability %d is still in the bounding set (%v)", c, err)
		}
		amb, err := unix.PrctlRetInt(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_IS_SET, uintptr(c), 0, 0)
		if err != nil || amb != 0 {
			return fmt.Errorf("capability %d is still ambient (%v)", c, err)
		}
	}
	bits, err := unix.PrctlRetInt(unix.PR_GET_SECUREBITS, 0, 0, 0, 0)
	if err != nil || bits&secbitsWanted != secbitsWanted {
		return fmt.Errorf("securebits read back %#x (%v)", bits, err)
	}
	return nil
}
