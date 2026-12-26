package sandbox

import (
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// Namespaces: user, mount, PID, IPC, UTS and network. They are created by the
// parent with clone(2) flags (SysProcAttr.Cloneflags) when it starts the
// child init, and each one is then checked from inside by comparing the
// namespace identity with the parent's. A namespace is reported ACTIVE only
// when the identity differs, not because a flag was passed.

var nsOrder = []string{MechUserNS, MechMountNS, MechPIDNS, MechIPCNS, MechUTSNS, MechNetNS}

var nsFlag = map[string]uintptr{
	MechUserNS:  syscall.CLONE_NEWUSER,
	MechMountNS: syscall.CLONE_NEWNS,
	MechPIDNS:   syscall.CLONE_NEWPID,
	MechIPCNS:   syscall.CLONE_NEWIPC,
	MechUTSNS:   syscall.CLONE_NEWUTS,
	MechNetNS:   syscall.CLONE_NEWNET,
}

var nsLink = map[string]string{
	MechUserNS:  "user",
	MechMountNS: "mnt",
	MechPIDNS:   "pid",
	MechIPCNS:   "ipc",
	MechUTSNS:   "uts",
	MechNetNS:   "net",
}

// nsSnapshot reads the namespace identities of the calling process.
func nsSnapshot() map[string]string {
	out := map[string]string{}
	for _, name := range nsOrder {
		l, err := os.Readlink("/proc/self/ns/" + nsLink[name])
		if err == nil {
			out[name] = l
		}
	}
	return out
}

// verifyNS compares the identity seen from the child with the parent's.
func verifyNS(parent map[string]string, name string) (string, error) {
	want, ok := parent[name]
	if !ok {
		return "", fmt.Errorf("parent namespace identity for %s is unknown", name)
	}
	got, err := os.Readlink("/proc/self/ns/" + nsLink[name])
	if err != nil {
		return "", err
	}
	if got == want {
		return "", fmt.Errorf("child shares the parent's %s namespace (%s)", name, got)
	}
	return got, nil
}

func setHostname(name string) error {
	if err := unix.Sethostname([]byte(name)); err != nil {
		return fmt.Errorf("sethostname: %w", err)
	}
	got, err := os.Hostname()
	if err != nil || got != name {
		return fmt.Errorf("hostname reads back %q (%v)", got, err)
	}
	return nil
}

// bringUpLoopback sets the lo interface up inside a fresh network namespace,
// where it starts down. Needs CAP_NET_ADMIN over the namespace, which the
// child has as root of its user namespace until drop_caps runs.
func bringUpLoopback() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("socket: %w", err)
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return fmt.Errorf("SIOCGIFFLAGS lo: %w", err)
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr); err != nil {
		return fmt.Errorf("SIOCSIFFLAGS lo: %w", err)
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return err
	}
	if ifr.Uint16()&unix.IFF_UP == 0 {
		return fmt.Errorf("lo is still down after SIOCSIFFLAGS")
	}
	return nil
}
