package sandbox

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// Kernel probing: can this process create each kind of namespace? The answer
// comes from trying (clone a trivial child with the flag), never from reading
// a configuration file, because AppArmor and seccomp policies can refuse what
// the sysctls allow.

// Availability is one probe result.
type Availability struct {
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// Kernel describes what this kernel and process allow.
type Kernel struct {
	Release    string                  `json:"release"`
	Arch       string                  `json:"arch"`
	Namespaces map[string]Availability `json:"namespaces"`
}

type nsKey struct {
	name     string
	withUser bool
}

var (
	probeMu    sync.Mutex
	probeCache = map[nsKey]Availability{}
)

func kernelRelease() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return "unknown"
	}
	return unix.ByteSliceToString(u.Release[:])
}

func trivialBinary() (path string, env []string) {
	for _, c := range []string{"/usr/bin/true", "/bin/true"} {
		if _, err := os.Stat(c); err == nil {
			return c, nil
		}
	}
	return "/proc/self/exe", []string{initEnv + "=probe"}
}

func idMaps() ([]syscall.SysProcIDMap, []syscall.SysProcIDMap) {
	return []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		[]syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}}
}

// probeNS tries to start a trivial child in one new namespace. For every
// namespace except the user namespace, withUser says whether the attempt is
// made inside a new user namespace (the unprivileged way).
func probeNS(name string, withUser bool) Availability {
	key := nsKey{name, withUser}
	probeMu.Lock()
	defer probeMu.Unlock()
	if a, ok := probeCache[key]; ok {
		return a
	}
	flags := nsFlag[name]
	if withUser {
		flags |= syscall.CLONE_NEWUSER
	}
	bin, env := trivialBinary()
	cmd := exec.Command(bin)
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: flags}
	if flags&syscall.CLONE_NEWUSER != 0 {
		cmd.SysProcAttr.UidMappings, cmd.SysProcAttr.GidMappings = idMaps()
	}
	var a Availability
	if err := cmd.Run(); err != nil {
		a = Availability{Detail: explainNSFailure(name, err)}
	} else {
		a = Availability{OK: true}
	}
	probeCache[key] = a
	return a
}

func explainNSFailure(name string, err error) string {
	msg := err.Error()
	var hints []string
	if b, e := os.ReadFile("/proc/sys/user/max_user_namespaces"); e == nil && strings.TrimSpace(string(b)) == "0" {
		hints = append(hints, "user.max_user_namespaces is 0")
	}
	if b, e := os.ReadFile("/proc/sys/kernel/unprivileged_userns_clone"); e == nil && strings.TrimSpace(string(b)) == "0" {
		hints = append(hints, "kernel.unprivileged_userns_clone is 0")
	}
	if b, e := os.ReadFile("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"); e == nil && strings.TrimSpace(string(b)) == "1" {
		hints = append(hints, "AppArmor restricts unprivileged user namespaces")
	}
	if len(hints) > 0 {
		msg += " (" + strings.Join(hints, "; ") + ")"
	}
	return fmt.Sprintf("cannot create a %s namespace: %s", name, msg)
}

// ProbeKernel reports which namespaces this process can create. Every
// non-user namespace is probed inside a new user namespace.
func ProbeKernel() *Kernel {
	k := &Kernel{Release: kernelRelease(), Arch: archName(), Namespaces: map[string]Availability{}}
	k.Namespaces[MechUserNS] = probeNS(MechUserNS, false)
	for _, n := range nsOrder[1:] {
		k.Namespaces[n] = probeNS(n, true)
	}
	return k
}

func archName() string {
	if a, err := nativeArch(); err == nil {
		return a.name
	}
	return "unsupported"
}
