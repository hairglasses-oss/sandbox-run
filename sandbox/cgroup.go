package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// cgroup v2 limits, best effort.
//
// An unprivileged process can use cgroup v2 only where a manager (systemd,
// for a user session) has delegated a subtree to it. The parent makes a
// child cgroup under its own cgroup and applies memory.max, pids.max and
// memory.swap.max for whichever controllers are enabled there. When no
// writable cgroup exists, or no controller is delegated, the mechanism is
// UNAVAILABLE and the result says that memory and process limits are
// enforced by rlimits only.

const cgroup2Magic = 0x63677270

type cgroupHandle struct {
	dir     string
	applied []string
}

func ownCgroupDir() (string, error) {
	var st unix.Statfs_t
	if err := unix.Statfs("/sys/fs/cgroup", &st); err != nil {
		return "", err
	}
	if int64(st.Type) != cgroup2Magic {
		return "", errors.New("/sys/fs/cgroup is not a cgroup v2 mount")
	}
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "0::") {
			p := strings.TrimSuffix(strings.TrimPrefix(line, "0::"), " (deleted)")
			return filepath.Join("/sys/fs/cgroup", p), nil
		}
	}
	return "", errors.New("no cgroup v2 entry in /proc/self/cgroup")
}

// newCgroup creates a child cgroup and applies the limits that the delegated
// controllers allow.
func newCgroup(l Limits) (*cgroupHandle, error) {
	base, err := ownCgroupDir()
	if err != nil {
		return nil, err
	}
	if err := unix.Access(base, unix.W_OK); err != nil {
		return nil, fmt.Errorf("own cgroup is not writable: %w", err)
	}
	dir := filepath.Join(base, fmt.Sprintf("sandbox-run-%d-%d", os.Getpid(), time.Now().UnixNano()%1000000))
	if err := os.Mkdir(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create cgroup: %w", err)
	}
	h := &cgroupHandle{dir: dir}
	write := func(file, val string) bool {
		return os.WriteFile(filepath.Join(dir, file), []byte(val), 0o644) == nil
	}
	if write("memory.max", strconv.FormatUint(l.MemoryBytes, 10)) {
		h.applied = append(h.applied, "memory.max")
		if write("memory.swap.max", "0") {
			h.applied = append(h.applied, "memory.swap.max")
		}
		if write("memory.oom.group", "1") {
			h.applied = append(h.applied, "memory.oom.group")
		}
	}
	if write("pids.max", strconv.FormatUint(l.MaxProcesses, 10)) {
		h.applied = append(h.applied, "pids.max")
	}
	if len(h.applied) == 0 {
		h.remove()
		return nil, errors.New("cgroup created but no controller (memory, pids) is delegated to it")
	}
	return h, nil
}

func (h *cgroupHandle) attach(pid int) error {
	return os.WriteFile(filepath.Join(h.dir, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0o644)
}

// kill sends SIGKILL to every process in the cgroup (cgroup.kill, Linux 5.14+).
func (h *cgroupHandle) kill() {
	_ = os.WriteFile(filepath.Join(h.dir, "cgroup.kill"), []byte("1"), 0o644)
}

func (h *cgroupHandle) remove() {
	for i := 0; i < 40; i++ {
		if err := os.Remove(h.dir); err == nil || os.IsNotExist(err) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func (h *cgroupHandle) detail() string {
	return "cgroup v2 limits applied: " + strings.Join(h.applied, ", ")
}
