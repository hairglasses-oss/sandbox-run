package sandbox

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// Resource limits, set with setrlimit(2) in the child before the command runs.
//
// memory_bytes maps to RLIMIT_DATA, which counts the heap and private
// writable mappings (since Linux 4.7). It is a bound on the data segment,
// not an exact resident-set limit; the cgroup memory.max limit, when a
// cgroup is delegated, is the exact one. RLIMIT_AS is not used because
// runtimes that reserve large address ranges (Go, the JVM) break under it.
//
// max_processes maps to RLIMIT_NPROC and counts threads. Since Linux 5.14 it
// is counted per user namespace, so it bounds only this sandbox. On older
// kernels it counts every process of the caller's uid, and a cgroup pids.max
// limit is the reliable one.

type rlimitSpec struct {
	name string
	res  int
	val  uint64
}

// rlimitPlan lists the limits to set before the go signal. NPROC is set last
// (see nprocLimit) so the runtime can still start threads during setup.
func rlimitPlan(l Limits) []rlimitSpec {
	return []rlimitSpec{
		{"cpu", unix.RLIMIT_CPU, l.CPUSeconds},
		{"data", unix.RLIMIT_DATA, l.MemoryBytes},
		{"fsize", unix.RLIMIT_FSIZE, l.MaxFileBytes},
		{"nofile", unix.RLIMIT_NOFILE, l.MaxOpenFiles},
		{"core", unix.RLIMIT_CORE, 0},
	}
}

func nprocLimit(l Limits) rlimitSpec {
	return rlimitSpec{"nproc", unix.RLIMIT_NPROC, l.MaxProcesses}
}

func applyRlimit(s rlimitSpec) error {
	lim := unix.Rlimit{Cur: s.val, Max: s.val}
	if err := unix.Setrlimit(s.res, &lim); err != nil {
		return fmt.Errorf("setrlimit %s: %w", s.name, err)
	}
	var got unix.Rlimit
	if err := unix.Getrlimit(s.res, &got); err != nil {
		return fmt.Errorf("getrlimit %s: %w", s.name, err)
	}
	if got.Cur != s.val || got.Max != s.val {
		return fmt.Errorf("rlimit %s reads back %d/%d, want %d", s.name, got.Cur, got.Max, s.val)
	}
	return nil
}
