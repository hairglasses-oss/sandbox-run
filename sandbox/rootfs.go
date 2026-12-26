package sandbox

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// pivot_root into a minimal root.
//
// The new root is a small tmpfs that is made read-only once it is built.
// Into it go: read-only bind mounts of the system directories (nosuid,
// nodev), the work directory (the only writable host path), a tmpfs /tmp, a
// fresh procfs (which shows only this PID namespace), and a /dev with five
// bind-mounted device nodes. Then pivot_root(".", ".") and a lazy unmount of
// the old root leave no path back to the host filesystem.

const (
	msNoSymfollow  = 0x100  // MS_NOSYMFOLLOW
	stNoSymfollow  = 0x2000 // ST_NOSYMFOLLOW
	tmpfsMagic     = 0x01021994
	procSuperMagic = 0x9fa0
)

type rootSpec struct {
	NewRoot  string
	WorkDir  string
	ROBinds  []string
	Extra    []Bind
	TmpBytes uint64
	// OwnPIDNS is true when the sandbox is in a PID namespace of its own.
	OwnPIDNS bool
	// MaskSource replaces /dev/null as the file bound over the masked /proc
	// files. It exists so a test can make masking fail for real.
	MaskSource string
}

// rootReport is what buildRoot tells the caller for the result record.
type rootReport struct {
	Binds   int
	Masked  int
	Failed  []string
	ProcOK  bool
	DevOK   bool
	Skipped []string
	Notes   []string
}

// inheritedMountFlags returns the mount flags the source mount already has.
// Inside a user namespace some of them are locked, so a remount must repeat them.
func inheritedMountFlags(path string) (uintptr, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, fmt.Errorf("statfs %s: %w", path, err)
	}
	var f uintptr
	pairs := []struct {
		st int64
		ms uintptr
	}{
		{unix.ST_NOSUID, unix.MS_NOSUID},
		{unix.ST_NODEV, unix.MS_NODEV},
		{unix.ST_NOEXEC, unix.MS_NOEXEC},
		{unix.ST_NOATIME, unix.MS_NOATIME},
		{unix.ST_NODIRATIME, unix.MS_NODIRATIME},
		{unix.ST_RELATIME, unix.MS_RELATIME},
		{stNoSymfollow, msNoSymfollow},
	}
	for _, p := range pairs {
		if int64(st.Flags)&p.st != 0 {
			f |= p.ms
		}
	}
	return f, nil
}

func unixPrivateRoot() error {
	return unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, "")
}

func ensureParent(path string) error {
	return os.MkdirAll(filepath.Dir(path), 0o755)
}

// bindReadOnly bind-mounts src at root+dst and remounts it read-only.
// A symlink that is one of the system directories (such as /bin -> usr/bin)
// is recreated as a symlink when keepLink is set.
func bindReadOnly(root, src, dst string, keepLink bool) (skipped string, err error) {
	fi, err := os.Lstat(src)
	if err != nil {
		if os.IsNotExist(err) {
			return src + " (absent on this host)", nil
		}
		return "", err
	}
	target := filepath.Join(root, dst)
	if fi.Mode()&os.ModeSymlink != 0 {
		if keepLink {
			link, err := os.Readlink(src)
			if err != nil {
				return "", err
			}
			if err := ensureParent(target); err != nil {
				return "", err
			}
			return "", os.Symlink(link, target)
		}
		resolved, err := filepath.EvalSymlinks(src)
		if err != nil {
			return "", err
		}
		src = resolved
		if fi, err = os.Stat(src); err != nil {
			return "", err
		}
	}
	if fi.IsDir() {
		if err := os.MkdirAll(target, 0o755); err != nil {
			return "", err
		}
	} else {
		if err := ensureParent(target); err != nil {
			return "", err
		}
		f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return "", err
		}
		f.Close()
	}
	if err := unix.Mount(src, target, "", unix.MS_BIND, ""); err != nil {
		return "", fmt.Errorf("bind %s: %w", src, err)
	}
	inh, err := inheritedMountFlags(src)
	if err != nil {
		return "", err
	}
	flags := uintptr(unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV) | inh
	if err := unix.Mount("", target, "", flags, ""); err != nil {
		return "", fmt.Errorf("remount read-only %s: %w", src, err)
	}
	return "", nil
}

// buildRoot assembles the new root and pivots into it. After it returns the
// process's root is the new root and the old root is gone.
func buildRoot(s rootSpec) (*rootReport, error) {
	rep := &rootReport{}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return nil, fmt.Errorf("make mounts private: %w", err)
	}
	if err := unix.Mount("tmpfs", s.NewRoot, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=0755,size=2m"); err != nil {
		return nil, fmt.Errorf("mount root tmpfs: %w", err)
	}
	for _, d := range []string{"proc", "tmp", "dev", "work"} {
		if err := os.Mkdir(filepath.Join(s.NewRoot, d), 0o755); err != nil {
			return nil, err
		}
	}
	for _, d := range s.ROBinds {
		skipped, err := bindReadOnly(s.NewRoot, d, d, true)
		if err != nil {
			return nil, err
		}
		if skipped != "" {
			rep.Skipped = append(rep.Skipped, skipped)
		} else {
			rep.Binds++
		}
	}
	for _, b := range s.Extra {
		if _, err := bindReadOnly(s.NewRoot, b.Src, b.Dst, false); err != nil {
			return nil, err
		}
		rep.Binds++
	}

	work := filepath.Join(s.NewRoot, "work")
	if err := unix.Mount(s.WorkDir, work, "", unix.MS_BIND, ""); err != nil {
		return nil, fmt.Errorf("bind work dir: %w", err)
	}
	inh, err := inheritedMountFlags(s.WorkDir)
	if err != nil {
		return nil, err
	}
	if err := unix.Mount("", work, "", uintptr(unix.MS_BIND|unix.MS_REMOUNT|unix.MS_NOSUID|unix.MS_NODEV)|inh, ""); err != nil {
		return nil, fmt.Errorf("remount work dir nosuid,nodev: %w", err)
	}

	tmpOpts := fmt.Sprintf("mode=1777,size=%d", s.TmpBytes)
	if err := unix.Mount("tmpfs", filepath.Join(s.NewRoot, "tmp"), "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, tmpOpts); err != nil {
		return nil, fmt.Errorf("mount /tmp: %w", err)
	}

	procDir := filepath.Join(s.NewRoot, "proc")
	if s.OwnPIDNS {
		if err := unix.Mount("proc", procDir, "proc", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
			rep.Notes = append(rep.Notes, fmt.Sprintf("no /proc in the sandbox: mounting procfs failed: %v", err))
		} else {
			rep.ProcOK = true
		}
	} else {
		// A new procfs can only be mounted by the owner of the PID namespace.
		// Without a PID namespace of its own the sandbox shares the host's,
		// so the host procfs is bound in, and the note says so.
		inh, err := inheritedMountFlags("/proc")
		if err == nil {
			if err = unix.Mount("/proc", procDir, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
				err = fmt.Errorf("bind /proc: %w", err)
			}
		}
		if err == nil {
			if err = unix.Mount("", procDir, "", uintptr(unix.MS_BIND|unix.MS_REMOUNT|unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC)|inh, ""); err != nil {
				err = fmt.Errorf("remount /proc nosuid,nodev,noexec: %w", err)
			}
		}
		if err != nil {
			rep.Notes = append(rep.Notes, fmt.Sprintf("no /proc in the sandbox: %v", err))
		} else {
			rep.ProcOK = true
			rep.Notes = append(rep.Notes, "no PID namespace: /proc is the host's procfs and shows host processes")
		}
	}

	if rep.ProcOK {
		src := "/dev/null"
		if s.MaskSource != "" {
			src = s.MaskSource
		}
		maskProc(procDir, rep, src)
	}
	if err := buildDev(filepath.Join(s.NewRoot, "dev"), rep); err != nil {
		rep.Notes = append(rep.Notes, fmt.Sprintf("minimal /dev incomplete: %v", err))
	}

	if err := unix.Chdir(s.NewRoot); err != nil {
		return nil, err
	}
	if err := unix.PivotRoot(".", "."); err != nil {
		return nil, fmt.Errorf("pivot_root: %w", err)
	}
	if err := unix.Unmount(".", unix.MNT_DETACH); err != nil {
		return nil, fmt.Errorf("unmount old root: %w", err)
	}
	if err := unix.Chdir("/"); err != nil {
		return nil, err
	}
	if err := unix.Mount("", "/", "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV, ""); err != nil {
		return nil, fmt.Errorf("remount new root read-only: %w", err)
	}
	return rep, nil
}

// buildDev makes /dev: a small tmpfs holding five bind-mounted device nodes
// and the usual symlinks. Device nodes are bound, never created with mknod.
func buildDev(dev string, rep *rootReport) error {
	if err := unix.Mount("tmpfs", dev, "tmpfs", unix.MS_NOSUID|unix.MS_NOEXEC, "mode=0755,size=64k"); err != nil {
		return fmt.Errorf("mount /dev tmpfs: %w", err)
	}
	for _, n := range []string{"null", "zero", "full", "random", "urandom"} {
		src := "/dev/" + n
		if _, err := os.Lstat(src); err != nil {
			continue
		}
		dst := filepath.Join(dev, n)
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY, 0o666)
		if err != nil {
			return err
		}
		f.Close()
		if err := unix.Mount(src, dst, "", unix.MS_BIND, ""); err != nil {
			return fmt.Errorf("bind %s: %w", src, err)
		}
	}
	for link, target := range map[string]string{
		"fd": "/proc/self/fd", "stdin": "/proc/self/fd/0",
		"stdout": "/proc/self/fd/1", "stderr": "/proc/self/fd/2",
	} {
		if err := os.Symlink(target, filepath.Join(dev, link)); err != nil {
			return err
		}
	}
	// The tmpfs itself is sealed last: read-only, and without suid, device
	// and exec rights. The device nodes are separate bind mounts on top of it
	// and keep working; nothing new can be created.
	if err := unix.Mount("", dev, "", uintptr(unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC), ""); err != nil {
		return fmt.Errorf("seal /dev read-only: %w", err)
	}
	rep.DevOK = true
	return nil
}

// maskedProcFiles are single files in /proc that describe the host kernel or
// the host machine and are of no use to a code-execution sandbox. Each is
// covered by a bind mount of /dev/null. Files that are per-process
// (/proc/self/mountinfo, mountstats, cgroup, and /proc/mounts, which is a
// symlink into /proc/self) cannot be masked with one mount and stay visible;
// the README lists exactly what stays readable and why.
var maskedProcFiles = []string{
	"cmdline", "kallsyms", "kcore", "kmsg", "keys", "key-users", "modules",
	"iomem", "ioports", "timer_list", "sched_debug", "latency_stats",
	"vmallocinfo", "slabinfo", "config.gz", "sysrq-trigger",
	"partitions", "diskstats", "loadavg", "uptime",
	"stat", "vmstat", "interrupts", "softirqs", "schedstat", "zoneinfo", "buddyinfo", "swaps", "consoles",
	"sys/kernel/core_pattern", "sys/kernel/random/boot_id",
}

// maskProc covers the files above that exist. A failure to mask one file is
// not fatal (the file is information, not a way out) but it is recorded: the
// names go in rep.Failed and become the proc_mask state and a warning.
func maskProc(procDir string, rep *rootReport, src string) {
	masked := 0
	for _, name := range maskedProcFiles {
		target := filepath.Join(procDir, name)
		if _, err := os.Lstat(target); err != nil {
			continue
		}
		if err := unix.Mount(src, target, "", unix.MS_BIND, ""); err != nil {
			rep.Failed = append(rep.Failed, name)
			rep.Notes = append(rep.Notes, fmt.Sprintf("could not mask /proc/%s: %v", name, err))
			continue
		}
		masked++
	}
	rep.Masked = masked
}

// maskSource is "" (use /dev/null) unless the fault "procmask" asks for a
// source the kernel cannot bind, so that every mask attempt really fails.
func maskSource(inject map[string]bool) string {
	if inject["procmask"] {
		return "/nonexistent-mask-source"
	}
	return ""
}

// procMaskState turns the outcome of maskProc into the recorded state.
func (r *rootReport) procMaskState() *ProcMask {
	if !r.ProcOK {
		return &ProcMask{State: Unavailable, Detail: "no /proc in the sandbox"}
	}
	if len(r.Failed) > 0 {
		return &ProcMask{State: Unavailable, Masked: r.Masked, Failed: r.Failed,
			Detail: fmt.Sprintf("%d of %d files could not be masked", len(r.Failed), len(r.Failed)+r.Masked)}
	}
	return &ProcMask{State: Active, Masked: r.Masked, Detail: "single host-describing files are bound to /dev/null"}
}

// verifyRoot reads back that the root is a read-only tmpfs.
func verifyRoot(procMounted bool) error {
	var st unix.Statfs_t
	if err := unix.Statfs("/", &st); err != nil {
		return err
	}
	if int64(st.Type) != tmpfsMagic {
		return fmt.Errorf("root filesystem type is %#x, want tmpfs", st.Type)
	}
	if int64(st.Flags)&unix.ST_RDONLY == 0 {
		return fmt.Errorf("root is not read-only")
	}
	if _, err := os.Stat("/.oldroot"); err == nil {
		return fmt.Errorf("old root is still visible")
	}
	if procMounted {
		if err := unix.Statfs("/proc", &st); err != nil || int64(st.Type) != procSuperMagic {
			return fmt.Errorf("/proc is not a procfs (%v)", err)
		}
	}
	return nil
}
