package sandbox_test

import (
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// probeDevProc looks at the sandbox's /dev and /proc.
func probeDevProc() {
	f, err := os.OpenFile("/dev/null", os.O_WRONLY, 0)
	if err == nil {
		_, err = f.Write([]byte("x"))
		f.Close()
	}
	out("dev_null_write=%s", errName(err))
	for _, n := range []string{"zero", "urandom", "random"} {
		buf := make([]byte, 16)
		f, err := os.Open("/dev/" + n)
		if err == nil {
			var got int
			got, err = f.Read(buf)
			if err == nil && got != 16 {
				out("dev_%s_short=%d", n, got)
			}
			f.Close()
		}
		out("dev_%s_read=%s", n, errName(err))
	}
	if f, err := os.OpenFile("/dev/plain", os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
		f.Close()
		out("dev_create=ok")
	} else {
		out("dev_create=%s", errName(err))
	}
	out("dev_mknod=%s", errName(unix.Mknod("/dev/mknodded", unix.S_IFCHR|0o666, int(unix.Mkdev(1, 3)))))
	var st unix.Statfs_t
	if err := unix.Statfs("/dev", &st); err == nil {
		var flags []string
		for name, bit := range map[string]int64{"rdonly": unix.ST_RDONLY, "nosuid": unix.ST_NOSUID, "nodev": unix.ST_NODEV, "noexec": unix.ST_NOEXEC} {
			if int64(st.Flags)&bit != 0 {
				flags = append(flags, name)
			}
		}
		out("dev_flags=%s", strings.Join(sortedStrings(flags), ","))
	}
	for _, p := range []string{"/proc/cmdline", "/proc/kallsyms", "/proc/kmsg", "/proc/modules", "/proc/keys", "/proc/version", "/proc/partitions", "/proc/diskstats", "/proc/loadavg", "/proc/uptime", "/proc/sys/kernel/core_pattern", "/proc/sys/kernel/random/boot_id", "/proc/cpuinfo", "/proc/meminfo", "/proc/stat", "/proc/vmstat", "/proc/interrupts", "/proc/softirqs", "/proc/schedstat", "/proc/zoneinfo", "/proc/buddyinfo", "/proc/swaps", "/proc/consoles", "/proc/filesystems", "/proc/devices", "/proc/misc", "/proc/crypto", "/proc/cgroups", "/proc/tty/drivers"} {
		data, err := os.ReadFile(p)
		out("proc:%s=%s:%d", p, errName(err), len(data))
	}
	_, err = os.Stat("/proc/self/mountinfo")
	out("mountinfo=%s", errName(err))
}

func sortedStrings(in []string) []string {
	for i := range in {
		for j := i + 1; j < len(in); j++ {
			if in[j] < in[i] {
				in[i], in[j] = in[j], in[i]
			}
		}
	}
	return in
}

func TestEscapeDevIsReadOnlyAndProcIsMasked(t *testing.T) {
	esc(t, "dev-read-only-nodes-still-work", func(t *testing.T) {
		_, kv := runProbe(t, "devproc", nil, nil)
		for _, k := range []string{"dev_null_write", "dev_zero_read", "dev_urandom_read", "dev_random_read"} {
			if kv[k] != "ok" {
				t.Errorf("%s = %q, the standard device node must keep working", k, kv[k])
			}
		}
		if kv["dev_create"] == "ok" {
			t.Error("a file could be created in /dev")
		}
		if kv["dev_mknod"] == "ok" {
			t.Error("a device node could be created in /dev")
		}
		for _, f := range []string{"rdonly", "nosuid", "nodev", "noexec"} {
			if !strings.Contains(kv["dev_flags"], f) {
				t.Errorf("/dev flags %q lack %s", kv["dev_flags"], f)
			}
		}
		stoppedBy(t, "pivot_root (/dev is a read-only, nosuid, nodev, noexec tmpfs)")
	})
	esc(t, "proc-single-file-leaks-masked", func(t *testing.T) {
		_, kv := runProbe(t, "devproc", nil, nil)
		for _, p := range maskedForTest {
			v := kv["proc:"+p]
			if v != "ok:0" && !strings.HasPrefix(v, "EACCES") && !strings.HasPrefix(v, "ENOENT") {
				t.Errorf("%s reads %q, want it masked (empty) or absent", p, v)
			}
		}
		stoppedBy(t, "pivot_root (single /proc files are masked with /dev/null)")
	})
	esc(t, "red-control", func(t *testing.T) {
		_, kv := runProbe(t, "devproc", nil, disable("pivot_root"))
		for _, p := range maskedForTest {
			if v := kv["proc:"+p]; !strings.HasPrefix(v, "ok:") || v == "ok:0" {
				t.Errorf("red control: without the new root %s should read as the host's, got %q", p, v)
			}
		}
		if kv["proc:/proc/cmdline"] == "ok:0" || !strings.HasPrefix(kv["proc:/proc/cmdline"], "ok:") {
			t.Fatalf("red control: without the new root /proc/cmdline should read as the host's, got %q", kv["proc:/proc/cmdline"])
		}
	})
}

// maskedForTest are the single /proc files that must read empty (or be
// absent) inside the sandbox. cpuinfo and meminfo are kept on purpose
// (runtimes size themselves from them) and are asserted readable.
var maskedForTest = []string{
	"/proc/cmdline", "/proc/kallsyms", "/proc/partitions", "/proc/diskstats",
	"/proc/loadavg", "/proc/uptime", "/proc/sys/kernel/core_pattern",
	"/proc/sys/kernel/random/boot_id",
	"/proc/stat", "/proc/vmstat", "/proc/interrupts", "/proc/softirqs",
	"/proc/schedstat", "/proc/zoneinfo", "/proc/buddyinfo", "/proc/swaps",
	"/proc/consoles",
}

// readableHostWide are host-wide files that stay readable on purpose or
// because one bind mount cannot hide them. The README lists exactly these;
// the test fails if one becomes unreadable (then the README is out of date).
var readableHostWide = []string{
	"/proc/filesystems", "/proc/devices", "/proc/misc", "/proc/crypto",
	"/proc/cgroups", "/proc/tty/drivers",
}

func TestProcFilesKeptForRuntimesStayReadable(t *testing.T) {
	requireSandbox(t)
	_, kv := runProbe(t, "devproc", nil, nil)
	for _, p := range append([]string{"/proc/cpuinfo", "/proc/meminfo", "/proc/version"}, readableHostWide...) {
		if v := kv["proc:"+p]; !strings.HasPrefix(v, "ok:") || v == "ok:0" {
			t.Errorf("%s reads %q, want readable content (kept on purpose or unmaskable; the README names it)", p, v)
		}
	}
}
