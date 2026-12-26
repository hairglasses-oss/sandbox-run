package sandbox

// Syscall numbers for the two supported architectures. They are written out
// here (rather than taken from golang.org/x/sys/unix) so that the filter for
// either architecture can be built and tested on any machine.

const (
	auditArchX86_64  = 0xC000003E
	auditArchAarch64 = 0xC00000B7
)

type archInfo struct {
	name  string
	audit uint32
	// x32 is true when the architecture has an x32 syscall bit (bit 30) that
	// must be refused, because it reaches the same entry points with other numbers.
	x32 bool
	nr  map[string]uint32
}

var archAMD64 = archInfo{
	name: "x86_64", audit: auditArchX86_64, x32: true,
	nr: map[string]uint32{
		"ptrace": 101, "process_vm_readv": 310, "process_vm_writev": 311,
		"mount": 165, "umount2": 166, "pivot_root": 155, "move_mount": 429,
		"fsopen": 430, "fsconfig": 431, "fsmount": 432, "fspick": 433,
		"open_tree": 428, "mount_setattr": 442, "chroot": 161,
		"kexec_load": 246, "kexec_file_load": 320, "bpf": 321,
		"perf_event_open": 298, "keyctl": 250, "add_key": 248, "request_key": 249,
		"unshare": 272, "setns": 308, "open_by_handle_at": 304,
		"init_module": 175, "finit_module": 313, "delete_module": 176,
		"reboot": 169, "swapon": 167, "swapoff": 168, "userfaultfd": 323,
		"acct": 163, "quotactl": 179, "settimeofday": 164, "clock_settime": 227,
		"clock_adjtime": 305, "adjtimex": 159, "sethostname": 170, "setdomainname": 171,
		"syslog": 103, "lookup_dcookie": 212, "io_uring_setup": 425,
		"io_uring_enter": 426, "io_uring_register": 427, "iopl": 172, "ioperm": 173,
		"modify_ldt": 154, "vhangup": 153,
		"kcmp": 312, "pidfd_getfd": 438, "quotactl_fd": 443, "name_to_handle_at": 303,
		"clone": 56, "clone3": 435,
	},
}

var archARM64 = archInfo{
	name: "arm64", audit: auditArchAarch64,
	nr: map[string]uint32{
		"ptrace": 117, "process_vm_readv": 270, "process_vm_writev": 271,
		"mount": 40, "umount2": 39, "pivot_root": 41, "move_mount": 429,
		"fsopen": 430, "fsconfig": 431, "fsmount": 432, "fspick": 433,
		"open_tree": 428, "mount_setattr": 442, "chroot": 51,
		"kexec_load": 104, "kexec_file_load": 294, "bpf": 280,
		"perf_event_open": 241, "keyctl": 219, "add_key": 217, "request_key": 218,
		"unshare": 97, "setns": 268, "open_by_handle_at": 265,
		"init_module": 105, "finit_module": 273, "delete_module": 106,
		"reboot": 142, "swapon": 224, "swapoff": 225, "userfaultfd": 282,
		"acct": 89, "quotactl": 60, "settimeofday": 170, "clock_settime": 112,
		"clock_adjtime": 266, "adjtimex": 171, "sethostname": 161, "setdomainname": 162,
		"syslog": 116, "lookup_dcookie": 18, "io_uring_setup": 425,
		"io_uring_enter": 426, "io_uring_register": 427, "vhangup": 58,
		"kcmp": 272, "pidfd_getfd": 438, "quotactl_fd": 443, "name_to_handle_at": 264,
		"clone": 220, "clone3": 435,
	},
}

// denyEPERM is the deny-list. Every name here fails with EPERM when called.
// The first group is the required minimum; the second group is extra
// attack surface that a code-execution sandbox has no use for.
var denyEPERM = []string{
	// required minimum
	"ptrace", "mount", "umount2", "pivot_root", "kexec_load", "bpf",
	"perf_event_open", "keyctl", "add_key", "request_key", "unshare", "setns",
	"open_by_handle_at", "init_module", "finit_module", "delete_module",
	"reboot", "swapon", "swapoff", "userfaultfd",
	// extra
	"process_vm_readv", "process_vm_writev", "kexec_file_load", "move_mount",
	"fsopen", "fsconfig", "fsmount", "fspick", "open_tree", "mount_setattr",
	"chroot", "acct", "quotactl", "settimeofday", "clock_settime",
	"clock_adjtime", "adjtimex", "sethostname", "setdomainname", "syslog",
	"lookup_dcookie", "io_uring_setup", "io_uring_enter", "io_uring_register",
	"iopl", "ioperm", "modify_ldt", "vhangup",
	// kcmp compares kernel objects of other processes, pidfd_getfd copies a
	// descriptor out of another process, quotactl_fd is quotactl on a
	// descriptor, name_to_handle_at is the lookup half of open_by_handle_at.
	// A smoke test (TestCommonToolsStillRun) shows the Go runtime and the
	// usual tools do not call them.
	"kcmp", "pidfd_getfd", "quotactl_fd", "name_to_handle_at",
}

// archOnly names the deny-list calls that exist on one architecture only.
// Every other name must have a number in every table, or the filter does not build.
var archOnly = map[string]string{"iopl": "x86_64", "ioperm": "x86_64", "modify_ldt": "x86_64"}

// denyENOSYS fail with ENOSYS. clone3 passes its flags in a struct that a
// classic BPF filter cannot read, so it is refused outright; C libraries and
// the Go runtime fall back to clone, whose flags the filter can check.
var denyENOSYS = []string{"clone3"}

// requiredDenied is the minimum set the filter must refuse, checked by a test.
var requiredDenied = []string{
	"ptrace", "mount", "umount2", "pivot_root", "kexec_load", "bpf",
	"perf_event_open", "keyctl", "add_key", "request_key", "unshare", "setns",
	"open_by_handle_at", "init_module", "finit_module", "delete_module",
	"reboot", "swapon", "swapoff", "userfaultfd",
}

// Flags of clone(2) that create a new namespace (including CLONE_NEWTIME).
const cloneNewNSMask = 0x00020000 | 0x02000000 | 0x04000000 | 0x08000000 |
	0x10000000 | 0x20000000 | 0x40000000 | 0x00000080
