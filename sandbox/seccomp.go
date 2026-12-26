package sandbox

import (
	"fmt"
	"runtime"
	"sort"
	"unsafe"

	"golang.org/x/sys/unix"
)

// A seccomp-bpf filter in "default allow, deny-list" form.
//
// The trade-off is deliberate: a deny-list keeps ordinary programs working
// (a compiler, an interpreter, a package manager) at the price of trusting
// that every dangerous syscall is on the list. An allow-list is stronger and
// much more work to keep correct per language runtime. See the README.
//
// Program shape (classic BPF, offsets of struct seccomp_data):
//
//	load arch; if it is not the native architecture, kill the process
//	load nr;   on x86_64, if the x32 bit is set, kill the process
//	for each denied nr: if equal, return ERRNO(EPERM)
//	clone3: return ERRNO(ENOSYS)
//	clone: load args[0]; if any new-namespace flag is set, return ERRNO(EPERM)
//	otherwise allow

const (
	bpfLD  = 0x00
	bpfJMP = 0x05
	bpfRET = 0x06
	bpfW   = 0x00
	bpfABS = 0x20
	bpfJEQ = 0x10
	bpfJST = 0x40
	bpfK   = 0x00

	retKillProcess = 0x80000000
	retAllow       = 0x7fff0000
	retErrnoBase   = 0x00050000

	offNR   = 0
	offArch = 4
	offArg0 = 16

	x32Bit = 0x40000000
)

type bpfInsn struct {
	code   uint16
	k      uint32
	jt, jf string
}

func errnoRet(e unix.Errno) uint32 { return retErrnoBase | uint32(e) }

// buildFilter assembles the program for one architecture.
func buildFilter(a archInfo) ([]unix.SockFilter, error) {
	var prog []bpfInsn
	label := map[string]int{}
	mark := func(name string) { label[name] = len(prog) }

	prog = append(prog,
		bpfInsn{code: bpfLD | bpfW | bpfABS, k: offArch},
		bpfInsn{code: bpfJMP | bpfJEQ | bpfK, k: a.audit, jt: "nr", jf: "kill"},
	)
	mark("nr")
	prog = append(prog, bpfInsn{code: bpfLD | bpfW | bpfABS, k: offNR})
	if a.x32 {
		prog = append(prog, bpfInsn{code: bpfJMP | bpfJST | bpfK, k: x32Bit, jt: "kill"})
	}

	names := append([]string(nil), denyEPERM...)
	sort.Strings(names)
	for _, n := range names {
		nr, ok := a.nr[n]
		if !ok {
			if only := archOnly[n]; only != "" && only != a.name {
				continue
			}
			return nil, fmt.Errorf("seccomp: deny-list name %s has no number on %s", n, a.name)
		}
		prog = append(prog, bpfInsn{code: bpfJMP | bpfJEQ | bpfK, k: nr, jt: "eperm"})
	}
	for _, n := range denyENOSYS {
		nr, ok := a.nr[n]
		if !ok {
			return nil, fmt.Errorf("seccomp: no number for %s on %s", n, a.name)
		}
		prog = append(prog, bpfInsn{code: bpfJMP | bpfJEQ | bpfK, k: nr, jt: "enosys"})
	}
	cloneNR, ok := a.nr["clone"]
	if !ok {
		return nil, fmt.Errorf("seccomp: no number for clone on %s", a.name)
	}
	prog = append(prog,
		bpfInsn{code: bpfJMP | bpfJEQ | bpfK, k: cloneNR, jt: "clone", jf: "allow"},
	)
	mark("clone")
	prog = append(prog,
		bpfInsn{code: bpfLD | bpfW | bpfABS, k: offArg0},
		bpfInsn{code: bpfJMP | bpfJST | bpfK, k: cloneNewNSMask, jt: "eperm", jf: "allow"},
	)
	mark("allow")
	prog = append(prog, bpfInsn{code: bpfRET | bpfK, k: retAllow})
	mark("eperm")
	prog = append(prog, bpfInsn{code: bpfRET | bpfK, k: errnoRet(unix.EPERM)})
	mark("enosys")
	prog = append(prog, bpfInsn{code: bpfRET | bpfK, k: errnoRet(unix.ENOSYS)})
	mark("kill")
	prog = append(prog, bpfInsn{code: bpfRET | bpfK, k: retKillProcess})

	out := make([]unix.SockFilter, len(prog))
	for i, in := range prog {
		f := unix.SockFilter{Code: in.code, K: in.k}
		jump := func(name string) (uint8, error) {
			if name == "" {
				return 0, nil
			}
			target, ok := label[name]
			if !ok {
				return 0, fmt.Errorf("seccomp: undefined label %q", name)
			}
			d := target - (i + 1)
			if d < 0 || d > 255 {
				return 0, fmt.Errorf("seccomp: jump to %q out of range (%d)", name, d)
			}
			return uint8(d), nil
		}
		var err error
		if f.Jt, err = jump(in.jt); err != nil {
			return nil, err
		}
		if f.Jf, err = jump(in.jf); err != nil {
			return nil, err
		}
		out[i] = f
	}
	return out, nil
}

// nativeArch returns the table for the architecture this binary runs on.
func nativeArch() (archInfo, error) {
	switch runtime.GOARCH {
	case "amd64":
		return archAMD64, nil
	case "arm64":
		return archARM64, nil
	}
	return archInfo{}, fmt.Errorf("seccomp: unsupported architecture %s (supported: amd64, arm64)", runtime.GOARCH)
}

// installSeccomp loads the filter on the calling thread. The caller holds
// the OS thread (runtime.LockOSThread) and then execs from it, so no other
// thread needs the filter.
func installSeccomp() error {
	a, err := nativeArch()
	if err != nil {
		return err
	}
	insns, err := buildFilter(a)
	if err != nil {
		return err
	}
	return loadSeccompProgram(insns)
}

// rejectedProgram is a filter the kernel's verifier refuses (an instruction
// with an undefined opcode). The fault-injection option uses it to make the
// real seccomp(2) call fail, which exercises the real error path.
func rejectedProgram() []unix.SockFilter {
	return []unix.SockFilter{{Code: 0xffff, K: 0}}
}

// loadSeccompProgram hands a program to the kernel and reads the mode back.
func loadSeccompProgram(insns []unix.SockFilter) error {
	prog := unix.SockFprog{Len: uint16(len(insns)), Filter: &insns[0]}
	_, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, 0, uintptr(unsafe.Pointer(&prog)))
	runtime.KeepAlive(insns)
	if e != 0 {
		return fmt.Errorf("seccomp(SET_MODE_FILTER): %w", e)
	}
	mode, err := unix.PrctlRetInt(unix.PR_GET_SECCOMP, 0, 0, 0, 0)
	if err != nil || mode != 2 {
		return fmt.Errorf("seccomp mode reads back %d (%v), want 2", mode, err)
	}
	return nil
}
