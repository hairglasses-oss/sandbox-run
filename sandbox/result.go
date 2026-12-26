package sandbox

import (
	"encoding/json"
	"os"
	"strings"
	"syscall"
)

// ResultSchema identifies the result record format.
const ResultSchema = "sandbox-run/result/v1"

// State of one mechanism on this kernel and for this run.
type State string

const (
	// Active means the mechanism was applied and read back as in force.
	Active State = "ACTIVE"
	// Unavailable means the kernel or the environment refused it.
	Unavailable State = "UNAVAILABLE"
	// Disabled means the profile switched it off.
	Disabled State = "DISABLED"
)

// Mechanism is the evidence for one mechanism.
type Mechanism struct {
	State  State  `json:"state"`
	Detail string `json:"detail,omitempty"`
}

// Exit codes used by the command line tool. The result record is the
// authoritative description of a run; these only make shell use convenient.
const (
	ExitTimedOut = 124
	ExitError    = 125
	ExitRefused  = 123
)

// Result is the JSON record of one run.
type Result struct {
	Schema          string               `json:"schema"`
	Profile         string               `json:"profile"`
	Command         []string             `json:"command"`
	DryRun          bool                 `json:"dry_run,omitempty"`
	Refused         bool                 `json:"refused"`
	RefusedReason   string               `json:"refused_reason,omitempty"`
	Error           string               `json:"error,omitempty"`
	ExitCode        *int                 `json:"exit_code"`
	Signal          string               `json:"signal,omitempty"`
	TimedOut        bool                 `json:"timed_out"`
	OutputTruncated bool                 `json:"output_truncated"`
	WallMS          int64                `json:"wall_ms"`
	CPUUserMS       int64                `json:"cpu_user_ms"`
	CPUSysMS        int64                `json:"cpu_sys_ms"`
	Stdout          string               `json:"stdout"`
	Stderr          string               `json:"stderr"`
	Mechanisms      map[string]Mechanism `json:"mechanisms"`
	Notes           []string             `json:"notes,omitempty"`
	Kernel          string               `json:"kernel"`
}

// WriteFile writes the record as indented JSON, replacing any existing file.
func (r *Result) WriteFile(path string) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// ShellExitCode maps the result to the exit status of the command line tool.
func (r *Result) ShellExitCode() int {
	switch {
	case r.Refused:
		return ExitRefused
	case r.Error != "" && r.ExitCode == nil && r.Signal == "":
		return ExitError
	case r.TimedOut:
		return ExitTimedOut
	case r.Signal != "":
		if sig, ok := signalNumber(r.Signal); ok {
			return 128 + sig
		}
		return ExitError
	case r.ExitCode != nil:
		return *r.ExitCode
	}
	return ExitError
}

func (r *Result) note(format string, args ...any) {
	r.Notes = append(r.Notes, sprintf(format, args...))
}

func (r *Result) setMech(name string, s State, detail string) {
	r.Mechanisms[name] = Mechanism{State: s, Detail: detail}
}

// ActiveMechanisms returns the names of ACTIVE mechanisms in report order.
func (r *Result) ActiveMechanisms() []string {
	var out []string
	for _, n := range AllMechanisms {
		if m, ok := r.Mechanisms[n]; ok && m.State == Active {
			out = append(out, n)
		}
	}
	return out
}

func signalName(s syscall.Signal) string {
	n := s.String()
	if i := strings.IndexByte(n, ':'); i >= 0 {
		n = n[:i]
	}
	if name, ok := sigNames[s]; ok {
		return name
	}
	return n
}

var sigNames = map[syscall.Signal]string{
	syscall.SIGHUP: "SIGHUP", syscall.SIGINT: "SIGINT", syscall.SIGQUIT: "SIGQUIT",
	syscall.SIGILL: "SIGILL", syscall.SIGTRAP: "SIGTRAP", syscall.SIGABRT: "SIGABRT",
	syscall.SIGBUS: "SIGBUS", syscall.SIGFPE: "SIGFPE", syscall.SIGKILL: "SIGKILL",
	syscall.SIGUSR1: "SIGUSR1", syscall.SIGSEGV: "SIGSEGV", syscall.SIGUSR2: "SIGUSR2",
	syscall.SIGPIPE: "SIGPIPE", syscall.SIGALRM: "SIGALRM", syscall.SIGTERM: "SIGTERM",
	syscall.SIGXCPU: "SIGXCPU", syscall.SIGXFSZ: "SIGXFSZ", syscall.SIGSYS: "SIGSYS",
}

func signalNumber(name string) (int, bool) {
	for s, n := range sigNames {
		if n == name {
			return int(s), true
		}
	}
	return 0, false
}
