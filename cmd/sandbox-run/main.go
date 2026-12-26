// Command sandbox-run runs one untrusted command under a declarative
// isolation profile. See the repository README.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/hairglasses-studio/sandbox-run/sandbox"
)

func main() {
	sandbox.MaybeRunInit()
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

const usage = `usage:
  sandbox-run run   [--profile FILE] [--work DIR] [--result FILE] [--timeout-ms N]
                    [--network none|loopback-only] [--disable MECHANISM]... [--allow-degraded]
                    -- COMMAND [ARG]...
  sandbox-run check [--profile FILE] [--work DIR] [--json] [--allow-degraded]
  sandbox-run example

exit status of run:
  from the command: its own status, or 128+N if it died of signal N
  from the runner:  124 timed out; 123 refused (a required mechanism is not
                    active, or the profile weakens isolation without
                    --allow-degraded); 122 ran degraded (--allow-degraded,
                    a mechanism other than cgroup was not active, and the
                    command itself exited 0); 125 error; 128+N if the runner
                    itself received SIGTERM, SIGINT, SIGHUP or SIGQUIT (N is
                    15, 2, 1 or 3): the sandbox was killed and cleaned up
Only cgroup may be weakened by a profile alone. Listing any other mechanism in
"optional" or "disable" (or seccomp "none", or --disable) needs --allow-degraded.
`

// onceFlag is a string flag that may be given only once.
type onceFlag struct {
	val string
	set bool
}

func (o *onceFlag) String() string { return o.val }
func (o *onceFlag) Set(v string) error {
	if o.set {
		return fmt.Errorf("--profile was given twice (%q, then %q); give one profile", o.val, v)
	}
	o.val, o.set = v, true
	return nil
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return sandbox.ExitError
	}
	switch args[0] {
	case "run":
		return cmdRun(args[1:], stdout, stderr)
	case "check":
		return cmdCheck(args[1:], stdout, stderr)
	case "example":
		data, _ := json.MarshalIndent(sandbox.DefaultProfile(), "", "  ")
		fmt.Fprintln(stdout, string(data))
		return 0
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "sandbox-run: unknown command %q\n%s", args[0], usage)
	return sandbox.ExitError
}

func loadProfile(path, work string) (*sandbox.Profile, error) {
	p := &sandbox.Profile{Version: 1, Name: "default"}
	if path != "" {
		var err error
		if p, err = sandbox.LoadProfile(path); err != nil {
			return nil, err
		}
	}
	if work != "" {
		p.WorkDir = work
	}
	return p, nil
}

func cmdRun(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var profile onceFlag
	fs.Var(&profile, "profile", "profile file (JSON); default is the built-in default profile; may be given once")
	work := fs.String("work", "", "host directory bound read-write at /work (overrides work_dir)")
	result := fs.String("result", "", "write the JSON result record to this file")
	timeout := fs.Int64("timeout-ms", 0, "wall-clock timeout in milliseconds (overrides the profile)")
	network := fs.String("network", "", "none or loopback-only (overrides the profile)")
	var disable listFlag
	fs.Var(&disable, "disable", "switch a mechanism off (diagnostic; repeatable; needs --allow-degraded unless it is cgroup)")
	allow := fs.Bool("allow-degraded", false, "allow a profile or --disable to weaken any mechanism other than cgroup; the run is then marked degraded and exits 122 if the command succeeded")
	if err := fs.Parse(args); err != nil {
		return sandbox.ExitError
	}
	cmd := fs.Args()
	if len(cmd) == 0 {
		fmt.Fprintln(stderr, "sandbox-run: no command given (put it after --)")
		return sandbox.ExitError
	}
	p, err := loadProfile(profile.val, *work)
	if err != nil {
		fmt.Fprintln(stderr, "sandbox-run:", err)
		return sandbox.ExitError
	}
	if *timeout != 0 {
		p.TimeoutMS = *timeout
	}
	if *network != "" {
		p.Network = *network
	}
	p.Disable = append(p.Disable, disable...)

	res, err := sandbox.Run(p, cmd, sandbox.Options{AllowDegraded: *allow})
	if err != nil {
		fmt.Fprintln(stderr, "sandbox-run:", err)
		return sandbox.ExitError
	}
	if *result != "" {
		if err := res.WriteFile(*result); err != nil {
			fmt.Fprintln(stderr, "sandbox-run: write result:", err)
			return sandbox.ExitError
		}
	}
	io.WriteString(stdout, res.Stdout)
	io.WriteString(stderr, res.Stderr)
	switch {
	case res.Refused:
		fmt.Fprintln(stderr, "sandbox-run: refused:", res.RefusedReason)
	case res.Error != "":
		fmt.Fprintln(stderr, "sandbox-run: error:", res.Error)
	case res.TimedOut:
		fmt.Fprintln(stderr, "sandbox-run: timed out")
	}
	if !res.Refused {
		for _, line := range warningLines(res) {
			fmt.Fprintln(stderr, line)
		}
	}
	return res.ShellExitCode()
}

// warningLines returns one warning per way the run was weaker than the full
// default: each degraded mechanism (never cgroup, which is best effort and is
// already in the result record), and a failed /proc mask. A default run on a
// host that supports everything adds nothing to stderr.
func warningLines(res *sandbox.Result) []string {
	var lines []string
	for _, n := range res.DegradedMechanisms {
		if m, ok := res.Mechanisms[n]; ok {
			lines = append(lines, fmt.Sprintf("sandbox-run: warning: degraded: %s is %s (%s)", n, m.State, m.Detail))
		} else {
			lines = append(lines, fmt.Sprintf("sandbox-run: warning: degraded: %s is UNKNOWN (no evidence was collected)", n))
		}
	}
	if pm := res.ProcMask; pm != nil && pm.State != sandbox.Active {
		lines = append(lines, fmt.Sprintf("sandbox-run: warning: proc_mask is %s (%s: %s)", pm.State, pm.Detail, strings.Join(pm.Failed, ", ")))
	}
	return lines
}

// unknownMechanisms lists the mechanisms the result has no entry for.
func unknownMechanisms(res *sandbox.Result) []string {
	var out []string
	for _, n := range sandbox.AllMechanisms {
		if _, ok := res.Mechanisms[n]; !ok {
			out = append(out, n)
		}
	}
	return out
}

func cmdCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var profile onceFlag
	fs.Var(&profile, "profile", "profile file (JSON); may be given once")
	work := fs.String("work", "", "work directory (default: a temporary one)")
	asJSON := fs.Bool("json", false, "print the full result record as JSON")
	allow := fs.Bool("allow-degraded", false, "allow a profile to weaken any mechanism other than cgroup")
	if err := fs.Parse(args); err != nil {
		return sandbox.ExitError
	}
	if *work == "" {
		dir, err := os.MkdirTemp("", "sandbox-run-check-")
		if err != nil {
			fmt.Fprintln(stderr, "sandbox-run:", err)
			return sandbox.ExitError
		}
		defer os.Remove(dir)
		*work = dir
	}
	p, err := loadProfile(profile.val, *work)
	if err != nil {
		fmt.Fprintln(stderr, "sandbox-run:", err)
		return sandbox.ExitError
	}
	res, err := sandbox.Run(p, nil, sandbox.Options{DryRun: true, AllowDegraded: *allow})
	if err != nil {
		fmt.Fprintln(stderr, "sandbox-run:", err)
		return sandbox.ExitError
	}
	if *asJSON {
		data, _ := json.MarshalIndent(res, "", "  ")
		fmt.Fprintln(stdout, string(data))
	} else {
		fmt.Fprintf(stdout, "kernel %s\n", res.Kernel)
		for _, n := range sandbox.AllMechanisms {
			if m, ok := res.Mechanisms[n]; ok {
				fmt.Fprintf(stdout, "%-13s %-11s %s\n", n, m.State, m.Detail)
			} else {
				fmt.Fprintf(stdout, "%-13s %-11s %s\n", n, "UNKNOWN", "no evidence was collected")
			}
		}
		for _, n := range res.Notes {
			fmt.Fprintf(stdout, "note: %s\n", n)
		}
		if res.Refused {
			fmt.Fprintf(stdout, "REFUSED: %s\n", res.RefusedReason)
		}
	}
	return checkExit(res, stderr)
}

// checkExit maps the record of a dry run to the exit status of "check": a
// refusal, and also any mechanism with no evidence, is 123.
func checkExit(res *sandbox.Result, stderr io.Writer) int {
	if res.Error != "" {
		fmt.Fprintln(stderr, "sandbox-run: error:", res.Error)
		return sandbox.ExitError
	}
	if res.Refused {
		return sandbox.ExitRefused
	}
	if unknown := unknownMechanisms(res); len(unknown) > 0 {
		fmt.Fprintf(stderr, "sandbox-run: no evidence was collected for %s; treating them as not active\n", strings.Join(unknown, ", "))
		return sandbox.ExitRefused
	}
	if res.Degraded {
		fmt.Fprintf(stderr, "sandbox-run: degraded: %s not active\n", strings.Join(res.DegradedMechanisms, ", "))
		return sandbox.ExitDegraded
	}
	return 0
}
