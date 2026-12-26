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
                    [--network none|loopback-only] [--disable MECHANISM]... -- COMMAND [ARG]...
  sandbox-run check [--profile FILE] [--work DIR] [--json]
  sandbox-run example

exit status of run: the command's own status; 128+N if it died of signal N;
124 timed out; 123 refused (a required mechanism is not active); 125 error.
`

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
	profile := fs.String("profile", "", "profile file (JSON); default is the built-in default profile")
	work := fs.String("work", "", "host directory bound read-write at /work (overrides work_dir)")
	result := fs.String("result", "", "write the JSON result record to this file")
	timeout := fs.Int64("timeout-ms", 0, "wall-clock timeout in milliseconds (overrides the profile)")
	network := fs.String("network", "", "none or loopback-only (overrides the profile)")
	var disable listFlag
	fs.Var(&disable, "disable", "switch a mechanism off (diagnostic; repeatable)")
	if err := fs.Parse(args); err != nil {
		return sandbox.ExitError
	}
	cmd := fs.Args()
	if len(cmd) == 0 {
		fmt.Fprintln(stderr, "sandbox-run: no command given (put it after --)")
		return sandbox.ExitError
	}
	p, err := loadProfile(*profile, *work)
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

	res, err := sandbox.Run(p, cmd, sandbox.Options{})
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
	return res.ShellExitCode()
}

func cmdCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	profile := fs.String("profile", "", "profile file (JSON)")
	work := fs.String("work", "", "work directory (default: a temporary one)")
	asJSON := fs.Bool("json", false, "print the full result record as JSON")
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
	p, err := loadProfile(*profile, *work)
	if err != nil {
		fmt.Fprintln(stderr, "sandbox-run:", err)
		return sandbox.ExitError
	}
	res, err := sandbox.Run(p, nil, sandbox.Options{DryRun: true})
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
	if res.Error != "" {
		fmt.Fprintln(stderr, "sandbox-run: error:", res.Error)
		return sandbox.ExitError
	}
	if res.Refused {
		return sandbox.ExitRefused
	}
	return 0
}
