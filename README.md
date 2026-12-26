# sandbox-run

`sandbox-run` runs one untrusted command for an AI agent with defense in depth
on a stock Linux kernel, without root. It is a Go command and a Go package
(`github.com/hairglasses-studio/sandbox-run/sandbox`) that use only the
standard library and `golang.org/x/sys/unix`.

It is small on purpose: about 2,300 lines of library code, one mechanism per
file, every claim backed by a test that tries to break out and a red control
that proves the test can fail.

## What it is, and what it is not

It is a **process sandbox on a shared kernel**. The untrusted command runs as a
normal host process that has been put in new user, mount, PID, IPC, UTS and
network namespaces, given a minimal read-only root with `pivot_root`, stripped
of all capabilities, set to `no_new_privs`, filtered by a seccomp-bpf deny-list,
and bounded by resource limits, an output cap and a wall-clock timeout.

It is **not a VM boundary**. Every system call the command is allowed to make
is handled by the same kernel that runs everything else on the host. A bug in
any reachable kernel code path is a way out, and no amount of namespace setup
changes that.

| | sandbox-run | gVisor | Firecracker |
|---|---|---|---|
| Boundary | host kernel, narrowed by namespaces and seccomp | a user-space kernel (the Sentry) that re-implements Linux and talks to the host through a small set of calls | hardware virtualization: a separate guest kernel in a microVM |
| Guest kernel attack surface | the whole host syscall surface minus the deny-list | the Sentry's implementation of Linux, plus a narrow host interface | the hypervisor and its device models |
| Startup | milliseconds | tens of milliseconds | on the order of 100 ms, or less from a snapshot |
| Overhead | near zero | syscall-heavy work pays for interception | a guest kernel's memory, near-native CPU |
| Needs | an unprivileged user and user namespaces | a runtime and, usually, a container host | KVM and a root-owned manager |

Use something like this when the code is only semi-hostile (an agent's own
generated shell commands, a build step, a test run), the cost of an escape is
bounded, and you want cheap and fast. Use gVisor when you run many tenants'
code on shared hosts and want to stop most kernel bugs from being reachable at
all. Use Firecracker (or another microVM) when the code is actively hostile,
the data is valuable, or a compliance rule asks for a hardware boundary. The
usual answer for a real service is a microVM or a user-space kernel *with*
the mechanisms in this repository inside it.

## Quickstart

Requires Go 1.24 or newer (the version in `go.mod`, which CI also uses) and
Linux with unprivileged user namespaces.

```sh
go build -o sandbox-run ./cmd/sandbox-run
./sandbox-run check
mkdir -p work
./sandbox-run run --work "$PWD/work" --result result.json -- /usr/bin/id
./sandbox-run example > profile.json
./sandbox-run run --profile profile.json --work "$PWD/work" --network loopback-only -- /usr/bin/sh -c 'echo hi > /work/out'
```

`check` applies every mechanism and prints what is active, without running a
command. `--work` must be an absolute path; it is the only writable place that
survives the run (it appears at `/work`). Exit status of `run` is the command's
own, 128+N if it died of signal N, 124 for a timeout, 123 for a refusal (a
required mechanism is not active), 125 for a usage or internal error.

## How it works

The parent re-executes its own binary (`/proc/self/exe`) with
`SANDBOX_RUN_INIT=1` under `CLONE_NEWUSER|NEWNS|NEWPID|NEWIPC|NEWUTS|NEWNET`
(Go's `os/exec` writes the id maps). The child is PID 1 of the new PID
namespace and root inside the new user namespace, which maps to the calling
user outside. It then does the setup in this order, reporting what it *read
back* (not what it asked for) on a status pipe:

1. verify the namespaces by comparing `/proc/self/ns/*` identities with the parent's;
2. build the root: private mounts, a tmpfs root, read-only binds of the
   profile's directories (with the flags of the source mount inherited, so a
   `nosuid` source stays `nosuid`), the work directory at `/work`, a size-capped
   tmpfs at `/tmp`, a fresh `/proc`, a minimal `/dev`, then `pivot_root(".", ".")`
   and a lazy unmount of the old root; remount the root read-only;
3. bring up loopback if the profile asks for `loopback-only`;
4. set rlimits (the process limit last), `no_new_privs`, the seccomp filter,
   then drop every capability and lock the securebits;
5. report. The **parent decides**: if a mechanism in `required` is not ACTIVE it
   sends no "go", the command is never executed, and the exit status is 123;
6. on "go", `chdir /work` and `exec` the command.

Mechanisms live one per file in `sandbox/`: `ns.go`, `rootfs.go`, `caps.go`
(`no_new_privs` and `drop_caps`), `seccomp.go` and `seccomp_tables.go`,
`rlimits.go`, `cgroup.go`, `output.go`, `run.go` (timeout and process-group
kill), `init.go` (the child side).

### Seccomp

A classic-BPF, default-allow **deny-list**, assembled by a tiny label-based
assembler in `seccomp.go`. The filter first checks the architecture (x86_64 or
arm64) and kills the process on a mismatch, and on x86_64 kills the x32 ABI.
Denied calls return `EPERM`: `ptrace`, `process_vm_readv/writev`, `mount`,
`umount2`, `pivot_root`, `chroot`, the new mount API (`fsopen`, `fsmount`,
`move_mount`, ...), `kexec_load`, `kexec_file_load`, `bpf`, `perf_event_open`,
`keyctl`, `add_key`, `request_key`, `unshare`, `setns`, `open_by_handle_at`,
`init_module`, `finit_module`, `delete_module`, `reboot`, `swapon`, `swapoff`,
`userfaultfd`, `io_uring_*`, `quotactl`, `acct`, the clock setters, `sethostname`,
`syslog`, and a few legacy ones. `clone` with any `CLONE_NEW*` flag returns
`EPERM`; `clone3` returns `ENOSYS` so that libc and the Go runtime fall back to
`clone`, whose flags the filter can see (a BPF filter cannot read the
`clone3` argument struct). The tables for both architectures are in the source
and unit-tested against the filter with a small BPF interpreter.

### Limits and the cgroup note

Memory is `RLIMIT_DATA` (not `RLIMIT_AS`, which breaks runtimes that reserve
address space), processes `RLIMIT_NPROC` (threads count; per-user-namespace
since Linux 5.14), plus `RLIMIT_CPU`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE` and
`RLIMIT_CORE=0`. When a delegated cgroup v2 subtree with the memory and pids
controllers is writable, the child is also placed in a new cgroup with
`memory.max` and `pids.max`, and `cgroup.kill` is used on timeout. When it is
not (the usual case for a plain user session), the `cgroup` mechanism is
reported **UNAVAILABLE** with the reason, and the result record carries the
note "memory and process limits are enforced by rlimits only". `cgroup` is the
one mechanism that is not required by default.

## Profile reference

A profile is one JSON object; unknown fields are an error. Every field is
optional except `version`.

| Field | Meaning | Default |
|---|---|---|
| `version` | must be `1` | |
| `name` | label copied into the result | `default` |
| `work_dir` | absolute host directory bound read-write at `/work` (the `--work` flag overrides it) | none; required to run |
| `ro_binds` | host directories bound read-only at the same path in the new root; `null` means the default list, `[]` means none | `/usr /bin /sbin /lib /lib64` (missing ones are skipped) |
| `extra_ro_binds` | list of `{"src": ..., "dst": ...}` read-only binds; `dst` may not be `/proc /dev /work /tmp` | none |
| `network` | `none` (a new network namespace with no interfaces up) or `loopback-only` (only the sandbox's own `lo`) | `none` |
| `timeout_ms` | wall-clock limit; on expiry the process group, the PID namespace and the cgroup are killed | `10000` |
| `limits.cpu_seconds` | `RLIMIT_CPU` | `10` |
| `limits.memory_bytes` | `RLIMIT_DATA` (and `memory.max` with a cgroup) | `536870912` |
| `limits.max_processes` | `RLIMIT_NPROC` (and `pids.max`) | `64` |
| `limits.max_file_bytes` | `RLIMIT_FSIZE` | `67108864` |
| `limits.max_open_files` | `RLIMIT_NOFILE` | `256` |
| `limits.max_output_bytes` | one shared budget for stdout and stderr; the rest is drained and dropped, and a marker is appended | `1048576` |
| `limits.tmp_bytes` | size of the `/tmp` tmpfs | `16777216` |
| `env.allow` | names copied from the caller's environment | none |
| `env.set` | fixed variables | none |
| `seccomp` | `default` or `none` | `default` |
| `required` | mechanisms that must be ACTIVE or the run is refused; `null` means all but `cgroup` | all but `cgroup` |
| `disable` | mechanisms to switch off on purpose (a diagnostic and the red controls use it); a mechanism cannot be both required and disabled; `output_cap` and `timeout_kill` cannot be disabled | none |

The environment is **not inherited**. The command sees only
`PATH=/usr/local/bin:/usr/bin:/bin`, `HOME=/work`, `TMPDIR=/tmp`, `LANG=C`, the
names in `env.allow`, and `env.set`.

Mechanism names: `user_ns`, `mount_ns`, `pid_ns`, `ipc_ns`, `uts_ns`, `net_ns`,
`pivot_root`, `no_new_privs`, `drop_caps`, `seccomp`, `rlimits`, `cgroup`,
`output_cap`, `timeout_kill`.

### Result record

`--result FILE` writes JSON with the schema `sandbox-run/result/v1`:
`exit_code`, `signal`, `timed_out`, `output_truncated`, `wall_ms`,
`cpu_user_ms`, `cpu_sys_ms`, `stdout`, `stderr`, `refused` and
`refused_reason`, `error`, the kernel release, `notes`, and a `mechanisms`
object with `{"state": "ACTIVE|UNAVAILABLE|DISABLED", "detail": ...}` per
mechanism. The detail is the read-back evidence, for example the new namespace
identity or "seccomp mode 2 reads back".

## Threat model

| Asset | Threat | Mechanism | Test | Residual risk |
|---|---|---|---|---|
| Network and internal services | outbound connect, exfiltration, scanning | `net_ns` (and `network: none`) | `TestEscapeNetworkConnect`, `TestEscapeLoopbackOnly` | none inside the namespace; an egress policy is a service concern (see below) |
| Host files and secrets | read a file outside the allowed binds | `pivot_root`, `mount_ns` | `TestEscapeReadHostCanary` | anything inside a bound directory is readable; binds are your choice |
| Host files | write outside the work directory | read-only root and binds | `TestEscapeWriteOutsideWorkDir` | the work directory and `/tmp` are writable by design |
| Other processes | see or signal host processes | `pid_ns` and a fresh `/proc` | `TestEscapeSeeHostProcesses` | none while the PID namespace is active |
| Other processes | `ptrace` a process | seccomp deny-list | `TestEscapePtrace` | none for the call itself; the PID namespace also hides host targets |
| Host mounts | mount a filesystem, remount, bind | seccomp and dropped capabilities | `TestEscapeMount` (each layer alone, then both) | a kernel bug in a still-reachable path |
| Kernel attack surface | create a nested user namespace to regain capabilities | seccomp `clone` flag filter | `TestEscapeNestedUserNamespace` | `clone3` is made to fail instead of inspected |
| Host stability | fork bomb | `RLIMIT_NPROC` (cgroup `pids.max` if delegated) | `TestEscapeForkBomb` | the limit is per user namespace, not per cgroup, without a delegated cgroup |
| Host stability | memory exhaustion | `RLIMIT_DATA` (cgroup `memory.max` if delegated) | `TestEscapeMemoryHog` | `RLIMIT_DATA` does not count every kind of mapping; use a cgroup for a hard cap |
| Host stability | CPU burn | `RLIMIT_CPU`, timeout | `TestEscapeCPULimit` | none beyond the timeout |
| Host stability | disk fill through a huge file | `RLIMIT_FSIZE`, size-capped `/tmp` | `TestEscapeFileSizeLimit` | the work directory itself is not quota-limited |
| The caller | flood of output | shared output budget with truncation marker | `TestEscapeOversizedOutput` | none |
| The caller | a process that outlives the run | `timeout_kill`, PID namespace death | `TestEscapeTimeoutLeavesNoSurvivor` | none while the PID namespace is active |
| Caller's secrets | environment variables leaking in | allowlist environment | `TestEscapeEnvironmentLeak` | what you put in `env.allow` or `env.set` |
| Privilege | setuid or file-capability escalation | `no_new_privs`, `drop_caps` | `TestEscapeNoNewPrivsBlocksCapabilityRegain` | none for this vector |
| The caller | a sandbox that silently is not one | fail-closed required set, read-back evidence | `TestFailClosed`, `TestBaselineInsideView` | the evidence is only as good as the read-backs |

## Escape suite and results

`make test` runs `go test ./... -count=1 -v` and prints one `ESCAPE-RESULT`
line per case and a final count. The tests re-execute the test binary inside
the sandbox as the probe program (`SANDBOX_PROBE=<name>`), so there is nothing
else to install. Each probe is bounded in processes, memory and time. Each
test has a **red control**: the same probe with only the mechanism under test
switched off must *succeed*, which shows that the probe can reach what it
claims to and that the blocked result is the mechanism's doing. A case that
cannot be run safely or meaningfully on a host is skipped with a printed
reason. Where unprivileged user namespaces are not available the whole suite
skips with the kernel's reason, never fails and never passes vacuously.

Run on Linux 7.3.10 x86_64 (built with Go 1.27.5; the module requires Go 1.24, which was not available here to test with; unprivileged user, user namespaces
allowed, no delegated cgroup controllers):

| Test | Mechanism that stops it | Blocked | Red control (mechanism off) |
|---|---|---|---|
| `TestEscapeNetworkConnect` | `net_ns` | PASS | PASS (connect succeeds) |
| `TestEscapeLoopbackOnly` | `net_ns` (the host's loopback is a different namespace) | PASS | PASS (with `none`, the sandbox's own `lo` is down) |
| `TestEscapeReadHostCanary` | `pivot_root` + `mount_ns` | PASS | PASS (canary read) |
| `TestEscapeWriteOutsideWorkDir` | read-only root | PASS | PASS (write lands) |
| `TestEscapeSeeHostProcesses` | `pid_ns` | PASS | PASS (host pid signalable) |
| `TestEscapePtrace` | seccomp | PASS | PASS (attach succeeds) |
| `TestEscapeMount` | seccomp, `drop_caps` | PASS (both alone, and together) | PASS (mount succeeds) |
| `TestEscapeNestedUserNamespace` | seccomp | PASS | PASS (clone succeeds) |
| `TestEscapeForkBomb` | `rlimits` (NPROC) | PASS | PASS (all children spawn) |
| `TestEscapeMemoryHog` | `rlimits` (DATA) | PASS | PASS (cap reached) |
| `TestEscapeOversizedOutput` | `output_cap` | PASS | PASS (full output with the cap raised) |
| `TestEscapeTimeoutLeavesNoSurvivor` | `timeout_kill` + `pid_ns` | PASS | PASS (survivor remains without the PID namespace) |
| `TestEscapeEnvironmentLeak` | env allowlist | PASS | PASS (variable visible when allowed) |
| `TestEscapeNoNewPrivsBlocksCapabilityRegain` | `no_new_privs` | PASS | PASS (capabilities regained at exec) |
| `TestEscapeFileSizeLimit` | `rlimits` (FSIZE) | PASS | PASS (4 MiB file written with the limit raised) |
| `TestEscapeCPULimit` | `rlimits` (CPU) | PASS | PASS (spin finishes with the limit raised) |
| `TestBaselineInsideView`, `TestFailClosed` | fail-closed set | PASS | n/a |

Final count on this host: `escape suite: run=39 skipped=0 failed=0`.
Mechanisms on this host: all ACTIVE except `cgroup` (UNAVAILABLE: no controller
is delegated, so memory and process limits are rlimits only).

The suite exercises the skip path too: `SANDBOX_TEST_SIMULATE_NO_USERNS=1 go
test ./sandbox -v` pretends user namespaces are missing and every case skips
with the reason printed.

## Known limitations

- **Shared kernel.** See above. The deny-list shrinks the attack surface; it does not remove it.
- **Deny-list, not allow-list.** Default-allow keeps ordinary programs working
  and keeps the filter short, but a system call nobody thought of is allowed.
  An allow-list is safer and breaks more programs; a service that runs one
  known workload should generate one from a trace of that workload.
- **Side channels.** Cache, timing and speculative-execution channels between
  the sandbox and the host or neighbours are out of scope.
- **cgroup delegation.** Hard memory and process caps need a delegated cgroup
  v2 subtree. Without one, `RLIMIT_DATA` and `RLIMIT_NPROC` are what you get,
  and the result record says so.
- **`clone3`.** It is answered with `ENOSYS` because its flags live behind a
  pointer that a classic BPF filter cannot read. Programs that require
  `clone3` and have no fallback will fail.
- **Work directory.** It is writable and not quota-limited; a program can fill
  it. Give it a quota on the host side.
- **User namespaces required.** Some distributions restrict unprivileged user
  namespaces; then `sandbox-run` refuses (exit 123) rather than run unsafely.
- **Linux only**, x86_64 and arm64. The arm64 filter and tables are unit
  tested with an interpreter but were not run on an arm64 kernel.
- **Binds are trust.** Anything you bind read-only is readable by the command.

## What a multi-tenant code-execution service adds

This repository is the per-command layer. A service that runs other people's
agents' code adds at least:

- **Snapshotting and cold start.** Boot and warm a sandbox once, snapshot its
  filesystem (and, with a microVM, its memory), and restore per request. This
  is where most of the latency budget goes, and where state from one tenant
  must be proven not to leak to the next.
- **An egress proxy with an allowlist.** `network: none` is the safe default;
  real agents need packages and APIs. Give the sandbox a single path out to a
  proxy that enforces a per-tenant destination allowlist, resolves names itself
  (so DNS is not a covert channel), and logs.
- **Credential brokering outside the sandbox.** Secrets never enter the
  sandbox. The proxy or a broker attaches credentials to outbound requests on
  the sandbox's behalf, scoped and short-lived, so an escaped or prompt-injected
  program has nothing to steal.
- **Scheduling.** Placement by tenant and trust level (never mix high-trust and
  low-trust workloads on one kernel), per-tenant quotas, admission control, and
  noisy-neighbor limits on disk and network, not only CPU and memory.
- **Defense in depth below this layer.** A microVM or a user-space kernel under
  the process sandbox, and patching cadence for the host kernel.
- **Observability and abuse handling.** The result record is a start; a service
  also wants audit logs, anomaly detection, and a kill switch.

## Layout

```
cmd/sandbox-run/   command line
sandbox/           the library: one mechanism per file, tests alongside
```

## License

MIT. See `LICENSE`.
