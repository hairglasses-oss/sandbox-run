# sandbox-run

`sandbox-run` runs one untrusted command for an AI agent with defense in depth
on a stock Linux kernel, without root. It is a Go command and a Go package
(`github.com/hairglasses-studio/sandbox-run/sandbox`) that use only the
standard library and `golang.org/x/sys/unix`.

It is small on purpose: about 2,600 lines of library code, one mechanism per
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
| Startup | about 12 ms for a sandboxed `/usr/bin/true` on the host below (measured, see "Startup cost") | not measured here | not measured here |
| Overhead | not measured here (one process on the host kernel, so no guest kernel and no interception layer) | not measured here; syscalls are intercepted by design | not measured here; a guest kernel's memory and a virtualized device model by design |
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
   tmpfs at `/tmp`, a fresh `/proc` with the single files that describe the
   host kernel (`cmdline`, `kallsyms`, `modules`, `kmsg`, `keys`, `kcore`, ...)
   masked by a bind of `/dev/null`, a minimal `/dev` (five bind-mounted device
   nodes on a tmpfs that is then remounted read-only, `nosuid`, `nodev`,
   `noexec`), then `pivot_root(".", ".")` and a lazy unmount of the old root;
   remount the root read-only;
3. bring up loopback if the profile asks for `loopback-only`;
4. set rlimits (the process limit last), `no_new_privs`, the seccomp filter,
   then drop every capability and lock the securebits;
5. report. The **parent decides**: if a mechanism in `required` is not ACTIVE it
   sends no "go", the command is never executed, and the exit status is 123;
6. on "go", `chdir /work`, mark every descriptor above 2 close-on-exec
   (`close_range` with `CLOSE_RANGE_CLOEXEC`, falling back to a walk of
   `/proc/self/fd`; if neither works the run fails closed), and `exec` the
   command. Without this step a directory descriptor that the caller of
   `sandbox-run` left open would survive `pivot_root` and read the host tree.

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
`userfaultfd`, `io_uring_*`, `quotactl`, `quotactl_fd`, `acct`, the clock
setters, `sethostname`, `syslog`, `kcmp`, `pidfd_getfd`, `name_to_handle_at`,
and a few legacy ones. (The last four were added after review; the Go runtime
and the everyday tools in `TestCommonToolsStillRun` do not call them.) A name
on the list that an architecture table lacks fails the build of the filter
instead of being skipped; only `iopl`, `ioperm` and `modify_ldt`, which exist
on x86_64 only, are exempt on arm64. `clone` with any `CLONE_NEW*` flag returns
`EPERM`; `clone3` returns `ENOSYS` so that libc and the Go runtime fall back to
`clone`, whose flags the filter can see (a BPF filter cannot read the
`clone3` argument struct). The tables for both architectures are in the source
and unit-tested against the filter with a small BPF interpreter.

**Dangerous calls that stay allowed, and why.** A deny-list lets through
whatever it does not name. These are known and left on purpose:

| Call | Why it stays allowed |
|---|---|
| `pidfd_open` | needs a pid the command can already see; the PID namespace hides host processes, and it is used by modern runtimes and shells |
| `memfd_create` | anonymous memory files are used by language runtimes and JITs. It lets a program run code that never touched a file, so it defeats a `noexec` mount, but `noexec` is not a boundary this sandbox draws |
| `landlock_create_ruleset` | it can only make the sandbox stricter for the caller |
| `personality` | needed by some tools (for example to set address-space layout); it grants no privilege |
| `seccomp` | a program may install its own extra filters; `no_new_privs` is set, so it can only tighten, and the filter stack still applies |

If your workload does not need one of them, an allow-list profile is the
better tool (see the limitations).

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

**What the memory limit does not guarantee.** `RLIMIT_DATA` counts private
anonymous memory and the heap. It does **not** count shared anonymous
mappings (`mmap` with `MAP_SHARED|MAP_ANONYMOUS`): `TestKnownLimitSharedMemoryEscapesRlimitData`
maps and touches 160 MB under a 96 MB limit and succeeds. Without the `cgroup`
mechanism the memory limit is therefore a limit on a naive memory hog, not on
a hostile one. If the workload may be hostile about memory, put `cgroup` in
`required` (a refused run is the honest outcome on a host without a delegated
cgroup). The same test, on a host where the cgroup mechanism is ACTIVE, asserts
that `memory.max` stops the probe; it skips with a reason elsewhere.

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
| `required` | mechanisms that must be ACTIVE or the run is refused, **in addition to** the default set; it can only add (for example `["cgroup"]`) and never removes a default | none (the default set applies) |
| `optional` | mechanisms taken out of the default required set: the run goes ahead without them when they are not ACTIVE; a mechanism cannot be both required and optional; `output_cap` and `timeout_kill` cannot be optional | `["cgroup"]` is optional by default |
| `disable` | mechanisms to switch off on purpose (a diagnostic and the red controls use it); a disabled mechanism leaves the required set; a mechanism cannot be both required and disabled; `output_cap` and `timeout_kill` cannot be disabled | none |

**Required, optional and disabled.** The default required set is every
mechanism except `cgroup`. `required` can only add to it, so `"required": []`
or a short list does not switch isolation off: it used to, and a run with no
namespaces could succeed in silence. To go ahead without a mechanism that this
kernel lacks, name it in `optional`; to switch one off, name it in `disable`.
Either way, a successful run in which any mechanism is not ACTIVE (including
`cgroup`, which is UNAVAILABLE on most hosts) prints one
`sandbox-run: warning: MECHANISM is STATE (reason)` line per mechanism on
stderr. A required mechanism for which the child reported no evidence at all is
treated as UNAVAILABLE and the run is refused. `sandbox-run check` exits 123
when a mechanism is refused or has no evidence (UNKNOWN).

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
| Host files | write outside the work directory | read-only root and binds; `/dev` sealed read-only | `TestEscapeWriteOutsideWorkDir`, `TestEscapeDevIsReadOnlyAndProcIsMasked` | the work directory and `/tmp` are writable by design |
| Host files | use a descriptor the caller left open (a directory fd reads the host tree through `pivot_root`) | every descriptor above 2 made close-on-exec before exec | `TestEscapeInheritedFileDescriptors` | descriptors 0 to 2 are the runner's own capture pipes and `/dev/null` (the command never gets the caller's terminal) |
| Host details | read the host kernel command line, symbol table, module list | single `/proc` files masked with `/dev/null` | `TestEscapeDevIsReadOnlyAndProcIsMasked` | `/proc/self/mountinfo` and `/proc/self/cgroup` still show host paths; `/proc/version` and `/proc/cpuinfo` are readable |
| Other processes | see or signal host processes | `pid_ns` and a fresh `/proc` | `TestEscapeSeeHostProcesses` | none while the PID namespace is active |
| Other processes | `ptrace` a process | seccomp deny-list | `TestEscapePtrace` | none for the call itself; the PID namespace also hides host targets |
| Host mounts | mount a filesystem, remount, bind | seccomp and dropped capabilities | `TestEscapeMount` (each layer alone, then both) | a kernel bug in a still-reachable path |
| Kernel attack surface | create a nested user namespace to regain capabilities | seccomp `clone` flag filter | `TestEscapeNestedUserNamespace` | `clone3` is made to fail instead of inspected |
| Host stability | fork bomb | `RLIMIT_NPROC` (cgroup `pids.max` if delegated) | `TestEscapeForkBomb` | the limit is per user namespace, not per cgroup, without a delegated cgroup |
| Host stability | memory exhaustion | `RLIMIT_DATA` (cgroup `memory.max` if delegated) | `TestEscapeMemoryHog`, `TestKnownLimitSharedMemoryEscapesRlimitData` | **`RLIMIT_DATA` does not count shared anonymous mappings**; a hostile memory load needs `cgroup` in `required` |
| Host stability | CPU burn | `RLIMIT_CPU`, timeout | `TestEscapeCPULimit` | none beyond the timeout |
| Host stability | disk fill through a huge file | `RLIMIT_FSIZE`, size-capped `/tmp` | `TestEscapeFileSizeLimit` | the work directory itself is not quota-limited |
| The caller | flood of output | shared output budget with truncation marker | `TestEscapeOversizedOutput` | none |
| The caller | a process that outlives the run | `timeout_kill`, PID namespace death | `TestEscapeTimeoutLeavesNoSurvivor` | none while the PID namespace is active |
| Caller's secrets | environment variables leaking in | allowlist environment | `TestEscapeEnvironmentLeak` | what you put in `env.allow` or `env.set` |
| Privilege | setuid or file-capability escalation | `no_new_privs`, `drop_caps` | `TestEscapeNoNewPrivsBlocksCapabilityRegain` | none for this vector |
| The caller | a sandbox that silently is not one | fail-closed required set (default set always required), read-back evidence, real-failure tests | `TestFailClosed`, `TestBaselineInsideView`, `TestRequiredCanOnlyAdd` | the evidence is only as good as the read-backs |
| The caller | a runner killed by SIGTERM, SIGINT or SIGHUP leaving state behind | signal handler kills the sandbox and removes its root directory | `TestTerminationSignalsCleanUp` | SIGKILL cannot be handled: the sandbox still dies (parent-death signal) but an empty `sandbox-run-root-*` directory stays in the temporary directory |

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

Run on Linux 7.3.10 x86_64 (an unprivileged user, user namespaces allowed, no
delegated cgroup controllers). It was built with Go 1.27.5; the module
requires Go 1.24, and that toolchain was not available here to test with.

| Test | Mechanism that stops it | Blocked | Red control (mechanism off) |
|---|---|---|---|
| `TestEscapeNetworkConnect` | `net_ns` | PASS | PASS (connect succeeds) |
| `TestEscapeLoopbackOnly` | `net_ns` (the host's loopback is a different namespace) | PASS | PASS (with `none`, the sandbox's own `lo` is down) |
| `TestEscapeReadHostCanary` | `pivot_root` + `mount_ns` | PASS | PASS (canary read) |
| `TestEscapeInheritedFileDescriptors` | descriptor hygiene before exec | PASS (directory and file fd both EBADF) | PASS (the same probe run without a sandbox reads the canary through both) |
| `TestEscapeWriteOutsideWorkDir` | read-only root | PASS | PASS (write lands) |
| `TestEscapeDevIsReadOnlyAndProcIsMasked` | sealed `/dev`, masked `/proc` files | PASS (device nodes still work; `/dev/plain` cannot be created) | PASS (host `/proc/cmdline` is readable without the new root) |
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
| `TestKnownLimitSharedMemoryEscapesRlimitData` | `rlimits` alone do **not** cap shared memory (documented limit); `cgroup` does | PASS (asserts the limit: 160 MB touched under 96 MB) | SKIP: no delegated cgroup here, so the capped case cannot be shown |
| `TestBaselineInsideView`, `TestFailClosed` (7 cases, including a real `seccomp(2)` rejection and a real `setrlimit` failure) | fail-closed set | PASS | n/a |

Final count on this host: `escape suite: run=48 skipped=1 failed=0`.
Mechanisms on this host: all ACTIVE except `cgroup` (UNAVAILABLE: no controller
is delegated, so memory and process limits are rlimits only).

The suite exercises the skip path too: `SANDBOX_TEST_SIMULATE_NO_USERNS=1 go
test ./sandbox -v` pretends user namespaces are missing and every case skips
with the reason printed. A suite that skips everything proves nothing, so CI
sets `SANDBOX_TEST_REQUIRE_RUN=1`, which turns `run=0` into a failure with a
message that the runner forbids unprivileged user namespaces.

## Startup cost

`make bench-startup` (`scripts/bench-startup.sh`) starts `sandbox-run run
--work W -- /usr/bin/true` as 31 fresh processes after one warm-up and prints
the median, p90, min and max of the wall-clock time from the shell's point of
view, so it includes the namespaces, the root, seccomp, the exec and the
teardown. On the host above (32 hardware threads, 1-minute load average about
11.8 from other work, so a quiet host would likely do better), two runs gave:

| Run | n | median | p90 | min | max |
|---|---|---|---|---|---|
| 1 | 31 | 12.28 ms | 15.14 ms | 9.77 ms | 25.36 ms |
| 2 | 31 | 12.01 ms | 13.90 ms | 10.16 ms | 25.50 ms |

This is a measurement of one trivial command on one machine, not a
benchmark of throughput or of overhead on a real workload.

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
- **Supplementary groups.** The user namespace maps one user and one group.
  The caller's other (host) groups are not mapped, but they are still the
  process's groups in the kernel's eyes: they show up as the overflow id 65534
  (`nogroup`) inside, and a file readable only through a group still passes
  the permission check. Do not bind a tree that is readable only by group.
- **Host paths in `/proc`.** `/proc/self/mountinfo` and `/proc/self/cgroup`
  still show host paths (the bind sources, the cgroup path), and
  `/proc/version`, `/proc/cpuinfo` and friends are readable. Only the single
  files listed under "How it works" are masked.
- **Symlinks in the work directory.** A symlink created inside `/work`
  resolves on the *host* afterwards, where its target is whatever the host path
  says. A host program that reads the work directory after the run must not
  follow links (use `O_NOFOLLOW`, or copy with `cp -P` or `rsync --no-links`).
  Links planted before the run dangle inside the sandbox, because the host
  tree is not there.
- **`SIGKILL` of the runner.** It cannot be handled. The sandbox still dies
  (the init has a parent-death signal), but its empty root directory in the
  temporary directory is left behind. SIGTERM, SIGINT and SIGHUP are handled
  and clean up.
- **Memory.** `RLIMIT_DATA` does not cap shared anonymous mappings (see
  "Limits and the cgroup note").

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
