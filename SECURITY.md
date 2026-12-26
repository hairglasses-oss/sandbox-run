# Security policy

sandbox-run is a teaching-size process sandbox. It is not a hardened product
and makes no promise that a hostile program cannot escape it. It shares the
host kernel, so a kernel vulnerability reachable through an allowed system call
defeats every mechanism in it. Do not use it as the only boundary around code
you cannot afford to have escape; use a microVM or a user-space kernel for
that (see the README).

## Reporting a problem

If you find a way out of the sandbox, or a case where a mechanism reports
ACTIVE but is not in force, please report it privately through GitHub's
"Report a vulnerability" feature on this repository (Security tab, private
advisories). If that is not available to you, open an issue that says only that
you have a security report and ask for a private channel; do not put details in
the public issue.

Useful reports include the kernel version, the profile, the exact command, and
the result record that sandbox-run wrote.

## Scope

In scope: a probe that reaches a host asset the profile says is protected; a
mechanism reported ACTIVE that a probe shows is not enforced; a fail-closed
refusal that does not refuse.

Out of scope: kernel vulnerabilities themselves, side channels (timing, cache,
speculative execution), and anything that needs a profile that disables the
mechanism in question.
