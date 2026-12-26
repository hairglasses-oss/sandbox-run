# Contributing

Small, focused changes are welcome.

- Run `make vet` and `make test` before you send a change. `make test` prints
  the escape suite's final line (`escape suite: run=N skipped=N failed=N`);
  on a kernel without unprivileged user namespaces everything skips and says why.
- A new mechanism needs its own small file, a read-back that proves it is in
  force (not only that the call returned), an entry in the threat-model table
  in the README, and an escape test with a red control: the same probe with only
  that mechanism off must succeed.
- A test must never pass vacuously. If a probe can crash for an unrelated
  reason, assert on the positive evidence, not on the absence of success.
- Keep dependencies to the standard library and `golang.org/x/sys/unix`.
- Security problems: see `SECURITY.md`, not a public issue.
