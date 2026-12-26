package sandbox_test

import (
	"strconv"
	"syscall"
	"testing"

	"github.com/hairglasses-studio/sandbox-run/sandbox"
)

// probeSharedMap maps PROBE_MB megabytes of shared anonymous memory and
// touches every page. Such memory is not counted by RLIMIT_DATA.
func probeSharedMap() {
	mb := envInt("PROBE_MB", 160)
	b, err := syscall.Mmap(-1, 0, mb<<20, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED|syscall.MAP_ANON)
	out("shared_map=%s", errName(err))
	if err != nil {
		return
	}
	for i := 0; i < len(b); i += 4096 {
		b[i] = 1
	}
	out("touched_mb=%d", len(b)>>20)
}

// TestKnownLimitSharedMemoryEscapesRlimitData documents a limit, it does not
// claim a guarantee: RLIMIT_DATA does not count MAP_SHARED|MAP_ANONYMOUS
// memory, so with rlimits alone a command can use far more memory than
// limits.memory_bytes. Only the cgroup mechanism (memory.max) bounds it.
func TestKnownLimitSharedMemoryEscapesRlimitData(t *testing.T) {
	const limitMB, mapMB = 96, 160 // the Go runtime of the probe needs about 90 MB under RLIMIT_DATA
	env := map[string]string{"PROBE_MB": strconv.Itoa(mapMB)}
	limited := func(p *sandbox.Profile) { p.Limits.MemoryBytes = limitMB << 20 }

	esc(t, "rlimits-alone-do-not-cap-shared-memory", func(t *testing.T) {
		res, kv := runProbe(t, "sharedmap", env, func(p *sandbox.Profile) {
			limited(p)
			p.Disable = append(p.Disable, sandbox.MechCgroup)
		})
		if kv["shared_map"] != "ok" || kv["touched_mb"] != strconv.Itoa(mapMB) {
			t.Fatalf("known limit changed: with a %d MB memory limit the probe mapped and touched %q MB of shared memory (map=%s, signal=%q); "+
				"if RLIMIT_DATA now covers it, update the README guarantee", limitMB, kv["touched_mb"], kv["shared_map"], res.Signal)
		}
		t.Logf("documented limit: %d MB of shared anonymous memory touched under a %d MB limit", mapMB, limitMB)
	})
	esc(t, "cgroup-caps-shared-memory", func(t *testing.T) {
		base, _ := runProbe(t, "noop", nil, nil)
		if st := base.Mechanisms[sandbox.MechCgroup].State; st != sandbox.Active {
			skipf(t, "no delegated cgroup v2 subtree with the memory controller on this host (cgroup is %s): the cap cannot be shown", st)
		}
		res, kv := runProbe(t, "sharedmap", env, func(p *sandbox.Profile) {
			limited(p)
			p.Required = append(p.Required, sandbox.MechCgroup)
		})
		if res.Signal == "" && kv["touched_mb"] == strconv.Itoa(mapMB) {
			t.Fatalf("with an ACTIVE cgroup the probe still touched all %d MB under a %d MB limit", mapMB, limitMB)
		}
		stoppedBy(t, "cgroup (memory.max)")
	})
}
