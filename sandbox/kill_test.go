package sandbox

import (
	"os/exec"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// After finish, the killer must not signal its pid or group again: by then
// the pid may have been reaped and reused by an unrelated process.
func TestKillerDoesNotSignalAfterFinish(t *testing.T) {
	bystander := exec.Command("/bin/sleep", "30")
	if err := bystander.Start(); err != nil {
		t.Skipf("cannot start a helper process: %v", err)
	}
	exited := make(chan struct{})
	go func() { _ = bystander.Wait(); close(exited) }()
	t.Cleanup(func() { _ = bystander.Process.Kill(); <-exited })

	k := &killer{pid: 1 << 22} // a pid that is not in use
	k.finish()
	k.pid = bystander.Process.Pid // as if the pid had been reused
	k.killAll()

	var timedOut atomic.Bool
	k.expire(&timedOut)
	if timedOut.Load() {
		t.Error("expire reported a timeout after the sandbox had finished")
	}
	select {
	case <-exited:
		t.Fatal("the killer signalled a pid after finish")
	case <-time.After(200 * time.Millisecond):
	}
	if err := syscall.Kill(bystander.Process.Pid, 0); err != nil {
		t.Fatalf("the bystander is gone: %v", err)
	}
}

func TestKillerKillsBeforeFinish(t *testing.T) {
	victim := exec.Command("/bin/sleep", "30")
	victim.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := victim.Start(); err != nil {
		t.Skipf("cannot start a helper process: %v", err)
	}
	exited := make(chan struct{})
	go func() { _ = victim.Wait(); close(exited) }()
	k := &killer{pid: victim.Process.Pid}
	var timedOut atomic.Bool
	k.expire(&timedOut)
	select {
	case <-exited:
	case <-time.After(2 * time.Second):
		t.Fatal("expire did not kill a running sandbox")
	}
	if !timedOut.Load() {
		t.Error("expire did not record the timeout")
	}
}
