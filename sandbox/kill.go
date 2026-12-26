package sandbox

import (
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

// killer signals the sandbox's process group, its init and its cgroup. It
// never signals a pid after that pid may have been reaped (and so reused):
// once finish has run, only the cgroup is still reachable.
type killer struct {
	pid int
	cg  *cgroupHandle

	mu   sync.Mutex
	done bool
}

func (k *killer) signalLocked() {
	_ = syscall.Kill(-k.pid, syscall.SIGKILL)
	_ = syscall.Kill(k.pid, syscall.SIGKILL)
	if k.cg != nil {
		k.cg.kill()
	}
}

// killAll kills everything that is still running, if the pid is still ours.
func (k *killer) killAll() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.done {
		k.signalLocked()
	}
}

// expire is the timeout: it records that the timeout fired, and kills, only
// when the sandbox had not already finished.
func (k *killer) expire(timedOut *atomic.Bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.done {
		timedOut.Store(true)
		k.signalLocked()
	}
}

// finish is the last sweep. Call it while the child is still unreaped (it is
// a zombie, so its pid cannot be reused yet); afterwards no signal is sent to
// the pid or the group.
func (k *killer) finish() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.done {
		k.signalLocked()
		k.done = true
	}
}

// waitExit waits for the child to exit without reaping it.
func waitExit(pid int) error {
	var info unix.Siginfo
	for {
		err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
		if err != unix.EINTR {
			return err
		}
	}
}

// interruptWatcher turns SIGTERM, SIGINT and SIGHUP delivered to the runner
// into "kill the sandbox, then clean up and return", so that the temporary
// root directory is removed. SIGKILL cannot be caught: the sandbox still dies
// (the child has a parent-death signal) but its empty root directory stays.
type interruptWatcher struct {
	ch   chan os.Signal
	quit chan struct{}
	cur  atomic.Pointer[killer]
	sig  atomic.Value // string
}

func watchSignals() *interruptWatcher {
	w := &interruptWatcher{ch: make(chan os.Signal, 4), quit: make(chan struct{})}
	signal.Notify(w.ch, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP, syscall.SIGQUIT)
	go func() {
		for {
			select {
			case s := <-w.ch:
				if sg, ok := s.(syscall.Signal); ok {
					w.sig.Store(signalName(sg))
				} else {
					w.sig.Store(s.String())
				}
				if k := w.cur.Load(); k != nil {
					k.killAll()
				}
			case <-w.quit:
				return
			}
		}
	}()
	return w
}

// attach tells the watcher which sandbox to kill, and kills it at once if a
// signal already arrived.
func (w *interruptWatcher) attach(k *killer) {
	w.cur.Store(k)
	if w.hit() != "" {
		k.killAll()
	}
}

// hit returns the name of the signal that interrupted the run, or "".
func (w *interruptWatcher) hit() string {
	if s, ok := w.sig.Load().(string); ok {
		return s
	}
	return ""
}

func (w *interruptWatcher) stop() {
	signal.Stop(w.ch)
	close(w.quit)
}
