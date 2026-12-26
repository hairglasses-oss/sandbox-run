package sandbox_test

import (
	"fmt"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Host-side listeners for the network escape tests. They use raw sockets
// rather than package net so that this test binary, which the sandbox also
// runs as its probe program, stays statically linked.

type hostListener struct {
	fd   int
	port int
	name string
}

func (l *hostListener) close() { unix.Close(l.fd) }

// pending reports whether a connection reached the listener's backlog.
func (l *hostListener) pending() bool {
	nfd, _, err := unix.Accept4(l.fd, unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC)
	if err != nil {
		return false
	}
	unix.Close(nfd)
	return true
}

func listenLoopback(t *testing.T) *hostListener {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	if err := unix.Listen(fd, 4); err != nil {
		t.Fatal(err)
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	l := &hostListener{fd: fd, port: sa.(*unix.SockaddrInet4).Port}
	t.Cleanup(l.close)
	return l
}

func listenAbstract(t *testing.T) *hostListener {
	t.Helper()
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("sandbox-run-test-%d-%d", os.Getpid(), time.Now().UnixNano())
	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: "@" + name}); err != nil {
		t.Fatal(err)
	}
	if err := unix.Listen(fd, 4); err != nil {
		t.Fatal(err)
	}
	l := &hostListener{fd: fd, name: name}
	t.Cleanup(l.close)
	return l
}
