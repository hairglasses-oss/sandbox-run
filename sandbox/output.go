package sandbox

import (
	"fmt"
	"sync"
)

// budget is the single output allowance shared by stdout and stderr.
type budget struct {
	mu        sync.Mutex
	limit     int64
	used      int64
	truncated bool
}

func (b *budget) take(n int) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	remain := b.limit - b.used
	if remain < 0 {
		remain = 0
	}
	if int64(n) > remain {
		b.truncated = true
		n = int(remain)
	}
	b.used += int64(n)
	return n
}

func (b *budget) wasTruncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}

// stream is one captured output stream. Bytes beyond the shared budget are
// read and discarded so the sandboxed process is never blocked on a full pipe.
type stream struct {
	b       *budget
	buf     []byte
	dropped bool
}

func (s *stream) Write(p []byte) (int, error) {
	n := s.b.take(len(p))
	s.buf = append(s.buf, p[:n]...)
	if n < len(p) {
		s.dropped = true
	}
	return len(p), nil
}

// String returns the captured text, with a marker when this stream lost bytes.
func (s *stream) String() string {
	if !s.dropped {
		return string(s.buf)
	}
	return string(s.buf) + truncationMarker(s.b.limit)
}

func truncationMarker(limit int64) string {
	return fmt.Sprintf("\n[sandbox-run: output truncated at %d bytes]\n", limit)
}
