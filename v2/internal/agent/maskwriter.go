package agent

import (
	"bytes"
	"context"
	"io"
	"sync"

	"github.com/yogzblr/imas/v2/internal/secret"
)

type maskKey struct{}

// withMask sets the masker that SelfExecutor puts on the child's stderr.
func withMask(ctx context.Context, m *secret.Masker) context.Context {
	return context.WithValue(ctx, maskKey{}, m)
}

func maskFrom(ctx context.Context) *secret.Masker {
	if m, ok := ctx.Value(maskKey{}).(*secret.Masker); ok && m != nil {
		return m
	}
	// A nil Masker would hide everything; an empty one hides nothing.
	return &secret.Masker{}
}

// maxLine bounds what is held while waiting for a line end.
const maxLine = 64 << 10

// maskWriter passes text on with the secrets replaced. It works on whole
// lines, so that a secret cut in two by the chunks of a pipe is still found; a
// line longer than maxLine is passed on in pieces. Close passes on the rest.
type maskWriter struct {
	mu  sync.Mutex
	m   *secret.Masker
	w   io.Writer
	buf []byte
}

func newMaskWriter(w io.Writer, m *secret.Masker) *maskWriter { return &maskWriter{m: m, w: w} }

func (mw *maskWriter) Write(p []byte) (int, error) {
	mw.mu.Lock()
	defer mw.mu.Unlock()
	mw.buf = append(mw.buf, p...)
	for {
		i := bytes.IndexByte(mw.buf, '\n')
		if i < 0 {
			if len(mw.buf) < maxLine {
				break
			}
			i = len(mw.buf) - 1
		}
		line := mw.buf[:i+1]
		if _, err := io.WriteString(mw.w, mw.m.String(string(line))); err != nil {
			return len(p), err
		}
		mw.buf = mw.buf[i+1:]
	}
	return len(p), nil
}

// Close writes what is left.
func (mw *maskWriter) Close() error {
	mw.mu.Lock()
	defer mw.mu.Unlock()
	if len(mw.buf) == 0 {
		return nil
	}
	_, err := io.WriteString(mw.w, mw.m.String(string(mw.buf)))
	mw.buf = nil
	return err
}
