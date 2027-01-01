// Package jobcrypt encrypts the files the agent itself writes during a job and
// reads back itself. The key is made at random when the process starts, is kept
// in memory only and is never written anywhere: the executor child runs one job,
// so the key belongs to one job, and a file left behind by a crash or copied
// from a disk cannot be read.
//
// It is not for files that another program has to read by path; those stay in
// the job directory in clear (v2/docs/contract-H.md lists them).
package jobcrypt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"sync"
)

const (
	chunk    = 64 << 10
	saltSize = 16
	magic    = "IJC1"
)

var (
	once sync.Once
	key  [32]byte
)

func processKey() [32]byte {
	once.Do(func() {
		if _, err := io.ReadFull(rand.Reader, key[:]); err != nil {
			panic("jobcrypt: no randomness: " + err.Error())
		}
	})
	return key
}

// ErrCorrupt is returned for a file that was changed, cut short, or written
// under another key.
var ErrCorrupt = errors.New("jobcrypt: the file is damaged or was not written by this job")

func aeadFor(salt []byte) cipher.AEAD {
	k := processKey()
	mac := hmac.New(sha256.New, k[:])
	mac.Write(salt)
	block, err := aes.NewCipher(mac.Sum(nil))
	if err != nil {
		panic(err)
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return g
}

func nonce(g cipher.AEAD, index uint64) []byte {
	n := make([]byte, g.NonceSize())
	binary.BigEndian.PutUint64(n[len(n)-8:], index)
	return n
}

// WriteFile copies r into a new file at path (0600, created exclusively),
// encrypted, and returns the SHA-256 of the clear data and its length. At most
// limit bytes are taken: more is an error and the file is removed.
func WriteFile(path string, r io.Reader, limit int64) (sha string, n int64, err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", 0, err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(path)
		}
	}()
	salt := make([]byte, saltSize)
	if _, err = io.ReadFull(rand.Reader, salt); err != nil {
		return "", 0, err
	}
	if _, err = f.Write(append([]byte(magic), salt...)); err != nil {
		return "", 0, err
	}
	g := aeadFor(salt)
	h := sha256.New()
	buf := make([]byte, chunk)
	var index uint64
	var total int64
	for {
		m, rerr := io.ReadFull(r, buf)
		last := rerr == io.EOF || rerr == io.ErrUnexpectedEOF
		if rerr != nil && !last {
			return "", 0, rerr
		}
		total += int64(m)
		if total > limit {
			return "", 0, errors.New("jobcrypt: data is over the limit")
		}
		h.Write(buf[:m])
		final := byte(0)
		if last {
			final = 1
		}
		ct := g.Seal(nil, nonce(g, index), buf[:m], []byte{final})
		var head [5]byte
		binary.BigEndian.PutUint32(head[:4], uint32(len(ct)))
		head[4] = final
		if _, err = f.Write(append(head[:], ct...)); err != nil {
			return "", 0, err
		}
		index++
		if last {
			return hex.EncodeToString(h.Sum(nil)), total, nil
		}
	}
}

// ReadFile returns the clear data of a file written by WriteFile in this
// process. At most limit bytes are read.
func ReadFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	head := make([]byte, len(magic)+saltSize)
	if _, err := io.ReadFull(f, head); err != nil || string(head[:len(magic)]) != magic {
		return nil, ErrCorrupt
	}
	g := aeadFor(head[len(magic):])
	var out []byte
	for index := uint64(0); ; index++ {
		var h [5]byte
		if _, err := io.ReadFull(f, h[:]); err != nil {
			return nil, ErrCorrupt // cut short: no final chunk
		}
		size := binary.BigEndian.Uint32(h[:4])
		if size > chunk+uint32(g.Overhead()) {
			return nil, ErrCorrupt
		}
		ct := make([]byte, size)
		if _, err := io.ReadFull(f, ct); err != nil {
			return nil, ErrCorrupt
		}
		pt, err := g.Open(nil, nonce(g, index), ct, []byte{h[4]})
		if err != nil {
			return nil, ErrCorrupt
		}
		out = append(out, pt...)
		if int64(len(out)) > limit {
			return nil, errors.New("jobcrypt: data is over the limit")
		}
		if h[4] == 1 {
			return out, nil
		}
	}
}
