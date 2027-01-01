package jobcrypt

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRoundTripAndNoClearTextOnDisk(t *testing.T) {
	secret := bytes.Repeat([]byte("the-payload-content-"), 10000) // several chunks
	p := filepath.Join(t.TempDir(), "f")
	sha, n, err := WriteFile(p, bytes.NewReader(secret), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(secret)
	if sha != hex.EncodeToString(sum[:]) || n != int64(len(secret)) {
		t.Fatalf("sha %s n %d", sha, n)
	}
	raw, _ := os.ReadFile(p)
	if bytes.Contains(raw, []byte("payload-content")) {
		t.Fatal("clear text on disk")
	}
	got, err := ReadFile(p, 1<<20)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("round trip: %v", err)
	}
}

func TestEmptyAndExactChunkSizes(t *testing.T) {
	for _, size := range []int{0, 1, chunk - 1, chunk, chunk + 1, 3 * chunk} {
		data := bytes.Repeat([]byte{'x'}, size)
		p := filepath.Join(t.TempDir(), "f")
		if _, _, err := WriteFile(p, bytes.NewReader(data), 1<<20); err != nil {
			t.Fatal(size, err)
		}
		got, err := ReadFile(p, 1<<20)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("size %d: %v", size, err)
		}
	}
}

func TestTamperingAndTruncationAreDetected(t *testing.T) {
	data := bytes.Repeat([]byte("a"), 3*chunk+5)
	p := filepath.Join(t.TempDir(), "f")
	if _, _, err := WriteFile(p, bytes.NewReader(data), 1<<20); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(p)
	flip := append([]byte(nil), raw...)
	flip[len(flip)/2] ^= 1
	cut := raw[:len(raw)-100]
	// Dropping whole trailing chunks must not pass as a shorter file.
	oneChunk := 4 + saltSize + 5 + chunk + 16
	for name, b := range map[string][]byte{"flip": flip, "cut": cut, "whole chunks dropped": raw[:oneChunk], "empty": nil} {
		q := filepath.Join(t.TempDir(), "g")
		_ = os.WriteFile(q, b, 0o600)
		if _, err := ReadFile(q, 1<<20); err == nil {
			t.Errorf("%s: read without error", name)
		}
	}
}

func TestLimitAndExclusiveCreate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if _, _, err := WriteFile(p, strings.NewReader(strings.Repeat("a", 100)), 50); err == nil {
		t.Fatal("over the limit was accepted")
	}
	if _, err := os.Stat(p); err == nil {
		t.Fatal("the file was left")
	}
	if _, _, err := WriteFile(p, strings.NewReader("a"), 50); err != nil {
		t.Fatal(err)
	}
	if _, _, err := WriteFile(p, strings.NewReader("a"), 50); err == nil {
		t.Fatal("overwrote an existing file")
	}
	if _, err := ReadFile(p, 0); err == nil {
		t.Fatal("read over the limit")
	}
}

func TestTwoFilesDoNotShareKeystream(t *testing.T) {
	a, b := filepath.Join(t.TempDir(), "a"), filepath.Join(t.TempDir(), "b")
	_, _, _ = WriteFile(a, strings.NewReader("same"), 10)
	_, _, _ = WriteFile(b, strings.NewReader("same"), 10)
	ra, _ := os.ReadFile(a)
	rb, _ := os.ReadFile(b)
	if bytes.Equal(ra, rb) {
		t.Fatal("identical files")
	}
}
