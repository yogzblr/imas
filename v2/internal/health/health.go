// Package health is how a running agent tells the updater that it came up.
// "agent serve" calls Write at start and then at least every 10 seconds; the
// updater accepts a record with the version it installed and a time after the
// start of the new service.
package health

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

type Record struct {
	Version string    `json:"version"`
	PID     int       `json:"pid"`
	Time    time.Time `json:"time"`
}

// renameFor is how long Write keeps trying to put a record in place. Windows
// refuses to rename over a file that another process has open, as the updater
// or a virus scanner does for a moment.
const renameFor = 3 * time.Second

// Write replaces the file atomically.
func Write(path string, r Record) error {
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".health-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // no-op once renamed
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	for deadline := time.Now().Add(renameFor); ; time.Sleep(20 * time.Millisecond) {
		if err = os.Rename(f.Name(), path); err == nil || time.Now().After(deadline) {
			return err
		}
	}
}

func Read(path string) (Record, error) {
	var r Record
	data, err := os.ReadFile(path)
	if err != nil {
		return r, err
	}
	err = json.Unmarshal(data, &r)
	return r, err
}
