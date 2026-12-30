package updater

import (
	"encoding/json"
	"os"
	"testing"
)

// updater.json and the CA file it names must not be open to others.
func TestUpdaterConfigAccessIsChecked(t *testing.T) {
	for _, open := range []string{"", "updater.json", "ca.crt"} {
		e := newEnv(t)
		cfg := e.u.Cfg
		cfg.CAFile = e.dir + "/ca.crt"
		data, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		for name, content := range map[string][]byte{"updater.json": data, "ca.crt": []byte("x")} {
			p := e.dir + "/" + name
			if err := os.WriteFile(p, content, 0o600); err != nil {
				t.Fatal(err)
			}
			if name == open {
				openToEveryone(t, p)
			}
		}
		_, err = LoadConfig(e.dir + "/updater.json")
		if (open == "") != (err == nil) {
			t.Errorf("%q open to everyone: %v", open, err)
		} else if err != nil {
			t.Logf("%s: %v", open, err)
		}
	}
}
