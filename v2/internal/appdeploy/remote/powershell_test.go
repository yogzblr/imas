package remote

import (
	"strings"
	"testing"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
	"github.com/yogzblr/imas/v2/internal/secret"
)

func testEnv(t *testing.T) registry.Env {
	t.Helper()
	return registry.Env{ManifestDir: t.TempDir(), WorkDir: t.TempDir(), Mask: &secret.Masker{}}
}

func TestCleanCLIXML(t *testing.T) {
	in := `#< CLIXML
<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04"><S S="Error">boom_x000D__x000A_</S><S S="Error">&lt;bad&gt;_x000D__x000A_</S></Objs>`
	if got := cleanCLIXML(in); got != "boom\n<bad>" {
		t.Fatalf("%q", got)
	}
	if got := cleanCLIXML("plain"); got != "plain" {
		t.Fatalf("%q", got)
	}
}

func TestPSScript(t *testing.T) {
	s := psScript("Write-Output 'ü'")
	if s[0] != 0xEF || s[1] != 0xBB || s[2] != 0xBF || !strings.Contains(string(s), "Write-Output 'ü'") || !strings.HasSuffix(string(s), "exit 0\r\n") {
		t.Fatalf("%q", s)
	}
}
