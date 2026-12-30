package remote

import (
	"regexp"
	"strconv"
	"strings"
)

// psPrefix and psSuffix make a script stop at its first error and return the
// exit code of its last command: a failed native command gives its own code,
// a failed cmdlet gives 1.
const (
	psPrefix = "$ProgressPreference = 'SilentlyContinue'\r\n$ErrorActionPreference = 'Stop'\r\n"
	psSuffix = "\r\nif (-not $?) { if ($LASTEXITCODE) { exit $LASTEXITCODE } else { exit 1 } }\r\nexit 0\r\n"
)

// psScript is the file text for a command: UTF-8 with a byte order mark, which
// Windows PowerShell 5.1 needs to read non-ASCII text.
func psScript(command string) []byte {
	return append([]byte{0xEF, 0xBB, 0xBF}, psPrefix+command+psSuffix...)
}

var (
	clixmlHead = regexp.MustCompile(`(?s)^#< CLIXML\s*`)
	clixmlText = regexp.MustCompile(`(?s)<S S="([A-Za-z]+)">(.*?)</S>`)
	clixmlHex  = regexp.MustCompile(`_x([0-9A-Fa-f]{4})_`)
	xmlEnts    = strings.NewReplacer("&lt;", "<", "&gt;", ">", "&quot;", `"`, "&apos;", "'", "&amp;", "&")
)

// cleanCLIXML turns the serialized error stream that PowerShell writes to
// stderr over WinRM back into text. Other text is returned unchanged.
func cleanCLIXML(s string) string {
	if !clixmlHead.MatchString(s) {
		return s
	}
	var b strings.Builder
	for _, m := range clixmlText.FindAllStringSubmatch(s, -1) {
		t := xmlEnts.Replace(m[2])
		t = clixmlHex.ReplaceAllStringFunc(t, func(h string) string {
			n, err := strconv.ParseUint(h[2:6], 16, 32)
			if err != nil {
				return h
			}
			return string(rune(n))
		})
		b.WriteString(t)
	}
	return strings.TrimSpace(strings.ReplaceAll(b.String(), "\r\n", "\n"))
}
