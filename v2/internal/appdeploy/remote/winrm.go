package remote

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/masterzen/winrm"
	"github.com/masterzen/winrm/soap"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
)

// winrmArgs is the "with" block of the winrm action.
type winrmArgs struct {
	Hosts          hostList     `json:"hosts"`
	Command        string       `json:"command"`
	User           string       `json:"user"`
	Password       string       `json:"password"`
	Auth           string       `json:"auth"`
	Protocol       string       `json:"protocol"`
	Port           int          `json:"port"`
	Timeout        duration     `json:"timeout"`
	CAFile         string       `json:"ca_file"`
	Parallel       *bool        `json:"parallel"`
	UseCmd         bool         `json:"use_cmd"`
	FailOnStderr   bool         `json:"fail_on_stderr"`
	FailOnPSErrors *bool        `json:"fail_on_ps_errors"`
	Upload         *winrmUpload `json:"upload"`
	Realm          string       `json:"realm"`
	Krb5Conf       string       `json:"krb5_conf"`
	SPN            string       `json:"spn"`
	CCache         string       `json:"ccache"`
	Become         *becomeWin   `json:"become"`
}

type winrmUpload struct {
	Src     string `json:"src"`
	Dest    string `json:"dest"`
	ChunkKB int    `json:"chunk_kb"`
}

// A command line over WinRM is limited to 8,191 characters. The encoded
// command is about 2.7 times the script, so a script that would pass 6,000
// characters encoded is uploaded and run from a file.
const maxEncodedLine = 6000

// Two WS-Management operation timeouts are used. Starting a command may take
// several seconds (PT3S to PT10S failed on a GitHub Windows runner), so
// everything up to and including the start uses winrmStartTimeout. The
// polls for output use winrmPollTimeout: NTLM and Kerberos run on one HTTP
// connection, where a poll blocks every request queued behind it, stdin
// included; with a long poll each stdin chunk and the end-of-input signal
// waited a whole poll (observed: 30 s each). The library treats the fault that
// ends an empty poll as "no output yet".
const (
	winrmStartTimeout = "PT30S"
	winrmPollTimeout  = "PT2S"
)

type winrmAction struct{}

func (winrmAction) Check(with map[string]any) error {
	if err := registry.CheckKeys(with, winrmArgs{}); err != nil {
		return err
	}
	if err := requireKeys(with, "hosts"); err != nil {
		return err
	}
	if with["command"] == nil && with["upload"] == nil {
		return errors.New("one of command and upload is needed")
	}
	return nil
}

func (a *winrmArgs) normalize() error {
	if a.Protocol == "" {
		a.Protocol = "https"
	}
	if a.Auth == "" {
		a.Auth = "ntlm"
	}
	switch a.Protocol {
	case "https", "http":
	default:
		return fmt.Errorf("protocol %q is not https or http", a.Protocol)
	}
	switch a.Auth {
	case "basic", "ntlm", "kerberos":
	default:
		return fmt.Errorf("auth %q is not basic, ntlm or kerberos", a.Auth)
	}
	if a.Auth == "basic" && a.Protocol != "https" {
		return errors.New("basic authentication over plain HTTP is refused")
	}
	if a.Port == 0 {
		a.Port = 5986
		if a.Protocol == "http" {
			a.Port = 5985
		}
	}
	if a.Port < 1 || a.Port > 65535 {
		return errors.New("port is out of range")
	}
	if a.User == "" || a.Password == "" {
		if a.Auth != "kerberos" || a.User == "" {
			return errors.New("user and password are needed")
		}
	}
	if a.Become != nil && a.Become.Enabled {
		if a.UseCmd {
			return errors.New("become does not work with use_cmd")
		}
		if err := a.Become.normalize(a.User, a.Password); err != nil {
			return err
		}
	}
	if a.Upload != nil {
		if a.Upload.ChunkKB == 0 {
			a.Upload.ChunkKB = 8
		}
		if a.Upload.ChunkKB < 1 || a.Upload.ChunkKB > 64 {
			return errors.New("chunk_kb must be between 1 and 64")
		}
		if a.Upload.Dest == "" {
			return errors.New("upload: dest is empty")
		}
	}
	return nil
}

func (winrmAction) Run(ctx context.Context, env registry.Env, with map[string]any) (registry.Output, error) {
	var a winrmArgs
	if err := registry.Decode(with, &a); err != nil {
		return registry.Output{}, fail(env, "winrm", "", err)
	}
	addSecrets(env.Mask, a.Password)
	if a.Become != nil {
		addSecrets(env.Mask, a.Become.Password)
	}
	if len(a.Hosts) == 0 {
		return registry.Output{}, fail(env, "winrm", "", "no hosts")
	}
	if a.Command == "" && a.Upload == nil {
		return registry.Output{}, fail(env, "winrm", "", "one of command and upload is needed")
	}
	if err := a.normalize(); err != nil {
		return registry.Output{}, fail(env, "winrm", "", err)
	}
	var ca []byte
	if a.CAFile != "" {
		var err error
		if ca, err = os.ReadFile(rel(env.ManifestDir, a.CAFile)); err != nil {
			return registry.Output{}, fail(env, "winrm", "", "ca_file cannot be read")
		}
	}
	rs, err := forEachHosts(ctx, a.Hosts, yes(a.Parallel, true), func(ctx context.Context, host string) (hostResult, error) {
		return a.runHost(ctx, env, ca, host)
	})
	if err != nil {
		return output(rs), env.Mask.Error(err)
	}
	return output(rs), nil
}

func (a *winrmArgs) client(ca []byte, host string) (*winrm.Client, error) {
	h := strings.Trim(host, "[]")
	port := a.Port
	if hh, p, err := net.SplitHostPort(host); err == nil {
		h = hh
		if _, err := fmt.Sscanf(p, "%d", &port); err != nil {
			return nil, errors.New("the host's port is not valid")
		}
	}
	timeout := a.Timeout.or(60 * time.Second)
	// Insecure is never set: the certificate is always verified.
	ep := winrm.NewEndpoint(h, port, a.Protocol == "https", false, ca, nil, nil, timeout)
	// "timeout" is the connection timeout above; the operation timeout is how
	// long one poll for output may wait.
	params := winrm.NewParameters(winrmStartTimeout, "en-US", 153600)
	params.TransportDecorator = func() winrm.Transporter { return &pollTuner{inner: winrm.NewClientWithDial(nil)} }
	switch a.Auth {
	case "ntlm":
		if a.Protocol == "http" {
			enc, err := winrm.NewEncryption("ntlm")
			if err != nil {
				return nil, err
			}
			params.TransportDecorator = func() winrm.Transporter { return &pollTuner{inner: enc} }
		} else {
			params.TransportDecorator = func() winrm.Transporter { return &pollTuner{inner: &winrm.ClientNTLM{}} }
		}
	case "kerberos":
		k := winrm.NewClientKerberos(&winrm.Settings{
			WinRMUsername: a.User, WinRMPassword: a.Password, WinRMHost: h, WinRMPort: port,
			WinRMProto: a.Protocol, KrbRealm: a.Realm, KrbConfig: a.Krb5Conf, KrbSpn: a.SPN, KrbCCache: a.CCache,
			WinRMMessageEncryption: a.Protocol == "http",
		})
		params.TransportDecorator = func() winrm.Transporter { return &pollTuner{inner: k} }
	}
	c, err := winrm.NewClientWithParameters(ep, a.User, a.Password, params)
	if err != nil {
		return nil, errors.New("the connection settings are not valid (check ca_file)")
	}
	return c, nil
}

func (a *winrmArgs) runHost(ctx context.Context, env registry.Env, ca []byte, host string) (hostResult, error) {
	res := hostResult{Host: host}
	c, err := a.client(ca, host)
	if err != nil {
		return res, fail(env, "winrm", host, err)
	}
	r := &winrmRun{do: clientDo(c)}
	if a.Upload != nil {
		src, err := uploadSource(env, a.Upload.Src)
		if err != nil {
			return res, fail(env, "winrm", host, err)
		}
		if err := r.uploadFile(ctx, src, a.Upload.Dest, a.Upload.ChunkKB*1024); err != nil {
			return res, fail(env, "winrm", host, errDetail(ctx, err))
		}
	}
	if a.Command == "" {
		return res, nil
	}

	var out, errOut string
	var code int
	switch {
	case a.Become != nil && a.Become.Enabled:
		out, errOut, code, err = r.runBecome(ctx, a.Become, a.Command)
	case a.UseCmd:
		out, errOut, code, err = r.exec(ctx, a.Command, "")
	default:
		out, errOut, code, err = r.runPS(ctx, a.Command)
	}
	errOut = cleanCLIXML(errOut)
	res.Stdout, res.ExitCode = out, code
	switch {
	case err != nil:
		return res, fail(env, "winrm", host, errDetail(ctx, err))
	case code != 0 && yes(a.FailOnPSErrors, true):
		detail := fmt.Sprintf("command exited with status %d", code)
		if t := tail(errOut, 500); t != "" {
			detail += ": " + t
		}
		return res, fail(env, "winrm", host, detail)
	case a.FailOnStderr && strings.TrimSpace(errOut) != "":
		return res, fail(env, "winrm", host, "the command wrote to stderr: "+tail(errOut, 500))
	}
	return res, nil
}

func errDetail(ctx context.Context, err error) string {
	if ctx.Err() != nil {
		return "stopped: " + ctx.Err().Error()
	}
	return err.Error()
}

// winrmRun runs things on one host. do runs one command line (cmd.exe syntax)
// with the given stdin; tests replace it.
type winrmRun struct {
	do func(ctx context.Context, line, stdin string) (stdout, stderr string, code int, err error)
}

func clientDo(c *winrm.Client) func(context.Context, string, string) (string, string, int, error) {
	return func(ctx context.Context, line, stdin string) (string, string, int, error) {
		var stdout, stderr capBuffer
		var in io.Reader
		if stdin != "" {
			in = strings.NewReader(stdin)
		}
		c.Parameters.Timeout = winrmStartTimeout
		code, err := c.RunWithContextWithInput(ctx, line, &stdout, &stderr, in)
		return stdout.String(), stderr.String(), code, withFault(err)
	}
}

func (r *winrmRun) exec(ctx context.Context, line, stdin string) (string, string, int, error) {
	return r.do(ctx, line, stdin)
}

// runPS runs a PowerShell script. A long script is sent as a file, run, and
// removed.
func (r *winrmRun) runPS(ctx context.Context, script string) (string, string, int, error) {
	full := psPrefix + script + psSuffix
	line := winrm.Powershell(full)
	if line == "" {
		return "", "", 1, errors.New("cannot encode the script")
	}
	if len(line) <= maxEncodedLine {
		return r.exec(ctx, line, "")
	}
	return r.runPSFile(ctx, script)
}

func (r *winrmRun) runPSFile(ctx context.Context, script string) (string, string, int, error) {
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	path := `$env:TEMP\imas-` + hex.EncodeToString(rnd[:]) + `.ps1`
	if err := r.putBytes(ctx, path, psScript(script), 8*1024, false); err != nil {
		return "", "", 1, err
	}
	// Removal runs on every path, with its own deadline.
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		_, _, _, _ = r.exec(cctx, psLine(`Remove-Item -LiteralPath `+psExpand(path)+` -Force -ErrorAction SilentlyContinue`), "")
	}()
	return r.exec(ctx, psLine(`& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `+psExpand(path)+`; exit $LASTEXITCODE`), "")
}

// psExpand makes a path that starts with $env:TEMP usable in a command.
func psExpand(p string) string { return `"` + p + `"` }

func psLine(script string) string { return winrm.Powershell(script) }

// uploadFile copies a local file to dest in base64 chunks.
func (r *winrmRun) uploadFile(ctx context.Context, src, dest string, chunk int) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return errors.New("upload: src cannot be read")
	}
	return r.putBytes(ctx, dest, data, chunk, true)
}

// putBytes writes data to a remote file. Each chunk travels on stdin, so no
// chunk is limited by the command line.
func (r *winrmRun) putBytes(ctx context.Context, dest string, data []byte, chunk int, literal bool) error {
	target := psExpand(dest)
	if literal {
		target = psQuote(dest)
	}
	first := true
	for off := 0; off < len(data) || first; off += chunk {
		end := min(off+chunk, len(data))
		mode := "Append"
		if first {
			mode = "Create"
		}
		script := `$ErrorActionPreference='Stop';` +
			`$b=[Convert]::FromBase64String([Console]::In.ReadToEnd().Trim());` +
			`$p=` + target + `;` +
			`$f=[IO.File]::Open($p,[IO.FileMode]::` + mode + `,[IO.FileAccess]::Write);` +
			`try{$f.Write($b,0,$b.Length)}finally{$f.Close()}`
		_, stderr, code, err := r.exec(ctx, psLine(script), base64.StdEncoding.EncodeToString(data[off:end])+"\r\n")
		if err != nil {
			return err
		}
		if code != 0 {
			return fmt.Errorf("upload: writing %s failed: %s", dest, tail(cleanCLIXML(stderr), 300))
		}
		first = false
		if end >= len(data) {
			break
		}
	}
	return nil
}

var faultMessage = regexp.MustCompile(`(?s)<f:Message>(.*?)</f:Message>|<s:Text[^>]*>(.*?)</s:Text>`)

// withFault adds the server's own explanation to a SOAP fault, which the
// library reduces to "received error response".
func withFault(err error) error {
	var ex *winrm.ExecuteCommandError
	if !errors.As(err, &ex) {
		return err
	}
	if m := faultMessage.FindStringSubmatch(ex.Body); m != nil {
		return fmt.Errorf("%w: %s", err, tail(strings.Join(strings.Fields(m[1]+m[2]), " "), 300))
	}
	return err
}

// pollTuner switches the client to the short poll timeout once a command has
// started. The switch happens inside the call that starts the command, before
// the library starts the goroutines that poll and send input, so nothing reads
// the parameters at the same time.
type pollTuner struct{ inner winrm.Transporter }

func (p *pollTuner) Transport(ep *winrm.Endpoint) error { return p.inner.Transport(ep) }

func (p *pollTuner) Post(c *winrm.Client, req *soap.SoapMessage) (string, error) {
	body, err := p.inner.Post(c, req)
	if err == nil && strings.Contains(req.String(), "windows/shell/Command<") {
		c.Parameters.Timeout = winrmPollTimeout
	}
	return body, err
}
