package remote

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// becomeWin is the "become" block of the winrm action. The command runs in a
// Scheduled Task registered with the become user's credentials, so the process
// has them for a second hop.
type becomeWin struct {
	Enabled  bool     `json:"enabled"`
	User     string   `json:"user"`
	Password string   `json:"password"`
	RunLevel string   `json:"run_level"`
	Timeout  duration `json:"timeout"`
	TaskName string   `json:"task_name"`
}

var taskName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)

func (b *becomeWin) normalize(connUser, connPassword string) error {
	if b.User == "" {
		b.User = connUser
	}
	if b.Password == "" {
		b.Password = connPassword
	}
	if b.User == "" || b.Password == "" {
		return errors.New("become: user and password are needed")
	}
	switch b.RunLevel {
	case "":
		b.RunLevel = "highest"
	case "highest", "limited":
	default:
		return fmt.Errorf("become: run_level %q is not highest or limited", b.RunLevel)
	}
	if b.TaskName != "" && !taskName.MatchString(b.TaskName) {
		return errors.New("become: task_name has characters that are not allowed")
	}
	return nil
}

var (
	becomePoll    = 2 * time.Second
	becomeCleanup = 60 * time.Second
)

const (
	// The marker lines the helper scripts print.
	mkOut, mkErr, mkExit, mkState = "IMAS-OUT:", "IMAS-ERR:", "IMAS-EXIT:", "IMAS-STATE:"
)

// runBecome runs the command as the become user and returns its output and
// exit code. The task and the run directory are removed on every path.
func (r *winrmRun) runBecome(ctx context.Context, b *becomeWin, command string) (stdout, stderr string, code int, err error) {
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	id := hex.EncodeToString(rnd[:])
	task := b.TaskName
	if task == "" {
		task = "imas-" + id
	}
	dir := `$env:ProgramData\imas-appdeploy-` + id

	// Cleanup uses a context that outlives cancel and the deadline.
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), becomeCleanup)
		defer cancel()
		_, _, ccode, cerr := r.exec(cctx, psLine(cleanupScript(task, dir)), "")
		if (cerr != nil || ccode != 0) && err == nil {
			err = errors.New("the task or its directory could not be removed")
		}
	}()

	// The password and the command go to the script on stdin: they are on no
	// command line. The script text itself holds neither.
	stdin := b.Password + "\r\n" + base64.StdEncoding.EncodeToString(psScript(command)) + "\r\n"
	_, serr, scode, err := r.exec(ctx, psLine(registerScript(task, dir, b.User, b.RunLevel)), stdin)
	if err != nil {
		return "", "", -1, err
	}
	if scode != 0 {
		return "", "", -1, fmt.Errorf("become: the task could not be started: %s", tail(cleanCLIXML(serr), 300))
	}

	timeout := b.Timeout.or(30 * time.Minute)
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	tick := time.NewTicker(becomePoll)
	defer tick.Stop()
	failedPolls := 0
	for {
		select {
		case <-ctx.Done():
			return "", "", -1, ctx.Err()
		case <-deadline.C:
			return "", "", -1, fmt.Errorf("become: the command did not end within %s", timeout)
		case <-tick.C:
		}
		o, _, pcode, perr := r.exec(ctx, psLine(pollScript(task, dir)), "")
		if perr != nil {
			return "", "", -1, perr
		}
		if pcode != 0 {
			return "", "", -1, errors.New("become: the task state cannot be read")
		}
		state := marker(o, mkState)
		if state == "" {
			continue
		}
		if state == "done" {
			break
		}
		// A task that has just started can look finished for a moment.
		if strings.HasPrefix(state, "failed") {
			if failedPolls++; failedPolls >= 2 {
				return "", "", -1, fmt.Errorf("become: the task did not run (%s); check the user, the password and the right to log on as a batch job", state)
			}
		} else {
			failedPolls = 0
		}
	}

	o, serr, scode, err := r.exec(ctx, psLine(collectScript(dir)), "")
	if err != nil {
		return "", "", -1, err
	}
	if scode != 0 {
		return "", "", -1, fmt.Errorf("become: the output cannot be read: %s", tail(cleanCLIXML(serr), 300))
	}
	stdout, stderr = decode64(marker(o, mkOut)), decode64(marker(o, mkErr))
	code, perr := strconv.Atoi(marker(o, mkExit))
	if perr != nil {
		return stdout, stderr, -1, errors.New("become: the exit code cannot be read")
	}
	return stdout, stderr, code, nil
}

func marker(text, prefix string) string {
	for _, l := range strings.Split(text, "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, prefix) {
			return strings.TrimPrefix(l, prefix)
		}
	}
	return ""
}

func decode64(s string) string {
	b, _ := base64.StdEncoding.DecodeString(s)
	return string(b)
}

// registerScript creates the run directory (readable by the become user and
// Administrators only), writes the wrapper and the command, registers the task
// with the password read from stdin, and starts it.
func registerScript(task, dir, user, runLevel string) string {
	return `$ErrorActionPreference = 'Stop'
$pw = [Console]::In.ReadLine()
$cmd = [Convert]::FromBase64String([Console]::In.ReadLine())
$dir = "` + dir + `"
New-Item -ItemType Directory -Path $dir | Out-Null
& icacls.exe $dir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' ('` + strings.ReplaceAll(user, "'", "''") + `' + ':(OI)(CI)F') | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'cannot set the directory rights' }
[IO.File]::WriteAllBytes("$dir\cmd.ps1", $cmd)
$wrapper = "@echo off` + "`r`n" + `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ""$dir\cmd.ps1"" 1>""$dir\stdout"" 2>""$dir\stderr""` + "`r`n" + `>""$dir\exit.tmp"" echo %ERRORLEVEL%` + "`r`n" + `move /y ""$dir\exit.tmp"" ""$dir\exit"" >nul` + "`r`n" + `"
[IO.File]::WriteAllText("$dir\run.cmd", $wrapper, [Text.Encoding]::ASCII)
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument ('/c "' + "$dir\run.cmd" + '"')
Register-ScheduledTask -TaskName ` + psQuote(task) + ` -Action $action -User ` + psQuote(user) + ` -Password $pw -RunLevel ` + psTitle(runLevel) + ` -Force | Out-Null
$pw = $null
Start-ScheduledTask -TaskName ` + psQuote(task) + `
`
}

func psTitle(runLevel string) string {
	if runLevel == "limited" {
		return "Limited"
	}
	return "Highest"
}

// pollScript prints "IMAS-STATE:done" when the wrapper has written the exit
// code, "IMAS-STATE:running", or "IMAS-STATE:failed ..." when the task ended
// without one.
func pollScript(task, dir string) string {
	return `$ErrorActionPreference = 'Stop'
$dir = "` + dir + `"
if (Test-Path -LiteralPath "$dir\exit") { "` + mkState + `done"; exit 0 }
$t = Get-ScheduledTask -TaskName ` + psQuote(task) + `
if ($t.State -eq 'Running' -or $t.State -eq 'Queued') { "` + mkState + `running"; exit 0 }
Start-Sleep -Milliseconds 500
if (Test-Path -LiteralPath "$dir\exit") { "` + mkState + `done"; exit 0 }
$i = Get-ScheduledTaskInfo -TaskName ` + psQuote(task) + `
"` + mkState + `failed, last result " + $i.LastTaskResult
`
}

// collectScript prints the three streams as base64 (cut at 1 MiB) and the code.
func collectScript(dir string) string {
	return `$ErrorActionPreference = 'Stop'
$dir = "` + dir + `"
function Read-Cap($p) {
  if (-not (Test-Path -LiteralPath $p)) { return '' }
  $f = [IO.File]::Open($p, 'Open', 'Read', 'ReadWrite')
  try {
    $n = [Math]::Min($f.Length, ` + strconv.Itoa(maxOutput) + `)
    $b = New-Object byte[] $n
    $r = 0
    while ($r -lt $n) { $k = $f.Read($b, $r, $n - $r); if ($k -le 0) { break }; $r += $k }
    [Convert]::ToBase64String($b, 0, $r)
  } finally { $f.Close() }
}
"` + mkOut + `" + (Read-Cap "$dir\stdout")
"` + mkErr + `" + (Read-Cap "$dir\stderr")
$e = Get-Content -LiteralPath "$dir\exit" -Raw
if ($null -eq $e) { throw 'the exit code file is empty' }
"` + mkExit + `" + $e.Trim()
`
}

// cleanupScript stops and removes the task, then the directory. It must not
// fail for a part that does not exist.
func cleanupScript(task, dir string) string {
	return `$ErrorActionPreference = 'SilentlyContinue'
Stop-ScheduledTask -TaskName ` + psQuote(task) + `
Unregister-ScheduledTask -TaskName ` + psQuote(task) + ` -Confirm:$false
$dir = "` + dir + `"
if (Test-Path -LiteralPath $dir) {
  Remove-Item -LiteralPath $dir -Recurse -Force
  if (Test-Path -LiteralPath $dir) { Start-Sleep -Seconds 2; Remove-Item -LiteralPath $dir -Recurse -Force }
}
if ((Test-Path -LiteralPath $dir) -or (Get-ScheduledTask -TaskName ` + psQuote(task) + `)) { exit 1 }
exit 0
`
}
