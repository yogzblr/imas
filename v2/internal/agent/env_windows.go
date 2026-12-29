package agent

import "os"

// baseEnv copies only the system-wide variables Windows programs need to start.
// They describe the machine, not the agent's account or secrets.
func baseEnv(env map[string]string, dir, home string, _ *userSwitch) {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	env["SystemRoot"], env["windir"] = root, root
	env["PATH"] = root + `\System32;` + root + `;` + root + `\System32\Wbem;` + root + `\System32\WindowsPowerShell\v1.0`
	env["ComSpec"] = root + `\System32\cmd.exe`
	env["PATHEXT"] = ".COM;.EXE;.BAT;.CMD"
	for _, k := range []string{"SystemDrive", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData",
		"ALLUSERSPROFILE", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS", "OS"} {
		if v := os.Getenv(k); v != "" {
			env[k] = v
		}
	}
	if home != "" {
		env["USERPROFILE"], env["APPDATA"], env["LOCALAPPDATA"] = home, home, home
	}
}
