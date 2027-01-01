package agent

import "os"

// baseEnv copies only the system-wide variables Windows programs need to start.
// They describe the machine, not the agent's account or secrets.
func baseEnv(env map[string]string, dir, home string, sw *userSwitch) {
	if sw != nil {
		env["USERNAME"] = sw.name
	}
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
	// PowerShell's cache of which module holds which command. Without this it
	// looks under LOCALAPPDATA, which is the job's own empty directory, and
	// rebuilds the cache in every job: over 20 s on a host with many modules,
	// and a short job exits before the cache is saved. Point it where
	// PowerShell keeps it for this account outside the agent.
	if v := os.Getenv("PSModuleAnalysisCachePath"); v != "" {
		env["PSModuleAnalysisCachePath"] = v
	} else if v := os.Getenv("LOCALAPPDATA"); v != "" {
		env["PSModuleAnalysisCachePath"] = v + `\Microsoft\Windows\PowerShell\ModuleAnalysisCache`
	}
	if home != "" {
		env["USERPROFILE"], env["APPDATA"], env["LOCALAPPDATA"] = home, home, home
	}
}
