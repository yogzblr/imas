//go:build !windows

package agent

func baseEnv(env map[string]string, dir, home string, sw *userSwitch) {
	env["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	env["LANG"] = "C.UTF-8"
	if home != "" {
		env["HOME"] = home
	}
	if sw != nil {
		env["USER"], env["LOGNAME"] = sw.name, sw.name
	}
}
