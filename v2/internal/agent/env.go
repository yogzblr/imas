package agent

import "sort"

// ChildEnv is the whole environment of an executor child, and so of every
// process a job starts: a short list of system variables, a PATH of system
// directories and the job directory for temporary files. Nothing of the
// agent's own environment (tokens, proxy settings, credentials, the service
// manager's variables) passes through. A job's own `env` is added on top by
// the action.
func ChildEnv(dir string, sw *userSwitch) []string {
	env := map[string]string{}
	home := dir
	if sw != nil && sw.home != "" {
		home = sw.home
	}
	baseEnv(env, dir, home, sw)
	if dir != "" {
		env["TMPDIR"], env["TMP"], env["TEMP"] = dir, dir, dir
	}
	out := make([]string, 0, len(env))
	for k, v := range env {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out
}
