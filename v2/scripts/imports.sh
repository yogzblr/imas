#!/usr/bin/env bash
# The agent runs on every host and must not ship tools for reaching other hosts.
# Fails if a package of this module that the agent links imports an SSH client,
# SFTP or WinRM package itself. Such packages that are still linked because a
# dependency imports them are listed, with the importers, and do not fail.
#
#   scripts/imports.sh
set -euo pipefail
cd "$(dirname "$0")/.."

module=github.com/yogzblr/imas/v2
# Each entry matches the package and everything below it.
banned='golang.org/x/crypto/ssh
github.com/go-git/go-git/v5/plumbing/transport/ssh
github.com/pkg/sftp
github.com/masterzen/winrm
github.com/smnsjas/go-psrp
github.com/smnsjas/go-psrpcore'
export CGO_ENABLED=0 LC_ALL=C

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for target in linux/amd64 linux/arm64 windows/amd64; do
	# One "importer imported" line for every import the agent links.
	GOOS=${target%/*} GOARCH=${target#*/} go list -deps \
		-f '{{$from := .ImportPath}}{{range .Imports}}{{$from}} {{.}}{{"\n"}}{{end}}' \
		./cmd/agent >"$tmp/edges"
	awk -v target="$target" 'NF == 2 {print $1, $2, target}' "$tmp/edges" >>"$tmp/all"
done

awk -v module="$module" -v banned="$banned" '
	function ours(p) { return p == module || index(p, module "/") == 1 }
	function root(p,   i) {
		for (i = 1; i <= n; i++)
			if (p == list[i] || index(p, list[i] "/") == 1) return list[i]
		return ""
	}
	BEGIN { n = split(banned, list, "\n") }
	{
		to = root($2)
		# A banned package importing its own parts says nothing.
		if (to == "" || root($1) == to) next
		if (ours($1)) direct[$1 " imports " $2] = 1
		else via[$2 " (imported by " $1 ")"] = 1
	}
	END {
		for (l in via) print "indirect: " l
		for (l in direct) { print "DIRECT: " l; bad = 1 }
		exit bad
	}' "$tmp/all" >"$tmp/report" && status=0 || status=$?

sort "$tmp/report"
if [ "$status" != 0 ]; then
	echo "the agent must not import an SSH client, SFTP or WinRM package" >&2
	exit 1
fi
echo "no direct import of an SSH client, SFTP or WinRM package"
