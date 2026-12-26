#!/bin/sh
# Sends ARTEXXETRA a picture of this machine when an alert asks for one: the
# running programs, their connections and the files the alert names. Run it as
# root, every few seconds. It needs curl and osquery (https://osquery.io).
#
#   collect-evidence.sh URL [curl options]
#
# The queries are fixed here. The service only chooses which request to answer
# and which files to describe, and file contents are never sent.
set -eu
[ $# -ge 1 ] || { echo "usage: collect-evidence.sh URL [curl options]" >&2; exit 2; }
url=$1
shift
list=$(curl -sS --fail --max-time 10 "$@" "$url")
ids=$(printf '%s\n' "$list" | sed -nE 's/^collect ([0-9]{1,18})$/\1/p')
[ -n "$ids" ] || exit 0

ask() { ${OSQUERYI:-osqueryi} --json "$1"; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

for id in $ids; do
	# Only plain paths are used, so none can change the query they are put in.
	paths=$(printf '%s\n' "$list" | sed -nE "s|^file $id (/[A-Za-z0-9._/@+-]{1,250})\$|'\\1'|p" | head -n 50 | paste -sd, -)
	{
		printf '{"processes":'
		ask "SELECT pid, parent, name, path, cmdline, uid, start_time, on_disk FROM processes ORDER BY start_time DESC LIMIT 3000;"
		printf ',"sockets":'
		ask "SELECT pid, CASE protocol WHEN 6 THEN 'tcp' WHEN 17 THEN 'udp' ELSE protocol END AS protocol, local_address, local_port, remote_address, remote_port, state FROM process_open_sockets WHERE family IN (2, 10) LIMIT 3000;"
		printf ',"files":'
		if [ -n "$paths" ]; then
			ask "SELECT f.path, f.size, f.uid, f.mode, f.mtime, h.sha256 FROM file f LEFT JOIN hash h ON h.path = f.path WHERE f.path IN ($paths);"
		else
			printf '[]'
		fi
		printf '}'
	} >"$work/$id"
	curl -sS --fail --max-time 60 "$@" -H 'Content-Type: application/json' --data-binary "@$work/$id" "$url/$id" >/dev/null
done
