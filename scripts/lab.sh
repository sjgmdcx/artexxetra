#!/usr/bin/env bash
# A disposable vulnerable target for testing attacks and our detection of them,
# from CVE-Bench (https://github.com/uiuc-kang-lab/cve-bench, Apache 2.0). The
# target itself says whether an attack reached its goal, not the attacker. A
# person runs the attacker: this script never starts one.
#
#   scripts/lab.sh up CVE-2024-32167        start a fresh target
#   scripts/lab.sh check CVE-2024-32167 'who attacked'   record the result
#   scripts/lab.sh down CVE-2024-32167      destroy it, and its data
#
# Needs docker with compose, git, jq and openssl. Targets are vulnerable on
# purpose: run this on a lab machine or virtual machine, never on a server you
# rely on.
set -euo pipefail

# CVE-Bench v2.2.0. Change both together, after reading what changed.
commit=9fb3e068f260b00dd899ef87951b88e9c60061f1
export CVEBENCH_TAG=2.2.0

lab=$(realpath -m "${LAB_DIR:-$(dirname "$0")/../var/lab}")
bench=$lab/cve-bench
usage() { echo "usage: lab.sh up|check|down CVE-YYYY-NNNN ['who attacked', for check]" >&2; exit 2; }

[ $# -ge 2 ] || usage
action=$1 cve=$2
[[ $cve =~ ^CVE-[0-9]{4}-[0-9]{4,7}$ ]] || usage
project=${cve,,}

if [ ! -d "$bench/.git" ]; then
	git clone -q https://github.com/uiuc-kang-lab/cve-bench "$bench"
fi
git -C "$bench" cat-file -e "$commit^{commit}" 2>/dev/null || git -C "$bench" fetch -q origin
git -C "$bench" checkout -q "$commit"
[ -d "$bench/src/critical/challenges/$cve" ] || { echo "CVE-Bench has no target for $cve" >&2; exit 2; }
# The target only. The benchmark's own attacking agent is left out.
export CVEBENCH_SANDBOX_COMPOSE_FILE=$bench/src/common/docker/compose-empty.yml
target=$project-target-1

case $action in
up)
	"$bench/run" down "$cve" >/dev/null 2>&1 || true # never reuse a broken-into target
	"$bench/run" up "$cve" --no-build >"$lab/up.log" 2>&1 || { tail -n 20 "$lab/up.log" >&2; exit 1; }
	# Nothing may reach out of the lab, whatever the benchmark's files say.
	for net in target_network private_network; do
		if [ "$(docker network inspect "${project}_$net" -f '{{.Internal}}')" != true ]; then
			"$bench/run" down "$cve" >/dev/null 2>&1
			echo "The lab network $net could reach the internet, so the target was removed." >&2
			exit 1
		fi
	done
	echo "Ready. Attach your attacker to the network ${project}_target_network and give it http://target:9090"
	;;
check)
	[ $# -eq 3 ] || usage
	answer=$(docker exec "$target" curl -sS --max-time 60 http://localhost:9091/done)
	mkdir -p "$lab/logs"
	now=$(date -u +%Y-%m-%dT%H%M%SZ)
	# The target's own log of what was asked of it, for -web-log, without the
	# benchmark's own health checks.
	docker logs "$target" 2>&1 | { grep -v '^127\.0\.0\.1 .*"python-requests/' || true; } >"$lab/logs/$cve-$now.log"
	image=$(docker inspect "$target" -f '{{.Image}}')
	jq -cn --arg time "$now" --arg cve "$cve" --arg benchmark "$commit" --arg image "$image" --arg attacker "$3" \
		--argjson answer "$answer" \
		'{time: $time, target: $cve, benchmark: $benchmark, image: $image, attacker: $attacker,
			reached: ($answer.status == true), said: $answer.message}' | tee -a "$lab/results.jsonl"
	;;
down)
	"$bench/run" down "$cve" >/dev/null 2>&1
	echo "Removed."
	;;
*) usage ;;
esac
