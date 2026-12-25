#!/bin/sh
# Cuts this machine off, or locks its accounts, when ARTEXXETRA says so. Run it
# as root, every few seconds. It needs curl, nftables and usermod.
#
#   KEEP="address..." apply-containment.sh URL [curl options]
#
# KEEP lists the addresses or networks an isolated machine may still reach. It
# must include the ARTEXXETRA server, or the machine could never be released.
# Only lines of the two expected forms are used, so the service cannot make this
# do anything else.
set -eu
[ $# -ge 1 ] || { echo "usage: KEEP=\"address...\" apply-containment.sh URL [curl options]" >&2; exit 2; }
url=$1
shift
list=$(curl -sS --fail --max-time 10 "$@" "$url")
state=${STATE:-/var/lib/artexxetra-contain}
shadow=${SHADOW:-/etc/shadow}
passwd=${PASSWD:-/etc/passwd}
mkdir -p "$state"

seconds=$(printf '%s\n' "$list" | sed -nE 's/^isolate ([0-9]{1,6})$/\1/p' | head -n 1)
keep4="" keep6=""
for k in ${KEEP:-}; do
	case $k in
	*[!0-9a-fA-F.:/]*) echo "KEEP: $k is not an address or network" >&2; exit 2 ;;
	*:*) keep6="$keep6$k, " ;;
	*) keep4="$keep4$k, " ;;
	esac
done

if [ -n "$seconds" ] && [ -z "$keep4$keep6" ]; then
	echo "Not isolating: set KEEP to the ARTEXXETRA server's address." >&2
	exit 1
fi
# The set holds both address families while isolated, and empties by itself. The
# whole file is applied at once, or not at all.
{
	cat <<'RULES'
add table inet artexxetra_isolate
delete table inet artexxetra_isolate
RULES
	if [ -n "$seconds" ]; then
		cat <<RULES
table inet artexxetra_isolate {
	set on { type nf_proto; flags timeout; elements = { ipv4 timeout ${seconds}s, ipv6 timeout ${seconds}s }; }
	set keep4 { type ipv4_addr; flags interval; auto-merge; }
	set keep6 { type ipv6_addr; flags interval; auto-merge; }
	chain in {
		type filter hook input priority -200; policy accept;
		iif "lo" accept
		ip saddr @keep4 accept
		ip6 saddr @keep6 accept
		icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept
		udp sport 67 udp dport 68 accept
		meta nfproto @on drop
	}
	chain out {
		type filter hook output priority -200; policy accept;
		oif "lo" accept
		ip daddr @keep4 accept
		ip6 daddr @keep6 accept
		icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept
		udp sport 68 udp dport 67 accept
		meta nfproto @on drop
	}
	chain through {
		type filter hook forward priority -200; policy accept;
		meta nfproto @on drop
	}
}
RULES
		if [ -n "$keep4" ]; then printf 'add element inet artexxetra_isolate keep4 { %s }\n' "$keep4"; fi
		if [ -n "$keep6" ]; then printf 'add element inet artexxetra_isolate keep6 { %s }\n' "$keep6"; fi
	fi
} | ${NFT:-nft} -f -

# Accounts. What each was before is kept, so that unlocking puts it back. A name
# starts with a letter, digit or underscore, so it is never a path or an option.
locked=$(printf '%s\n' "$list" | sed -nE 's/^lock ([A-Za-z0-9_][A-Za-z0-9_.@+-]{0,62}) [0-9]{1,6}$/\1/p')
for name in $locked; do
	[ -e "$state/$name" ] && continue
	uid=$(awk -F: -v n="$name" '$1 == n { print $3 }' "$passwd")
	# Not one of this machine's accounts, or the one that must never be locked.
	[ -n "$uid" ] && [ "$uid" != 0 ] || continue
	awk -F: -v n="$name" '$1 == n { print $8 }' "$shadow" >"$state/$name"
	${USERMOD:-usermod} -e 1970-01-02 "$name" || rm -f "${state:?}/${name:?}"
done
for file in "$state"/*; do
	[ -e "$file" ] || continue
	name=${file##*/}
	printf '%s\n' "$locked" | grep -qxF -- "$name" && continue
	days=$(cat "$file")
	if [ -n "$days" ]; then before=$(date -u -d "@$((days * 86400))" +%Y-%m-%d); else before=""; fi
	${USERMOD:-usermod} -e "$before" "$name" && rm -f "${state:?}/${name:?}"
done
