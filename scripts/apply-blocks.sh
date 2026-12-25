#!/bin/sh
# Makes this machine's firewall drop the sources ARTEXXETRA has blocked. Run it
# as root, every few seconds. It needs curl and nftables.
#
#   apply-blocks.sh URL [curl options]
#
# Only lines that are an address and a number of seconds are used, so the service
# cannot make the firewall do anything else. Each entry expires by itself, so
# blocks still end if the service cannot be reached.
set -eu
[ $# -ge 1 ] || { echo "usage: apply-blocks.sh URL [curl options]" >&2; exit 2; }
url=$1
shift
list=$(curl -sS --fail --max-time 10 "$@" "$url")
v4=$(printf '%s\n' "$list" | sed -nE 's/^([0-9]{1,3}(\.[0-9]{1,3}){3}) ([0-9]{1,7})$/\1 timeout \3s,/p')
v6=$(printf '%s\n' "$list" | sed -nE 's#^([0-9a-f:]+/64) ([0-9]{1,7})$#\1 timeout \2s,#p')

# The whole file is applied at once, or not at all.
{
	cat <<'EOF'
add table inet artexxetra
add set inet artexxetra blocked4 { type ipv4_addr; flags timeout; }
add set inet artexxetra blocked6 { type ipv6_addr; flags interval, timeout; }
add chain inet artexxetra drop_blocked { type filter hook prerouting priority -150; policy accept; }
flush chain inet artexxetra drop_blocked
add rule inet artexxetra drop_blocked ip saddr @blocked4 drop
add rule inet artexxetra drop_blocked ip6 saddr @blocked6 drop
flush set inet artexxetra blocked4
flush set inet artexxetra blocked6
EOF
	if [ -n "$v4" ]; then printf 'add element inet artexxetra blocked4 { %s }\n' "$v4"; fi
	if [ -n "$v6" ]; then printf 'add element inet artexxetra blocked6 { %s }\n' "$v6"; fi
} | ${NFT:-nft} -f -
