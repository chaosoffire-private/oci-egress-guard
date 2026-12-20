#!/usr/bin/env bash
# Monthly egress guard. Runs inside a privileged, host-network container.
# Fail-open: on SIGTERM (or systemctl stop) the guard table is removed.
#
# Accounting: table inet egress_accounting chain internet_egress (defined in
# /etc/nftables/conf.d/accounting-chains.nft, loaded via /etc/nftables/main.nft)
# counts only internet-bound egress; intra-VCN 10.0.0.0/16 and link-local /
# OCI services 169.254.0.0/16 are excluded. The nft counter is an odometer
# since boot / table creation; the monthly total is persisted in
# $STATE_DIR/counter across reboots and restarts.
set -euo pipefail

LIMIT="${LIMIT:-9200000000000}"
WEBHOOK="${WEBHOOK:-}"
INTERVAL="${INTERVAL:-30}"
TABLE="egress_guard"
ACCT_TABLE="egress_accounting"
INTERNET_CHAIN="internet_egress"
STATE_DIR="${STATE_DIR:-/var/lib/egress-guard}"

mkdir -p "$STATE_DIR"
log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*"; }

iface() {
	ip route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}'
}

# Fallback if /etc/nftables/main.nft was not loaded (e.g. nftables reloaded
# with a different config). Must match /etc/nftables/oci/egress-account.nft.
ensure_account() {
  local ifc="$1"
  [ -n "$ifc" ] || return 0
  nft list chain inet "$ACCT_TABLE" "$INTERNET_CHAIN" >/dev/null 2>&1 && return 0
  nft list table inet "$ACCT_TABLE" >/dev/null 2>&1 || nft add table inet "$ACCT_TABLE"
  nft "add chain inet $ACCT_TABLE $INTERNET_CHAIN { }"
  nft add rule inet "$ACCT_TABLE" "$INTERNET_CHAIN" oifname "$ifc" \
    ip daddr != 10.0.0.0/16 ip daddr != 169.254.0.0/16 counter
  nft list chain inet "$ACCT_TABLE" postrouting >/dev/null 2>&1 || \
    nft "add chain inet $ACCT_TABLE postrouting { type filter hook postrouting priority 0; policy accept; }"
  nft add rule inet "$ACCT_TABLE" postrouting jump "$INTERNET_CHAIN"
}

# Cumulative internet-bound egress bytes (odometer since boot / table creation).
internet_tx() {
	ensure_account "$1"
	nft -j list chain inet "$ACCT_TABLE" "$INTERNET_CHAIN" 2>/dev/null |
		jq -r '[.. | objects | select(has("counter")) | .counter.bytes] | first // 0'
}

# Monthly total: saved total + delta of the odometer. If the odometer went
# backwards (reboot or nftables reload), treat it as reset and add cur.
monthly_tx() {
	local ifc="$1" m cur cf sm sl st tx
	m=$(date +%Y-%m)
	cf="$STATE_DIR/counter"
	cur=$(internet_tx "$ifc" 2>/dev/null || echo 0)
	sm=""
	sl=0
	st=0
	[ -f "$cf" ] && read -r sm sl st <"$cf" || true
	if [ "$sm" != "$m" ] || [ -z "${st:-}" ]; then
		tx=0
	elif [ "$cur" -ge "${sl:-0}" ]; then
		tx=$((st + cur - sl))
	else
		tx=$((st + cur))
	fi
	printf '%s %s %s\n' "$m" "$cur" "$tx" >"$cf"
	echo "$tx"
}

apply_rules() {
	nft list table inet "$TABLE" >/dev/null 2>&1 && return 0
	nft add table inet "$TABLE"
	nft 'add chain inet egress_guard input { type filter hook input priority -10; policy accept; }'
	nft 'add chain inet egress_guard output { type filter hook output priority -10; policy accept; }'
	nft 'add chain inet egress_guard forward { type filter hook forward priority -10; policy accept; }'
	nft add rule inet "$TABLE" input iif lo accept
	nft add rule inet "$TABLE" input ip daddr 169.254.169.254 accept
	nft add rule inet "$TABLE" input tcp dport 22 accept
	nft add rule inet "$TABLE" input meta l4proto tcp reject with tcp reset
	nft add rule inet "$TABLE" input meta l4proto udp drop
	nft add rule inet "$TABLE" output oif lo accept
	nft add rule inet "$TABLE" output tcp sport 22 accept
	nft add rule inet "$TABLE" output meta l4proto tcp reject with tcp reset
	nft add rule inet "$TABLE" output meta l4proto udp drop
	nft add rule inet "$TABLE" forward ip daddr 169.254.169.254 accept
	nft add rule inet "$TABLE" forward tcp dport 22 accept
	nft add rule inet "$TABLE" forward tcp sport 22 accept
	nft add rule inet "$TABLE" forward meta l4proto tcp reject with tcp reset
	nft add rule inet "$TABLE" forward meta l4proto udp drop
}

clear_rules() { nft delete table inet "$TABLE" 2>/dev/null || true; }

notify() {
	[ -n "$WEBHOOK" ] || return 0
	local payload
	payload=$(jq -n --arg t "$1" --arg d "$2" --argjson c "$3" \
		'{username:"egress-guard",embeds:[{title:$t,description:$d,color:$c,timestamp:(now|todate)}]}')
	curl -sS -m 10 -o /dev/null -H 'Content-Type: application/json' -d "$payload" "$WEBHOOK" || true
}

cleanup() {
	# Persist the latest odometer value before leaving (closes the reboot gap).
	local ifc
	ifc=$(iface)
	if [ -n "${ifc:-}" ]; then
		monthly_tx "$ifc" >/dev/null 2>&1 || true
	fi
	log "SIGTERM: fail-open"
	clear_rules
	exit 0
}
trap cleanup TERM INT

log "start limit=$LIMIT interval=$INTERVAL"
prev=""
while :; do
	ifc=$(iface)
	if [ -z "${ifc:-}" ]; then
		log "no default route; skip"
		sleep "$INTERVAL"
		continue
	fi
	tx=$(monthly_tx "$ifc")
	month=$(date +%Y-%m)
	if [ "$tx" -ge "$LIMIT" ]; then
		state="$month:blocked"
		if [ "$state" != "$prev" ]; then
			notify "流量守衛啟動" "$(hostname) 本月已用 $(awk -v t="$tx" 'BEGIN{printf "%.2f TB", t/1e12}')，超過限額。
除 SSH 外：TCP 一律 RST、UDP 一律 DROP。" 15158332
		fi
		apply_rules
		log "blocked tx=$tx limit=$LIMIT"
	else
		clear_rules
		state="$month:ok"
		if [ -n "$prev" ] && [ "$state" != "$prev" ] && [ "${prev%%:*}" = "$month" ]; then
			notify "流量守衛解除" "$(hostname) 本月用量 $(awk -v t="$tx" 'BEGIN{printf "%.2f TB", t/1e12}')，回到限額內。" 3066993
		fi
		log "ok tx=$tx limit=$LIMIT"
	fi
	prev="$state"
	echo "$state" >"$STATE_DIR/state"
	sleep "$INTERVAL"
done
