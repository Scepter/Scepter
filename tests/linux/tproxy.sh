#!/usr/bin/env bash
# tproxy 入站的端到端测试（docs/design/tproxy.md 第 5 节）。要 root、iproute2、nftables、python3（3.9 起）。
#
#   cargo build && sudo tests/linux/tproxy.sh [target/debug/scepter]
#
# 三个网络命名空间（名字带这次运行的后缀，可以并行跑），网关里跑 Scepter（auto-rules）：
#
#   client  c0 192.168.50.2   2001:db8:50::2
#       |
#   gw      g0 192.168.50.1   2001:db8:50::1      Scepter
#           g1 198.51.100.1   2001:db8:100::1
#       |
#   remote  r0 198.51.100.2   2001:db8:100::2      TCP 8080/7777、UDP 9090 回对端地址
#              198.51.100.53                       DNS：remote.test → 198.51.100.2
#
# 被接管的连接由网关上的 Scepter 连出去，远端看到的对端是网关的地址；直接转发的是客户端自己的地址。
# 8.8.8.8、2001:4860:4860::8888 只用来测 DNS 劫持：网关上它们的路由指向远端，那里没有这些地址，
# 回答只可能来自 Scepter。
set -euo pipefail

BIN=$(realpath "${1:-target/debug/scepter}")
HERE=$(cd "$(dirname "$0")" && pwd)
PEER=(python3 "$HERE/tproxy_peer.py")
WORK=$(mktemp -d)
ID=${WORK##*.}
CLIENT=sc-c-$ID
GW=sc-g-$ID
REMOTE=sc-r-$ID
C=(ip netns exec "$CLIENT")
G=(ip netns exec "$GW")
R=(ip netns exec "$REMOTE")
PID=
PEER_PID=
CREATED=()
RUN=0
LOG=

cleanup() {
    [ -n "$PID" ] && kill -9 "$PID" 2>/dev/null || true
    [ -n "$PEER_PID" ] && kill -9 "$PEER_PID" 2>/dev/null || true
    for ns in "${CREATED[@]}"; do
        ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null || true
        ip netns del "$ns" 2>/dev/null || true
    done
    rm -rf "$WORK"
}
trap cleanup EXIT

PASS=0
fail() {
    echo "  FAIL  $1"
    if [ -n "$LOG" ]; then
        echo "---- Scepter 日志 ----"
        cat "$LOG"
    fi
    exit 1
}
check() {
    local name=$1
    shift
    local out
    if out=$("$@" 2>&1); then
        echo "  ok    $name"
        PASS=$((PASS + 1))
    else
        fail "$name: $out"
    fi
}

setup() {
    for ns in "$CLIENT" "$GW" "$REMOTE"; do
        ip netns add "$ns"
        CREATED+=("$ns")
        ip -n "$ns" link set lo up
    done
    ip link add c0 netns "$CLIENT" type veth peer name g0 netns "$GW"
    ip link add g1 netns "$GW" type veth peer name r0 netns "$REMOTE"

    ip -n "$CLIENT" addr add 192.168.50.2/24 dev c0
    ip -n "$CLIENT" addr add 2001:db8:50::2/64 dev c0 nodad
    ip -n "$GW" addr add 192.168.50.1/24 dev g0
    ip -n "$GW" addr add 2001:db8:50::1/64 dev g0 nodad
    ip -n "$GW" addr add 198.51.100.1/24 dev g1
    ip -n "$GW" addr add 2001:db8:100::1/64 dev g1 nodad
    ip -n "$REMOTE" addr add 198.51.100.2/24 dev r0
    ip -n "$REMOTE" addr add 198.51.100.53/32 dev r0
    ip -n "$REMOTE" addr add 2001:db8:100::2/64 dev r0 nodad
    ip -n "$CLIENT" link set c0 up
    ip -n "$GW" link set g0 up
    ip -n "$GW" link set g1 up
    ip -n "$REMOTE" link set r0 up

    ip -n "$CLIENT" route add default via 192.168.50.1
    ip -n "$CLIENT" -6 route add default via 2001:db8:50::1
    ip -n "$GW" route add default via 198.51.100.2
    ip -n "$GW" -6 route add default via 2001:db8:100::2
    ip -n "$REMOTE" route add 192.168.50.0/24 via 198.51.100.1
    ip -n "$REMOTE" -6 route add 2001:db8:50::/64 via 2001:db8:100::1
    "${G[@]}" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1

    "${R[@]}" "${PEER[@]}" serve &
    PEER_PID=$!
    for _ in $(seq 50); do
        if "${R[@]}" ss -Hlnt 'sport = :8080' | grep -q . && "${R[@]}" ss -Hlnu 'sport = :53' | grep -q .; then
            return
        fi
        sleep 0.1
    done
    fail "远端的服务没起来"
}

# 写配置。$1 是 listen。
write_config() {
    cat >"$WORK/config.yaml" <<EOF
dns:
  servers:
    - { tag: up, address: 'udp://198.51.100.53' }
    - { tag: fake, type: fake-ip, inet4-range: 198.18.0.0/15 }
  rules:
    - { match: { purpose: client, qtype: [A, AAAA, HTTPS, SVCB] }, server: fake }
  final: up
inbounds:
  - { tag: tp, type: tproxy, listen: '$1', auto-rules: true, interfaces: [g0] }
outbounds:
  - { tag: direct, type: direct }
route:
  rules:
    - { match: { port: 53 }, action: { type: hijack-dns } }
    - { match: { port: 7777 }, action: { type: reject } }
  final: direct
EOF
}

# 启动，等日志里出现"已启动"（入站都监听好、规则都加好）。每次启动一份日志：
# 被强杀后旧的规则还在，不能拿"表在不在"判断。
start() {
    RUN=$((RUN + 1))
    LOG=$WORK/scepter-$RUN.log
    "${G[@]}" env RUST_LOG=scepter=debug "$BIN" "$WORK/config.yaml" >"$LOG" 2>&1 &
    PID=$!
    for _ in $(seq 100); do
        kill -0 "$PID" 2>/dev/null || fail "Scepter 退出了"
        grep -q "已启动" "$LOG" && return
        sleep 0.1
    done
    fail "Scepter 没起来"
}

stop() {
    kill -TERM "$PID"
    local status=0
    wait "$PID" || status=$?
    PID=
    [ "$status" -eq 0 ] || fail "Scepter 退出码 $status"
}

no_rules_left() {
    local tables rules routes4 routes6
    tables=$("${G[@]}" nft list tables) || return 1
    rules=$("${G[@]}" ip -4 rule show && "${G[@]}" ip -6 rule show) || return 1
    routes4=$("${G[@]}" ip -4 route show table all) || return 1
    routes6=$("${G[@]}" ip -6 route show table all) || return 1
    ! grep -q scepter_tproxy <<<"$tables" &&
        ! grep -q 0x2023 <<<"$rules" &&
        ! grep -q "table 2023" <<<"$routes4$routes6"
}

has_v6_rule() {
    local rules
    rules=$("${G[@]}" ip -6 rule show) || return 1
    grep -q 0x2023 <<<"$rules"
}

no_v6_rule() {
    local rules
    rules=$("${G[@]}" ip -6 rule show) || return 1
    ! grep -q 0x2023 <<<"$rules"
}

route_is_local() {
    "${G[@]}" ip route get "$1" mark 0x2023 | grep -q "^local"
}

# divert 链里 drop 的包数
dropped() {
    "${G[@]}" nft list chain inet scepter_tproxy divert | grep -o 'packets [0-9]*' | awk '{print $2}'
}

# 双栈接管
proxied() {
    check "策略路由：带接管标记的 IPv4 包当成发往本机" route_is_local 198.51.100.2
    check "策略路由：IPv6" route_is_local 2001:db8:100::2

    echo "转发流量（客户端 → 网关 → 远端）"
    check "TCP IPv4 被接管" "${C[@]}" "${PEER[@]}" tcp 198.51.100.2 8080 198.51.100.1
    check "TCP IPv6 被接管" "${C[@]}" "${PEER[@]}" tcp 2001:db8:100::2 8080 2001:db8:100::1
    check "规则拒绝：RST（远端其实在听 7777）" "${C[@]}" "${PEER[@]}" tcp-reset 198.51.100.2 7777
    check "规则拒绝 IPv6" "${C[@]}" "${PEER[@]}" tcp-reset 2001:db8:100::2 7777
    check "UDP IPv4：回包源地址是原目标" "${C[@]}" "${PEER[@]}" udp 198.51.100.2 9090 198.51.100.1
    check "UDP IPv6：回包源地址是原目标" "${C[@]}" "${PEER[@]}" udp 2001:db8:100::2 9090 2001:db8:100::1
    check "DNS 劫持（IPv6 的服务器）" "${C[@]}" "${PEER[@]}" dns 2001:4860:4860::8888 remote.test
    local fake
    fake=$("${C[@]}" "${PEER[@]}" dns 8.8.8.8 remote.test 2>&1) || fail "DNS 劫持: $fake"
    check "DNS 劫持：拿到假 IP（$fake）" bash -c "[[ $fake == 198.1[89].* ]]"
    check "连假 IP：反查域名后直连" "${C[@]}" "${PEER[@]}" tcp "$fake" 8080 198.51.100.1
    check "直接连监听端口：不转发、直接关闭" "${C[@]}" "${PEER[@]}" tcp-closed 192.168.50.1 7893

    echo "本机流量（网关自己连远端）"
    check "TCP 被接管（7777 被规则拒绝）" "${G[@]}" "${PEER[@]}" tcp-reset 198.51.100.2 7777
    check "TCP IPv6 被接管" "${G[@]}" "${PEER[@]}" tcp-reset 2001:db8:100::2 7777
    check "TCP 正常连接" "${G[@]}" "${PEER[@]}" tcp 198.51.100.2 8080 198.51.100.1
    check "UDP 被接管（DNS 劫持，回包源地址对）" "${G[@]}" "${PEER[@]}" dns 8.8.8.8 remote.test
    check "UDP IPv6 被接管" "${G[@]}" "${PEER[@]}" dns 2001:4860:4860::8888 remote.test
    check "UDP 正常收发" "${G[@]}" "${PEER[@]}" udp 198.51.100.2 9090 198.51.100.1
}

setup
echo "开始之前：网关直接转发"
check "TCP IPv4" "${C[@]}" "${PEER[@]}" tcp 198.51.100.2 8080 192.168.50.2
check "TCP IPv6" "${C[@]}" "${PEER[@]}" tcp 2001:db8:100::2 8080 2001:db8:50::2
check "UDP" "${C[@]}" "${PEER[@]}" udp 198.51.100.2 9090 192.168.50.2

write_config '[::]:7893'
start
proxied

echo "正常退出：规则都撤掉，流量恢复直接转发"
stop
check "nftables 表、策略路由、路由都删了" no_rules_left
check "7777 不再被拒绝，直接转发" "${C[@]}" "${PEER[@]}" tcp 198.51.100.2 7777 192.168.50.2

echo "被强杀：规则留着、该接管的流量丢掉（不漏出去）；再启动时就地换掉"
start
kill -9 "$PID"
wait "$PID" 2>/dev/null || true
PID=
check "规则还在" "${G[@]}" nft list table inet scepter_tproxy
before=$(dropped)
check "远端的服务还在" "${R[@]}" "${PEER[@]}" tcp 198.51.100.2 8080 198.51.100.2
check "转发流量被丢掉（超时，不是直接转发）" "${C[@]}" "${PEER[@]}" tcp-timeout 198.51.100.2 8080
after=$(dropped)
check "drop 计数增加了（$before → $after）" test "$after" -gt "$before"
start
proxied
stop
check "再次退出后规则都撤掉" no_rules_left

echo "双栈被强杀后改成只接管 IPv4（listen: 0.0.0.0）：IPv6 的那份删掉"
start
kill -9 "$PID"
wait "$PID" 2>/dev/null || true
PID=
check "IPv6 的策略路由还留着" has_v6_rule
write_config '0.0.0.0:7893'
start
check "TCP IPv4 被接管" "${C[@]}" "${PEER[@]}" tcp 198.51.100.2 8080 198.51.100.1
check "TCP IPv6 直接转发" "${C[@]}" "${PEER[@]}" tcp 2001:db8:100::2 8080 2001:db8:50::2
check "本机 IPv6 不接管（7777 连得上）" "${G[@]}" "${PEER[@]}" tcp 2001:db8:100::2 7777 2001:db8:100::1
check "没有 IPv6 的策略路由" no_v6_rule
stop
check "退出后规则都撤掉" no_rules_left

echo "全部通过（$PASS 项）"
