#!/bin/bash
# Application acceptance in a disposable guest with --network none --network-stack packet.
# Dependencies: bash, python3, iproute2, nftables, ping and tcpdump. The
# tunnel cases use wireguard-tools and wireguard-go. The analyzer cases use
# dumpcap and tshark; wireshark also needs Xvfb and xdotool. No internet route.
set -euo pipefail
export LC_ALL=C
case ${1:-} in
    transit|split|full|dumpcap|tshark|wireshark) ;;
    *) echo "usage: bash packet-network.sh transit|split|full|dumpcap|tshark|wireshark" >&2; exit 2 ;;
esac
umask 077
tmp=$(mktemp -d)
router=router-$$
server=server-$$
jobs=()
spaces=()
cleanup() {
    local status=$? name
    for pid in "${jobs[@]}"; do kill "$pid" 2>/dev/null || :; done
    wait || :
    if ((status)); then
        for name in client server logs tunnel outside; do
            if [[ -f $tmp/$name ]]; then
                echo "$name:" >&2
                tail -n 4 "$tmp/$name" >&2
            fi
        done
    fi
    if [[ ${left_up:-} ]]; then wg-quick down "$tmp/wgl.conf" || :; fi
    if [[ ${right_up:-} ]]; then peer wg-quick down "$tmp/wgr.conf" || :; fi
    for ns in "${spaces[@]}"; do ip netns del "$ns"; done
    rm -rf "$tmp"
}
trap cleanup EXIT
add_space() {
    ip netns add "$1"
    spaces+=("$1")
    ip netns exec "$1" ip link set lo up
}
peer() { ip netns exec "$router" "$@"; }
svc() { ip netns exec "$server" "$@"; }
# EVENT_WAIT: bounded wait for an application or kernel-visible event.
await() {
    local deadline=$((SECONDS+5))
    until "$@"; do
        if ((SECONDS>=deadline)); then echo "Missing event: $*" >&2; return 1; fi
        sleep 0.03
    done
}
capture() {
    local name=$1; shift
    "$@" >"$tmp/$name" 2>"$tmp/$name.err" &
    jobs+=("$!")
    await grep -qs 'listening on' "$tmp/$name.err" || { cat "$tmp/$name.err" >&2; return 1; }
}
serve() {
    local ready="$tmp/http-$3"
    ip netns exec "$1" python3 -IB - "$2" "$3" "$ready" <<'PY' &
import http.server, socket, socketserver, sys
from pathlib import Path

# Bind numeric addresses without HTTPServer.server_bind's reverse DNS lookup.
class Server(socketserver.TCPServer):
    address_family = socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"packet-ok\n")

with Server((sys.argv[1], int(sys.argv[2])), Handler) as server:
    Path(sys.argv[3]).touch()
    server.serve_forever()
PY
    jobs+=("$!")
    await test -f "$ready"
}
fetch() {
    python3 -IB - "$1" "$2" <<'PY'
import http.client, sys
conn = http.client.HTTPConnection(sys.argv[1], int(sys.argv[2]), timeout=5)
conn.request("GET", "/")
response = conn.getresponse()
if response.status != 200 or response.read() != b"packet-ok\n":
    raise SystemExit("Incorrect tunnel response")
conn.close()
PY
}
add_space "$router"
ip link add lab0 type veth peer name lab1
ip link set lab1 netns "$router"
ip addr add 192.0.2.1/30 dev lab0
ip link set lab0 up
peer ip addr add 192.0.2.2/30 dev lab1
peer ip link set lab1 up

if [[ $1 == transit ]]; then
    add_space "$server"
    ip link add lab2 type veth peer name lab3
    ip link set lab2 netns "$router"
    ip link set lab3 netns "$server"
    peer ip addr add 192.0.2.5/30 dev lab2
    peer ip link set lab2 up
    svc ip addr add 192.0.2.6/30 dev lab3
    svc ip link set lab3 up
    peer sysctl -w net.ipv4.ip_forward=1
    ip route add 192.0.2.4/30 via 192.0.2.2
    svc ip route add 192.0.2.0/30 via 192.0.2.5
    timeout 4 ping -c1 192.0.2.6 | grep 'ttl=254'
    peer nft -f - <<'EOF'
table ip lab {
    chain before { type filter hook prerouting priority raw; tcp dport 8081 log group 42; }
    chain prednat { type nat hook prerouting priority dstnat; tcp dport 8081 counter dnat to 192.0.2.6:8080; }
    chain postsnat { type nat hook postrouting priority srcnat; tcp dport 8080 counter snat to 192.0.2.5; }
    chain after { type filter hook postrouting priority 101; tcp dport 8080 log group 42; }
}
EOF
    serve "$server" 192.0.2.6 8080
    capture logs ip netns exec "$router" tcpdump -lnnSvvi nflog:42
    capture client tcpdump -lnnSvvi lab0 'tcp port 8081'
    capture server ip netns exec "$server" tcpdump -lnnSvvi lab3 'tcp port 8080'
    exec 3<> /dev/tcp/192.0.2.2/8081
    await grep -q '192.0.2.6.8080: Flags \[S\]' "$tmp/logs"
    [[ $(peer nft list table ip lab | grep -c 'packets 1 bytes') == 2 ]]
    # Retain this flow's translations, but apply a new forwarding policy.
    peer nft -f - <<'EOF'
delete table ip lab
table ip changed {
    chain received { type filter hook prerouting priority raw;
        tcp dport 8081 tcp flags & psh == psh counter log group 42
        tcp sport 8080 tcp flags & psh == psh counter log group 42
    }
    chain transit { type filter hook forward priority filter;
        tcp flags & psh == psh tcp dport 8080 limit rate 1/minute burst 1 packets counter log group 42 drop
    }
    chain sent { type filter hook postrouting priority 101;
        tcp dport 8080 tcp flags & psh == psh counter log group 42
        tcp sport 8081 tcp flags & psh == psh counter log group 42
    }
}
EOF
    request=$'GET / HTTP/1.0\r\n\r\n'
    printf '%s' "$request" >&3
    dropped() { peer nft list table ip changed | grep 'packets 1 bytes .* drop' >"$tmp/drop"; }
    await dropped
    peer nft flush chain ip changed transit
    timeout 7 cat <&3 | grep -x packet-ok
    exec 3>&-
    # The three pcap readers retire blocks independently. Wait for the last
    # TCP data record on each side; the last reply may also carry FIN.
    peer nft list table ip changed >"$tmp/counts"
    totals() { awk '{for(i=1;i<=NF;i++) if($i=="counter" && $(i+1)=="packets") print $(i+2), $(i+4)}' "$1"; }
    mapfile -t counts < <(totals "$tmp/counts")
    (( ${#counts[@]} == 4 ))
    complete() { [[ $(grep -c 'Flags \[[^]]*P' "$tmp/$1") == "$2" ]]; }
    incoming=$((${counts[0]% *}+${counts[3]% *}))
    outgoing=$((${counts[2]% *}+${counts[1]% *}))
    await complete client "$incoming"
    await complete server "$outgoing"
    await complete logs "$((incoming+outgoing+1))"
    # Match TTL, IP length and sequence ranges, independently of the clocks
    # of the three captures. Each hook must see its own address coordinates.
    trace() {
        awk -v from="192.0.2.$2." -v to="192.0.2.$3." '
            /proto TCP .*length/ {len=$NF+0; for(i=1;i<=NF;i++) if($i=="ttl") ttl=$(i+1)+0}
            /Flags \[[^]]*P/ && index($1,from)==1 && index($3,to)==1 && /\(correct\), seq/ {
                for(i=1;i<=NF;i++) if($i=="seq") print ttl, len, $(i+1)
            }' "$tmp/$1"
    }
    check_hook() {
        local wire
        wire=$(trace "$1" "$2" "$3")
        [[ -n $wire && $(trace logs "$2" "$3") == "$wire" ]]
        [[ $(awk '{sum+=$2} END {print NR,sum}' <<<"$wire") == "${counts[$4]}" ]]
    }
    check_hook client 1 2 0
    check_hook server 6 5 1
    check_hook server 5 6 2
    check_hook client 2 1 3
    read -r ttl length range < <(trace client 1 2)
    [[ $(trace logs 1 6) == "$((ttl-1)) $length $range" ]]
    [[ $(totals "$tmp/drop") == "1 $length" ]]
    # Sequence space must survive forwarding. Only the retry crosses the router.
    sequence() { sed -n "s/.*Flags \\[$1.*(correct), seq \\([0-9]*\\).*/\\1/p" "$tmp/$2"; }
    syn=$(sequence 'S\]' client)
    [[ -n $syn && $(sequence 'S\]' server) == "$syn" ]]
    [[ $(sequence 'S\]' logs) == "$syn"$'\n'"$syn" ]]
    # A write is not a segment. Compare the covered sequence space, including
    # a possible split at CRLF, and the one segment lost before the router.
    requests() { sed -n "s/.* > $1: Flags .* (correct), seq \\([0-9]*:[0-9]*\\),.*/\\1/p" "$tmp/$2"; }
    mapfile -t sent < <(requests '192\.0\.2\.2\.8081' client)
    mapfile -t delivered < <(requests '192\.0\.2\.6\.8080' server)
    (( ${#sent[@]} == ${#delivered[@]} + 1 ))
    [[ ${sent[0]} == "$(((syn+1)&0xffffffff)):"* ]]
    [[ $(printf '%s\n' "${sent[@]:1}" | sort) == $(printf '%s\n' "${delivered[@]}" | sort) ]]
    next=$(((syn+1)&0xffffffff))
    for range in $(printf '%s\n' "${delivered[@]}" | sort -n); do
        [[ ${range%:*} == "$next" ]]
        next=${range#*:}
    done
    [[ $next == "$(((syn+1+${#request})&0xffffffff))" ]]
    echo 'PASS transit: TTL, pre/post NAT logs, live drop and retransmission'
    exit 0
fi

routes=10.51.0.2/32,fd51::2/128
if [[ $1 != split ]]; then routes=0.0.0.0/0,::/0; fi
left=$(wg genkey)
right=$(wg genkey)
config() {
    printf '[Interface]\nAddress = 10.51.0.%s/32, fd51::%s/128\nPrivateKey = %s\nListenPort = 4280%s\n' "$1" "$1" "$2" "$1"
    printf '[Peer]\nPublicKey = %s\nEndpoint = 192.0.2.%s:4280%s\nAllowedIPs = %s\n' "$(wg pubkey <<<"$3")" "$4" "$4" "$5"
}
config 1 "$left" "$right" 2 "$routes" >"$tmp/wgl.conf"
config 2 "$right" "$left" 1 '10.51.0.1/32,fd51::1/128' >"$tmp/wgr.conf"
peer wg-quick up "$tmp/wgr.conf"
right_up=1
wg-quick up "$tmp/wgl.conf"
left_up=1
serve "$router" 10.51.0.2 8080
serve "$router" fd51::2 8081
case $1 in
    split|full)
        capture tunnel tcpdump -lnni wgl 'tcp port 8080'
        capture outside tcpdump -lnni lab0 'udp port 42801'
        ;;
    *)
        analyzer=("$1")
        if [[ $1 == wireshark ]]; then
            export HOME="$tmp" XDG_RUNTIME_DIR="$tmp" QT_QPA_PLATFORM=xcb
            coproc XVFB { exec Xvfb -displayfd 1 -screen 0 1080x768x24 -nolisten tcp -noreset; }
            jobs+=("$XVFB_PID")
            # EVENT_WAIT: Xvfb reports its allocated display after it starts listening.
            if ! read -r -t 5 number <&"${XVFB[0]}" || [[ ! $number =~ ^[0-9]+$ ]]; then
                echo 'Xvfb did not announce a display' >&2
                exit 1
            fi
            export DISPLAY=":$number"
            xdotool getdisplaygeometry
            analyzer+=(-k)
        fi
        file=$tmp/test.pcapng
        "${analyzer[@]}" -i lab0 -i wgl -w "$file" -a duration:4 &
        analyzer_pid=$!
        jobs+=("$analyzer_pid")
        if [[ $1 == wireshark ]]; then
            # EVENT_WAIT: Qt creates its first window before opening the capture.
            timeout 20 xdotool search --sync --onlyvisible --name 'Wireshark|Capturing from'
        fi
        await test -s "$file"
        ;;
esac
fetch 10.51.0.2 8080
fetch fd51::2 8081
if [[ ${analyzer_pid:-} ]]; then
    if [[ $1 == wireshark ]]; then
        # EVENT_WAIT: a full five seconds for the title to reflect the capture
        # transition. Interface labels may include a device description.
        visible() {
            timeout 5 xdotool search --sync --onlyvisible --name "$1" getwindowname %@ || {
                xdotool search --onlyvisible --name '.*' getwindowname %@ >&2 || :
                return 1
            }
        }
        visible 'Capturing from .*lab0.*wgl'
        visible 'test\.pcapng'
        kill "$analyzer_pid"
        wait "$analyzer_pid" || [[ $? == 143 ]]
        unset 'jobs[-1]'
    else
        wait "$analyzer_pid"
        unset 'jobs[-1]'
    fi
    tshark -n -r "$file" -T fields -e frame.interface_name -e ip.src -e ipv6.src \
        -e _ws.col.Protocol -e http.response.code >"$tmp/frames"
    grep -q '^lab0.*192\.0\.2\.1.*WireGuard' "$tmp/frames"
    grep -q '^lab0.*192\.0\.2\.2.*WireGuard' "$tmp/frames"
    grep -q '^wgl.*10\.51\.0\.2.*HTTP.*200' "$tmp/frames"
    grep -q '^wgl.*fd51::2.*HTTP.*200' "$tmp/frames"
    echo "PASS $1: simultaneous outer WireGuard and inner dual-stack HTTP capture"
    exit 0
fi
timeout 4 ping -6 -c1 fd51::2
wg set wgl fwmark 51821
wg set wgl fwmark 51820
fetch 10.51.0.2 8080
await grep -q 'Flags \[S\]' "$tmp/tunnel"
await grep -q '42801 > 192.0.2.2.42802: UDP' "$tmp/outside"
await grep -q '42802 > 192.0.2.1.42801: UDP' "$tmp/outside"
wg-quick down "$tmp/wgl.conf"
left_up=
peer wg-quick down "$tmp/wgr.conf"
right_up=
echo "PASS $1: wireguard-go, IPv4/IPv6, live socket mark, inner TCP and outer UDP"
