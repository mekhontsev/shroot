# Guest Networking

[Native architecture](architecture.md) | [Resource model](process-resources.md)

Namespace-local network configuration, nftables flow and packet filtering, and NAT.
This configures guest networking, not the host firewall or native-kernel isolation.

- [Command Line](#command-line)
- [Launch Profiles](#launch-profiles)
- [Tunnels and packet observation](#tunnels-and-packet-observation)
- [Publications](#publications)
- [Network Namespaces](#network-namespaces)
- [Traffic Control](#traffic-control)
- [TUN/TAP Packet Transport](#tuntap-packet-transport)
- [VXLAN And Static Neighbors](#vxlan-and-static-neighbors)
- [Nftables and Flow Forwarding](#nftables-and-flow-forwarding)
- [Namespace-Owned Sysctls](#namespace-owned-sysctls)
- [Namespace-Owned Sysfs](#namespace-owned-sysfs)

## Command Line

Networking belongs to one supervised process tree. Separate launches can use the
same store with different policies; they do not implicitly share a network.

| Option | Behavior |
| --- | --- |
| Omitted or `--network host` | Native host networking; no virtual network or relay |
| `--network none` | Private loopback without an uplink |
| `--network bridge` | Prepared private IPv4/IPv6 topology, outbound access and optional port publication |
| `--network routed` | Guest-managed topology with an uplink and guest-local ports |

`--network-stack auto|packet` selects transport independently of topology.
The default, `auto`, keeps eligible sockets direct and prepares lwIP only
when a packet device needs it. With `packet`, select `none`, `bridge` or
`routed`. Native `host` networking has no managed interfaces and cannot use
`packet`. The setting applies from launch, including to new network namespaces.
It neither grants capabilities nor changes which ports are published.

Use `packet` for live captures, packet-dependent firewall rules and tunnel
diagnostics. It spends CPU and memory on protocol state, packet processing,
buffering and timers even for local connections. Use `auto` for ordinary
workloads that do not need every managed connection to cross a packet link.

Run an Alpine BusyBox HTTP server with a loopback-only published port:

```sh
shroot exec alpine --network bridge \
  -p 127.0.0.1:8080:80 -- /bin/busybox httpd -f -p 80
shroot login alpine --network none
```

Repeated `-p` / `--publish` accepts `[IPv4:]HOST:GUEST[/tcp|/udp]` or
`[IPv6]:HOST:GUEST[/tcp|/udp]`; TCP is the default. Omitted addresses bind all host
IPv4 addresses. Use `127.0.0.1` or `[::1]` for local access only. Ports must be
1-65535, with at most 128 publications and no ranges or automatic selection.
These mappings require bridge mode. Conflicts reject the launch and release all
reservations; normal exit and cancellation also release its ports.

Use routed mode for a guest that manages its own interfaces and routes:

```sh
shroot login debian --user 0:0 --network routed
shroot login debian --user 0:0 --network routed --publish auto
```

The first launch keeps service ports and DNAT rules inside the guest. For
example, a guest DHCP server can bind UDP 67 without reserving host port 67.
Guest capabilities, port ranges and conflicts still apply. The second launch
also publishes eligible TCP/UDP sockets and DNAT ports from the initial
network namespace on the same host port numbers. This lets a host client
reach dynamically published container ports. It applies to **all** eligible
services, not just containers: wildcard listeners can be reachable from
other devices, and a denied or occupied host port fails the corresponding
bind, listen or rule update. For a fixed set of mappings use bridge instead.
`--publish auto` is a single routed-only option, not a port mapping.

Bridge addressing can be selected per launch:

```sh
shroot login alpine --network bridge \
  --subnet 172.23.8.0/24 --ip 172.23.8.42 --gateway 172.23.8.7 \
  --subnet fd42:1234::/64 --ip6 fd42:1234::42 --gateway fd42:1234::7
```

Use at most one subnet/gateway per family. Endpoints must be distinct unicast
addresses within canonical subnets, without overlap with gateway uplinks
`10.0.2.0/24` and `fd6d:6473::/64`. Omitted families retain the default topology
below. These options do not change the installed OS or create a shared named
network between independent supervisors.

Bridge DNS uses a launch-private, read-only view of the installed resolver's
usable non-loopback addresses. Prepare that resolver through the
[environment library](library.md), or supply up to three distinct
`--dns ADDRESS` options.
Without a usable resolver, bridge startup fails instead of silently choosing a
public service. Explicit DNS also works in host/routed modes; none rejects it.
Use dotted decimal IPv4 without leading zeroes, including in IPv6 literals.
IPv4-mapped DNS addresses follow the same eligibility and duplicate checks
as their IPv4 equivalents. The resolver retains the supplied spelling.
For IPv4 port publication use an IPv4 literal; bracketed listeners are IPv6-only.

External traffic retains the executor's host routing and VPN policy. Guest IPv6
does not create a host IPv6 uplink. Backing ports and inherited descriptors retain
host authority: these modes are not complete network isolation. See the flow,
packet and filtering limits below before exposing services to untrusted peers.

## Launch Profiles

`network_profile` owns the bounded native argument contract shared by image
run/exec/login, the low-level runner and supervisor: host (default), none,
bridge, the advanced routed backend, publications, DNS and per-family addressing.
CLI and library clients supply immutable launch arguments; this native owner
validates syntax, prepares topology and owns its lifetime. OS
boot inherits the profile through its ordinary launch and namespace setup.

`network_launch` prepares topology before guest execution. Host is a no-op.
None enables private loopback without an uplink. Bridge retains a routed gateway
and a private guest namespace in one fabric: gateway bridge `10.88.0.1/24` and
`fd6d:6473:1::1/64`, guest `eth0` `10.88.0.2/24` and `fd6d:6473:1::2/64`,
loopback and per-family default routes. Independent launches reuse
these logical addresses without sharing ports or owners. The supervisor owns
both namespaces; the fabric's peer list remains weak, avoiding a reference cycle.
Routed gives the guest the uplink directly instead of preparing this bridge.

Private loopback normally uses host IP sockets. Only with `--network none`
and automatic transport,
when the host denies creation of a TCP or UDP socket with `EPERM` or `EACCES`,
Shroot carries same-namespace IPv4/IPv6 loopback traffic over private Unix
sockets. If the executor also lacks permission to bind a filesystem Unix socket
in its private temporary directory, the bind returns the host error. Port
allocation, bind conflicts, logical names and firewall admission
still belong to the network namespace. The carrier has no uplink or published
port; unsupported IP options, ancillary data and routes requiring a relay
are not silently passed through. Ordinary connected reads and writes stay native.
Packet transport needs IP carriers and preserves a host denial at socket creation.

The profile resolves `--subnet`, `--ip`, `--ip6` and `--gateway` once before
preparation. Both topology and publication rules consume the same typed family
configuration. Original strings are borrowed only to replay arguments through
launch adapters; packet paths never parse CLI values. Address-family duplication,
noncanonical prefixes, invalid endpoints and uplink overlap fail before allocation.
The default topology above remains unchanged. A named/shared network manager is
not implied by a per-launch profile: independent supervisors still own independent
fabrics.

**Packet ownership.** Topology defines the links and publication boundary.
Transport determines whether an actual packet is available. Observation
belongs to a particular link and direction, not to the application or the
socket relay. Attaching an observer must not change forwarding or permissions.
For packet transport, planning a route and copying a stream are not packet
events. Each traversal of a rule owns its effects once, including logging and
accounting. A drop can be observed before that hook, but must not reach a
downstream link or socket. Replies follow the retained translation; subsequent
packets are subject to the current filter. An accepted SYN can retain its
translation across retries while the sender still sees `ct state new`.

### Tunnels and packet observation

Inside a managed guest, use the ordinary userspace WireGuard implementation
(`wireguard-go` plus `wg-quick`), not a host kernel module. A split tunnel uses
routes for selected prefixes. A default route uses a separate table, a socket
mark and a main-table lookup with `suppress_prefixlength 0`. That lookup skips
the default but retains more specific routes, including a reachable peer.
In packet mode a capture on the tunnel shows the inner IP traffic; one on
the guest uplink shows the outer UDP datagrams. Neither sees the host NIC.

To exercise isolated links, NAT, transport retries and both tunnel policies
in a disposable guest with the tools listed in
[`tests/packet-network.sh`](tests/packet-network.sh), run each case separately:

```sh
for check in transit split full dumpcap tshark wireshark; do
  shroot exec alpine --network none --network-stack packet \
    --bind-ro-create "$PWD/tests/packet-network.sh" /tmp/packet-network.sh \
    -- /bin/sh -c 'exec bash "$@"' check /tmp/packet-network.sh "$check" || break
done
```

The analyzer cases read back the captured traffic with tshark. The GUI case
uses a private Xvfb display. The test network needs no internet route.

### Publications

Published TCP/UDP ports become shared typed DNAT rules reached from PREROUTING
and OUTPUT on the gateway;
private guest binds do not automatically publish.
In packet mode, an accepted external client starts at the socket side of the
virtual uplink. Only its live transport tuple can supply the accepted local
address. This is a new guest transport leg, not access to physical frames or
the host's original TCP sequence numbers. Local clients still use OUTPUT.
Local loopback clients are source-translated to the gateway address for both
families before entering the private link; external client addresses remain
unchanged. Conntrack retains the original tuple for replies. This keeps guest
reverse-path filtering meaningful without disabling it or leaking loopback
addresses across the link.

`network_filter_update` shares validation, direct-flow compatibility, frontend reservation and commit
with the nftables adapter. It prepares all resources before state replacement;
the netlink adapter still publishes its ACK before committing. Failure aborts
all reservations. Teardown joins the existing forwarding owner and releases
ports on cancellation, guest failure or normal completion. No second proxy or
network thread is created for native/unfiltered data IO.

`network_resolver` runs once in filesystem-worker preparation. Explicit servers,
or bridge's filtered snapshot of the installed resolver, become a private
read-only file mount. Missing targets and unusable stub-only configurations fail
explicitly. `md_fs_mount_contents` uses an anonymous O_TMPFILE from the existing
store backend and the ordinary mount-view owner: no persistent name, inode
catalog entry, control FD or per-read resolver work. Last-FD closure reclaims the
backing file even after abrupt process exit. Persistent DNS installation and
launch-local resolver configuration remain separate operations.

Native model tests cover partial reservation rollback and typed nft round
trips. To verify a launch end to end, check TCP and UDP publication from
independent clients, resolver IO, outbound traffic and cleanup after exit.

## Network Namespaces

`network_model` owns a retained namespace identity and user-namespace
authority. Clone, unshare, setns and typed `/proc/PID/ns/net` handles use the same
resource transaction as the other namespace kinds. A new namespace is offline;
it never silently falls back to Android networking. Existing sockets retain
their original authority. Anonymous Unix socketpairs remain kernel IPC, with
namespace annotations retained through descriptor-table operations.
AF_UNIX sockets are native local IPC and remain available in private network
namespaces; they do not depend on routed network endpoints. Explicit abstract
addresses retain host namespace semantics.

`network_calls` supplies bounded requests through the existing mapped transport;
`network_namespace` owns control-socket carriers and `network_route` owns the
NETLINK_ROUTE codec. Queries and CAP_NET_ADMIN-authorized mutations share one
model: loopback, bridge/veth, master assignment, IPv4/IPv6 addresses, routes and
typed namespace-FD moves. Replies preserve sequence, port identity, ACK and dump
completion. Topology changes share a fabric turn and mutation journal. Replies
are prepared before notifications become visible; notifications precede the
ACK, as consumers such as networkd correlate them with pending requests.
Failures before publication roll back all affected namespaces. Once a listener
can observe a change, a lost ACK cannot roll it back; overflow requests resync.
Link publication refreshes carriers across veth peers. Address changes update
the packet interfaces of their own namespace. Routing and filter updates
invalidate forwarding decisions without rebuilding the sysfs link view.
The journal exists only for mutations, not queries or data IO. Netlink carriers
provide kernel readiness and queue options without changing Android interfaces.
`network_message` supplies common bounded replies and ACKs; `network_generic`
publishes the nlctrl family catalogue without claiming absent kernel families.
`network_policy` owns namespace-local IPv4/IPv6 routing rules. Ordered priorities,
source/destination prefixes, masked marks and inversion select an explicit table
or return unreachable/prohibit/blackhole. Empty tables fall through; local and
main rules are installed for a new namespace, with an IPv4 default-table rule.
`suppress_prefixlength N` discards a table result with prefix length at most
N and continues to the next rule. It does not remove routes from the table.
Tables share the existing bounded route catalogue, transaction journal and
netlink publication. Rule deletion, rollback and notifications follow the same
owner as routes. Direct and named-nexthop routes retain `onlink` through lookup,
replacement and publication. Unsupported selectors/actions fail explicitly.
Static neighbors and traffic-control objects have focused owners below.
Strict queries validate complete headers and reject unsupported filters instead
of silently ignoring them. Route dumps accept the header's table selector and
the extended `RTA_TABLE` selector, with the latter taking precedence; unknown
tables yield an empty dump, not the main table. Strict dumps also filter by
protocol and route type; legacy dumps retain their unfiltered header semantics.
Kernel-peer connect/getpeername retain netlink address semantics, including a
connected multicast destination to the first selected supported group.
Addressless sends use that retained destination; an explicit per-message
destination overrides it. Multicast permission is checked when connecting or
on each explicit multicast send. Non-kernel destinations are unsupported.
`network_packet` owns queued datagram framing and translates requested packet
information and kernel SCM_CREDENTIALS, including ancillary truncation. Protocol
membership and multicast delivery stay separate from native socketpair carriers.
Device events use this same queue and filter contract. The publisher stores
only the group number ahead of each payload; the guest kernel is the fixed
sender. A short read, `MSG_PEEK` or filter truncation cannot change the group,
and `FIONREAD` counts only the filtered payload.
Port identities are unique within each namespace/protocol until the last socket
description closes. User multicast snapshots sender credentials and PID ancestry
at enqueue, so delivery after sender exit cannot adopt a reused PID. Receivers
translate that snapshot in their own PID/user namespaces. Interface name/index,
flags and MTU ioctls use the socket's creation namespace, including the AF_UNIX
control sockets used by libc's `if_nametoindex`.
Flag, MTU, IPv4 local/peer/netmask and IPv6 legacy address/route setters enter the netlink mutation owner, preserving capability
checks, topology publication and observer notifications. Unsupported flag
changes fail explicitly; read-only flags are not overwritten by legacy ioctls.
The socket's logical family determines the legacy ioctl structure size before
guest memory is copied, including raw IPv6 sockets backed by another transport.
Point-to-point local and peer addresses remain distinct in dumps, source selection
and connected routes.
Control descriptor selection joins the close/dup table turn, including capture
of a namespace FD, and ends before guest output copying.

The kernel validates classic `SO_ATTACH_FILTER` programs at attachment.
For netlink, `socket_filter` translates offsets and lengths once to account
for the private message envelope. The kernel then filters deliveries without
a supervisor callback. Translation fails if it needs an unavailable scratch
register or exceeds the kernel instruction bound. For `AF_PACKET`, the same
capture filter runs on guest-visible bytes before accounting and delivery
to either a queue or a mapped ring. Unsupported ancillary pseudo-loads fail
explicitly. Original-program queries, replacement, detach and locking belong
to the socket description and survive dup/fork. `test_socket_filter.c` compares
native filtering and `test_netlink_filter.c` checks the guest ABI.

`network_ethernet` supplies CAP_NET_RAW-checked `AF_PACKET` raw/datagram sockets
on the logical fabric. It reuses control queues, BPF and native guest-thread
readiness; it never opens Android packet sockets. Veth, loopback and bridge
forwarding publish real frames with `sockaddr_ll` provenance. An iterative walk
visits each interface at most once per direction, bounding cyclic topologies.
Link-local bridge control frames are not flooded to other ports. Protocol-zero
sockets remain inactive until a protocol is selected. Bindings and memberships
retain interface lifetimes across renames, but not namespace removal/recreation.
Virtual Ethernet links have no hardware multicast filter; memberships are
reference-counted with the socket, as on a software veth device. TUN/TAP routes
use the packet stack below for TCP/UDP framing. Ordinary native endpoint routes
do not synthesize Ethernet traffic. TUN delivers IP records without invented
Ethernet headers. There is no FDB learning or host-interface capture.
Unimplemented packet options return an error.
These queues are independent of the ordinary TCP/UDP endpoint fast path.

`network_ring` implements shared `PACKET_RX_RING` mappings for TPACKET_V2
frames and TPACKET_V3 blocks (up to 64 MiB per ring). Classic BPF can reject
or truncate a record. Records retain original length, capture length, software
time and interface/direction metadata. An idle V3 block retires on its timer.
`PACKET_STATISTICS` reads and resets interval statistics. A reader may keep a
mapping after closing its descriptor; a mapped ring cannot be reconfigured.
V1 rings, transmit rings and optional V3 feature flags are not implemented.
`test_packet_ring.c` exercises the guest socket and mapping ABI.
`test_network_ethernet.py` covers raw/cooked delivery, filtering, source identity,
permissions and retained namespace authority with Base and lazy entry;
`test_network_ethernet.c` covers bridge cycles and binding retirement.

Default launches use native networking. Opt-in `--network routed` creates a
launch-owned fabric with an IPv4/IPv6 uplink in its initial namespace. Children start
offline; configured bridge/veth routes grant connectivity. `network_endpoint`
retains creation-namespace provenance, logical bind/peer addresses and private
port translation, never a data OFD. The weak fabric endpoint list unlinks before
final release. Namespace peers and independent routed launches can use identical
internal ports. Outbound routing is independent of publication: a guest-local
receiver takes precedence over the routed fallback to host loopback.
Only with `--publish auto` do initial-namespace explicit binds (including
port zero) and listeners on wildcard, loopback or uplink addresses reserve host ports
through separate forwarding frontends; automatic outgoing binds do not publish
a listener. Both a published zero-port bind and a first `listen` without
`bind` select a host-permitted port within the guest's ephemeral range.
An explicitly published port keeps the host's denial.
Guest backing sockets use ephemeral native ports. Conflicts and
final release belong to the same endpoint/forwarding owners.
Reuse options apply to guest bindings and public listeners, not to the
ephemeral ports of private carriers. Each selected receiver owns a distinct
native queue, including when several sockets subscribe to the same group.
Reusable UDP wildcard and address-specific endpoints share the existing physical
listener. Closing the wildcard retains that listener while a matching endpoint
still owns it; ingress must resolve a live logical receiver before delivery.
The native UDP publication permits `SO_REUSEADDR` only when every guest owner
permits it. Bind rollback, option changes and owner retirement update the same
publication. A NAT rule retains an exclusive host reservation until removal;
removing it restores any remaining guest owners' reuse policy.
This admission does not add interception to ordinary payload read/write.
Local OUTPUT uses loopback interface metadata, independently of the FIB owner
used for source selection and scoped endpoint binding. DNAT reroutes the
translated destination through the same flow owner. Socket output binding
applies only before egress, including veth pairs in the same namespace;
generation-based route revalidation retains that binding only for the originating
egress. Ingress performs a new route lookup and retains the incoming interface's
IPv6 link-local scope. Local delivery retains the destination interface's scope
for socket selection and received packet info while firewall INPUT still sees
loopback. Per-message IPv6 packet info participates in interface selection before
link-local scope validation, including when sockaddr supplies no scope ID.
Nftables element deletion
selects by key; an echoed value does not change the match or retain a verdict
target. Both contracts are covered by native network tests and the nspawn
command/publication lifecycle fixture.
An unspecified socket destination is resolved locally, following IPv4 source
selection or IPv6 loopback semantics. This does not reinterpret wildcard binds
or incoming packet addresses, and cannot fall through to another namespace's
listener via the default route.

`network_io` captures the exact open file description for control, connect/accept
and addressed TCP/UDP calls. No table/fabric turn spans blocking IO or guest
copying. TCP connect and accept jobs use the existing completion event
and interrupt/reap path; cancellation closes an undelivered
accepted FD. Ordinary stream IO remains native. Shared payload/vector helpers
serve both Unix ancillary transport and routed message IO. Native IP sends
with ancillary data use the same capture without allocating a routed endpoint.
Unix and IP `sendmmsg` publish only completed entries and stop after a short
stream write, including when a subsequent entry has zero length.

UDP connect, reconnect and `AF_UNSPEC` disconnect need no interruptible job,
even on blocking sockets. The native peer change and endpoint update share
one fabric lock. Publication follows the original bind address, not the source
selected for a peer. That selection survives reconnect. Disconnect clears the
peer mapping and restores the bind address, including a wildcard.

A successful disconnect preserves a requested nonzero guest port and its
publication. Only if the kernel releases the private IP port does Shroot
bind the same socket to port zero and read back its address. Host errors
propagate. For `bind(0)` and implicit autobind, kernel release instead drops
the guest port and its share of any listener. The private Unix loopback
carrier keeps its bound pathname until final close.

`network_connection` owns mediated TCP handshake completion and its readiness
overlay. The relay retains the actual upstream connect; acceptance by the local
carrier is not reported as a successful destination handshake. After local
acceptance a blocking connect observes its own attempt in the supervisor's
event loop, without a second IO worker. A disconnect wakes the old caller
without consuming a later attempt's result. Nonblocking callers use readiness
and read-once `SO_ERROR`, shared by aliases. Errors returned directly by
`connect` are consumed there rather than reported again through `SO_ERROR`.

Permanent epoll subscriptions retain independent notifications; querying one
observer never drains their shared wake source. Poll/select temporarily wait on
the handshake completion gate, then return to native readiness. Neither this
protocol nor its metadata retains a guest socket OFD or intercepts stream
`read`/`write`. `test_network_connect.py` covers IPv4/IPv6 completion, refusal,
mixed queues, multiple observers, edge/one-shot rearming and native data IO.

Routed `recvmmsg` uses the same native batch receive as Unix sockets, including
`MSG_WAITFORONE`, timeouts, partial completion and cancellation. Endpoint capture
joins the descriptor-table turn; source addresses and packet information are
translated before each completed message is published. The batch retains one
native receive, not a loop of per-message receives. `test_routed_network.py`
checks 128-message IPv4/IPv6 batches, omitted source buffers, packet information,
peek/truncation, deferred socket errors and timeout handling in Base and lazy mode.

`sendto`/`recvfrom` without a peer-address operand also retain the original
kernel call, PC and signal mask, including on routed data endpoints. The
supervisor and both socket adapters share that classification. Netlink and
device-event carriers remain adapted; this shortcut neither translates an
address nor handles ancillary data. Keeping a blocking payload receive outside
the adapter lets a guest debugger interrupt and detach without waiting for
application data.

IPv4 `IP_PKTINFO` and IPv6 `IPV6_PKTINFO` use logical interface and destination addresses on receive,
including a missing `msg_name` and truncated ancillary buffers. Send accepts
local source/interface selection consistent with the supported route; unknown
interfaces, nonlocal sources and unsupported routing return explicit errors.
Native TTL/TOS ancillary settings remain available.

`SO_BINDTODEVICE` and `SO_BINDTOIFINDEX` select an interface in the socket's
network namespace. Ordinary and raw IP sockets retain the binding across
descriptor duplication and interface renames. Reusing an index after the
interface leaves the namespace does not transfer the binding. A numeric
selection with no live interface also requires an explicit rebind. IPv6
scope IDs on bound and connected raw sockets retain the same interface
identity. A per-message destination does not replace the connected peer.
The binding limits route selection and incoming endpoint lookup.
Accepted TCP sockets inherit it. An idle
bound socket can change the binding transactionally, releasing or restoring its
external port reservation; existing direct/relayed flows reject retargeting with
`EBUSY`. Bound flows use the existing relay so link deletion/down is checked;
unbound sockets retain their existing fast path. Unsupported outgoing ancillary
types fail explicitly. Netlink and device-event carriers do not yet support
`recvmmsg`. `SO_PRIORITY` retains the guest value with namespace-scoped
`CAP_NET_ADMIN` checks outside 0..6 and inheritance by accepted TCP sockets.
Guest priorities do not change Android qdisc scheduling; the logical fabric
does not currently implement priority queues. These options are control-plane
metadata, without additional work on ordinary payload reads or writes.

`network_multicast` owns IPv4/IPv6 memberships, output interface, loopback and
hop limits. UDP broadcast and multicast share the existing forwarding worker,
bounded queues and link traversal. Each receiving socket gets an independent
native datagram queue; reuse-address listeners retain their own subscriptions.
Filters and counters run once per namespace ingress, not once per subscriber.
Only sockets with active memberships enter the namespace subscription list.
Leave, final close, interface replacement and namespace teardown retire the same
membership owner. Queued packets recheck membership before delivery. Ordinary
unicast does not traverse multicast listeners.
`test_network_multicast.py` verifies namespace isolation, fanout, leave/loop,
ancillary information and unicast replies with Base and lazy entry.
This is not packet-level isolation: native ephemeral backing ports remain
reachable, and inherited native descriptions retain authority. Independent
supervisor transfer of these typed network owners is unsupported rather than
silently dropping their annotations.

`network_ip` supplies family-typed addresses while retaining the IPv4 scalar
fast path. `network_route_ip` owns shared address/route codecs, connected-route
deduplication, address lifetimes and route preference. `network_nexthop` retains
single-interface nexthop objects and their route references; unsupported grouped
or resilient nexthops fail explicitly. `network_autoconf` manages temporary IPv6
addresses derived from MANAGETEMPADDR /64 templates. Address expiry, deprecation,
temporary-address rotation and route expiry share the existing forwarding timer;
ordinary packet IO does not scan deadlines or read a clock for these controls.

`network_raw6` supplies namespace-owned raw ICMPv6 control sockets on the same
Ethernet fabric: router solicitation/advertisement transport, neighbor discovery,
local echo, scope, interface membership, traffic class and ancillary metadata. It does not open
Android raw sockets. Userspace networkd can process advertisements and install
SLAAC addresses/routes. This is not a kernel RA client: unsupported `accept_ra`
modes and unimplemented controls still fail explicitly.
It also supports raw UDPv6 on that fabric. `SOL_RAW` and `SOL_IPV6` expose
the same `IPV6_CHECKSUM` offset. As on Linux, ICMPv6 defaults to offset 2
and only `SOL_RAW` permits changing it.
`network_raw4` provides raw IPv4 transport, `IP_HDRINCL`, checksums, source
selection and broadcast permission. Raw UDP and ordinary UDP share endpoint
lookup, live filtering and retained reverse NAT; replies reach both ordinary
UDP endpoints and admitted raw observers. No packet privileges are requested
from Android. Packet-stack links support IPv4/IPv6 fragmentation and reassembly;
the lightweight Ethernet control path without a packet stack does not. General
IP forwarding and arbitrary raw IPv6 protocols are not implied.
With stock dhcpcd in a separate guest namespace, check IPv4/IPv6 leases
and renewal, DNS options, installed routes and bidirectional UDP. This exercises
DHCP transport, not a built-in Shroot DHCP server or Android network control.
IPv6 route metrics accept MTU and hop limit, with `QUICKACK=0` retaining native
adaptive TCP acknowledgements. `network_transport` combines route/interface
limits with application socket options at connection or addressed-send preparation.
IPv6 native sockets enforce MTU and hops; TCP also receives an MSS ceiling.
Forwarded sockets use the same owner. Ordinary connected payload IO remains
native. Nonzero IPv4 MTU/hop metrics, locked metrics, forced route QUICKACK and
other unsupported metrics fail rather than being acknowledged without effect.
Changing a route/interface ceiling or hop limit already selected by a connected
native endpoint returns `EBUSY`, with the topology/sysctl update rolled back.
The endpoint does not retain another data FD (which would delay close/EOF) and
ordinary `read`/`write` does not check route generations or refresh socket options.
This is connection-time transport policy, not full Linux live PMTU convergence.
Application transport options are copied to new relay sockets; changing them
while that endpoint has active relay mappings also returns `EBUSY`, rather than
updating only the local leg. Unmediated native sockets remain independently mutable.
External IPv6 TCP/UDP uses native backing sockets and requires an IPv6 route
permitted to the executor by Android/VPN policy; Shroot does not alter that policy.

### Traffic Control

`network_tc` owns root HTB qdiscs and IPv4 `u32`/`csum` filters on managed
Ethernet interfaces. The supported HTB path is the unclassified direct queue,
not a bandwidth scheduler: rate/ceil classes, policing, offload, shared action
indices, hash tables and variable-offset classifiers return explicit errors.
This covers the checksum filter installed by libvirt's nftables network backend
without claiming that bandwidth limits are enforced.

Filters use explicit priorities, up to eight fixed-offset masked keys and one
inline checksum action. Each qdisc admits at most 32 filters. The first matching
terminal filter can repair the IPv4 header and UDP checksum; disabled IPv4 UDP
checksums remain disabled and noninitial fragments retain their transport data.
Malformed/truncated packets fail bounded validation. A zero direct queue length
drops packets; otherwise synchronous delivery needs no delayed packet scheduler.
The initial queue length comes from the interface's normal `tx_queue_len`.

Create/change/delete, selected dumps and RTNLGRP_TC notifications share the
existing CAP_NET_ADMIN checks, topology journal and publication boundary.
Control mutations clone a retained interface snapshot; a failed response before
publication leaves the previous state intact. Link removal and namespace moves
retire their qdiscs and filters. No host `tc` configuration is changed.

Only managed Ethernet egress evaluates these filters. The bounded link walk
retains branch-local packet copies when checksums change, so a bridge's other
outputs keep their own payload. With no qdisc there is no filter allocation or
packet copy. Native endpoint IO and filesystem operations retain their existing
paths, with no per-read/write interception. Native tests cover packet bytes,
branch isolation, namespace lifetime, failure rollback and notification custody;
`test_network_ethernet.py` also checks stock iproute2 and real guest packet sockets
under both Base and lazy SVC.

### TUN/TAP Packet Transport

`network_tun` publishes the guest `/dev/net/tun` control device. Opening it
captures the caller's network namespace through `md_control_opener`; dup, fork
and SCM_RIGHTS retain that same open description. Creating an interface checks
guest `CAP_NET_ADMIN` in its namespace owner. Persistent devices can grant
attachment to an owner/group. Final queue closure removes a nonpersistent link
and its routes through the shared topology owner.
The first queue on an unattached persistent device negotiates packet/header
framing. Additional multiqueue attachments retain the active device format;
device type and multiqueue mode cannot be changed by reattachment.

Supported ABI: TUN IP packets, TAP Ethernet frames, optional `tun_pi`, one
packet per read, truncation flags, nonblocking readiness, persistence, owner/group,
carrier control and multiqueue attach/detach. Packet consumption commits only
after guest output copying succeeds. Each queue is bounded by 1024 packets and
4 MiB. Optional virtio-net headers support negotiated size and byte order,
partial-checksum completion and TCPv4/TCPv6 segmentation, including ECN flags.
The queue retains packets independently of the current read-header layout.
Send-buffer ioctls retain the requested value; writes are admitted synchronously,
without a separate asynchronous send queue. UDP offloads, steering programs and
device moves fail explicitly; `TUNGETFEATURES` advertises only implemented features.
This is not Android's VPN service and never opens the host TUN device.

`network_stack` owns an lwIP context for each packet-enabled namespace.
In `auto`, creating the first TUN, TAP or VXLAN prepares the context and its
interfaces before publication. In `packet`, namespace creation prepares it
including loopback. Subsequent additions and incoming moves reserve only
the new interfaces. A failed operation does not enable packet routing.
TCP, UDP, ICMP, ARP, IPv6 neighbor discovery, retransmissions and fragment
reassembly use that context. The pinned upstream source has a focused state
patch: protocol lists, sequence state, timers and caches are namespace-owned.
A scoped thread-local pointer selects a context during callbacks; it contains
no shared protocol state. A build-time symbol audit rejects mutable globals
outside that selector. Dynamic stack allocations are capped at 64 MiB per
namespace and reclaimed together on retirement, including unfinished fragments.
TCP initial sequence numbers use a monotonic four-microsecond clock and a
namespace-secret hash of the address/port tuple, independent of idle protocol
timers. This is connection-admission work, not per-packet or native IO work.

The existing fabric event loop drives bounded packet batches, nonblocking
channel IO and a monotonic protocol timer. Its one-shot deadline remains armed
across packet batches until the next protocol deadline changes or the event
is consumed. No thread is created per stack or
connection. Queueing prevents recursive cross-namespace stack entry. Input admission
reserves the destination namespace's packet buffer; dispatch transfers it to lwIP
without copying the payload again.
`network_stack_channel` connects packet TCP/UDP to the existing endpoint,
filter/NAT and native-socket forwarding owners. TCP acceptance retains the
remote handshake result; write acknowledgement follows admitted buffering.
At a native destination the socket connection starts during SYN admission.
The virtual peer defers its SYN-ACK until that connection succeeds and
transfers the connected descriptor to the relay on acceptance. The passive
PCB owns the descriptor and event watch until then, including on cancellation.
Up to 1024 passive opens may be pending per fabric.
Each channel belongs to the interface instance that admitted it. Removing
that interface releases its live transports and listeners without waiting for
relay cleanup. The relay retains the first terminal error; a replacement
interface does not inherit the channel.
Graceful relay retirement waits until the packet owner has drained its carrier
and queued FIN. Receiving FIN leaves the opposite direction writable. Once
both FINs are admitted, lwIP owns the closing handshake and any TIME_WAIT;
the carrier can still drain payload already received. Exhausted relay
descriptors leave epoll while this completes;
the packet owner's completion wakes retirement without a delay or HUP spin.
`network_stack_packet` validates reassembled transport and delivers raw
observations without a second IP reassembler. Broadcast/multicast UDP enters the
existing namespace group-delivery owner, including DHCP's zero-source discovery.
Input policy applies before raw observation of those datagrams. The UDP socket
receives exactly the payload declared in the transport header; the raw socket
retains the original IP payload, including any bytes beyond the UDP datagram.
Legacy ARP get/set/delete ioctls share permanent entries with the static-neighbor
owner; dynamic entries remain in lwIP. Permanent entries do not require a packet
stack. Committed static changes invalidate matching dynamic caches; failed
publication leaves both unchanged. Writes require namespace `CAP_NET_ADMIN`;
proxy ARP is unsupported.

Administrative link flags share one rtnetlink/ioctl owner. `IFF_NOARP` is
available on managed links, including TAP: packet-stack unicast without a static
neighbor uses the link's own hardware address without ARP/ND resolution, while
multicast keeps its protocol mapping. ARP input/output is suppressed and flag
transitions retire dynamic neighbor state. Masked updates preserve other flags;
an unmasked nonzero flag set replaces mutable flags, while an attribute-only
zero/zero update preserves them. These changes do not intercept native payload IO.

Shroot remains the address/route authority; lwIP does not run DHCP, DNS or SLAAC
configuration or independent IPv6 MTU updates. Both families use the link MTU
published by Shroot, including changes after link-up. Current stack interfaces mirror one primary IPv4 address and up
to 16 IPv6 addresses. TAP bridge forwarding uses the shared Ethernet topology.
In packet mode, TCP/UDP transit between managed interfaces preserves sequence
space. The forwarding owner retains both directions of the flow, applies the
current hooks and rewrites the IP and transport checksums, decrementing TTL
or hop limit. It does not open a second stream or copy payload into relay
queues at a managed intermediate hop. ICMP transit is limited to managed links
without address translation. A native uplink terminates transport at an
ordinary socket; it is not a raw IP route to the host.
Ordinary native socket/file payload reads and writes do not enter this stack.

`test_lwip_context` covers concurrent independent contexts, repeated tuples,
fragmentation, TCP/UDP and retirement. `test_network_tun` covers packet ABI,
permissions, queue lifetime, raw ICMP and IPv4/IPv6 TCP/UDP between both packet
and native endpoints. For rootless Podman with stock slirp4netns, verify UID
mappings, container DNS/HTTP, TCP/UDP publication and cleanup with the normal
container seccomp policy.

### VXLAN And Static Neighbors

`network_vxlan` owns unicast VXLAN links, 24-bit VNIs and namespace-owned UDP
ports. Stock iproute2 and Flannel use the shared rtnetlink transaction owner;
no k3s-specific syscall path is involved. IPv4/IPv6 underlays and payloads share
the existing Ethernet, packet-stack, route, filter and NAT owners. MTU accounts
for outer-family overhead. Multiple VNIs share one compatible UDP binding;
the last link releases it. Removing or moving an underlay retires its bound
tunnels through the same topology journal. Moving a tunnel between namespaces
is unsupported.

Internal UDP endpoints borrow their namespace while ordinary application sockets
retain it. Both use the same binding, destination and retirement operations,
avoiding namespace reference cycles and duplicate routing policy. Bounded packet
batches run on the existing fabric reactor, not a new worker. Ordinary socket
and file reads/writes remain native.

`network_neighbor` owns a sorted table of permanent IPv4/IPv6 neighbors and
static VXLAN FDB entries. Binary search locates both individual keys and an
interface's entries. The journal retains the previous snapshot until commit.
Final device close and peer namespace teardown retire the affected range in
place and notify subscribers without allocating a rollback journal.
Entries retain interface lifetimes, not reusable names. Dumps, point queries,
notifications, replacement and deletion use the same snapshot. A zero-MAC FDB
entry selects one flood destination. Dynamic ARP/NDP resolution remains stack
owned and is not enumerated by static netlink dumps.

Supported tunnels require `nolearning`; multicast underlays, expiring/learned
FDB entries, multiple destinations for one MAC, custom outer TTL/TOS and
additional VXLAN extensions fail explicitly. This is not a complete Linux
bridge/VXLAN control plane. Static catalogs are bounded at 1024 entries per
namespace. UDP checksums are produced by the native transport.

Verify VXLAN against an independent UDP peer: malformed headers, VNI isolation,
shared-port retirement, MTU, outer filtering, IPv4/IPv6 underlays, local and
routed TCP/UDP payloads, fragmentation and namespace cleanup. For two-node k3s,
also check stock Flannel, cross-node DNS, Services and NetworkPolicy across
independent node restarts.

Stock tun2socks over SOCKS5 and QEMU TCG over TAP/virtio-net exercise the same
packet and relay owners. Check IPv4/IPv6, bulk transfers, fragmentation and TCP
half-close. With a Linux peer inside QEMU, initiate connections in both directions.

### Nftables and Flow Forwarding

`network_filter` owns a lazy namespace-local ruleset and generation;
`network_nft` adapts `NETLINK_NETFILTER` requests to it. New namespaces begin
with an empty catalogue. Retained sockets still refer to their creation
namespace. No operation opens Android's netfilter socket or changes its firewall.
Queries and mutations require CAP_NET_ADMIN in the namespace's user owner.

`network_conntrack` exposes CTNETLINK dumps and tuple lookup for managed TCP/UDP
relays, with namespace-local original/reply tuples, NAT status, marks and expiry.
UDP deletion retires the mapping after successful ACK publication. Deletion and
idle expiry preserve carriers still owned by guest sockets, including a connected
receiver's reply port. The next datagram receives fresh routing/NAT admission.
Re-admission retains explicit output bindings and native-listener ingress
authority, not an interface selected by an obsolete route. An unbound sender
can therefore reach a replacement peer namespace without reconnecting its socket.
`network_tracking` separates TCP records from the retained transport and NAT
binding. Deletion or idle expiry removes only the selected namespace's record;
accepted payload recreates it with a fresh ID. Namespace-local marks do not cross
veth boundaries. The established/close-wait timeout sysctls apply to relay
activity and half-close, not a full emulation of kernel TCP states. Established
NAT bindings remain unchanged. Cached expiry minima and policy generations keep
namespace/ruleset walks out of steady automatic relay forwarding. The relay tracks
the earliest possible expiry across listeners and flows. A shorter timeout
advances the check immediately; extending a lease can trigger one early scan.
Native unmediated flows, multicast, Android conntrack,
event multicast, arbitrary record creation and accounting extensions are outside
this inventory. Replies obey the same bounded netlink transport; overflow fails
rather than return a truncated successful dump. These queries enumerate existing
flow owners, not a new observer on ordinary read/write.

The implemented ABI covers generation queries, tables, base/regular chains,
rules, exact-key/interval sets, verdict maps and register-value maps, including dumps, deletion,
userdata and handles. Ordered set lookup uses binary search; interval ends,
adjacent ranges and the maximum-key sentinel retain their wire representation.
`network_nft_objects` owns object operations; `network_nft_expression` validates
register use and translates the supported expression ABI to typed operations.
Complete begin/end batches use a private
snapshot; stale generation, invalid attributes, unsupported operations, encoding
failure or failed response publication cannot commit a partial batch. Only a
successful batch advances the generation. The same transaction owns tentative
listener reservations through the final acknowledgment. Mutation replies and state replacement
share the fabric lock; queries and ordinary data IO never clone the catalogue.
Rollback preserves individual request acknowledgments; rejected mutation echoes
and the successful end acknowledgment are not published. Value maps support up
to 16-byte keys and 64-byte values, including overlapping source/destination
registers and IPv4/IPv6 address-port tuples. External listener publication requires
finite exact-key map destinations; interval-map keys used to select external
ports or addresses are rejected explicitly.
Rtnetlink additionally publishes asynchronous topology notifications before its
ACK; its observed-state rollback boundary is described above.

Control requests/replies are bounded at 1 MiB. Large requests borrow contiguous
slots from the existing adapter buffer owner. `network_control_queue` admits a
complete response before mutation commit. It publishes whole netlink messages
inline so nonblocking clients can observe replies immediately after sending.
When backpressure or the per-turn work limit leaves a tail, the epoll reactor
and subsequent receives resume the same ordered queue. Each socket has a
4 MiB queue; ordinary data IO is unaffected. A ruleset
has at most 256 tables, 256 chains, 1024 rules, 64 expressions per rule and 1024
elements per set. Overflow fails explicitly. Incomplete batches are rejected,
not retained across socket calls. Loops, excessive jump depth and transitive
NAT/FIB placement in incompatible hooks are rejected before commit, including
chains reached through verdict maps. These checks do not run on packet IO.

`network_ipset` uses the same namespace-local set storage, transactions and flow
revalidation as nftables. It supports permanent IPv4/IPv6 `hash:ip` and
`hash:net` entries, prefix exclusions, save/restore, atomic swap, stable referenced
IDs and xtables set lookup. A prefix bitmap plus ordered lookup avoids linear
set scans during admission. The common 1024-element resource bound applies even
when an ipset requests a larger `maxelem`. Positive timeouts, per-element
counters/comments and other set types fail explicitly.

`network_nflog` provides socket-owned, namespace-local subscriptions.
In `auto`, events describe flow admission/revalidation and carry metadata;
standalone logging rules can use a diagnostic token-bucket limit. In `packet`,
NFLOG can copy the IP packet at the logging hook, with the addresses and ports
visible there and bounded by the configured capture length. TCP flag matches,
IP and meta lengths and packet-rate limits with verdicts require this mode.
Packet-dependent NAT selection is not supported. Delivery is bounded and nonblocking;
it does not add a read/write observer. Multiport ranges and physical bridge-port
predicates reuse the common flow model.

Revision-zero xtables `statistic` supports random and every-Nth selection in
NAT chains, including inversion and the initial counter phase. Selection occurs
only for a new flow; conntrack retains it across packets and ruleset updates.
Rule snapshots preserve the live counter under the fabric lock. All possible
external destinations are reserved without sampling the predicate. Filter-chain
use is rejected: packet-varying forwarding cannot be represented by cached
admission without intercepting ordinary data IO.

The guest `/proc/modules` catalogue advertises managed nftables, conntrack,
ipset and bridge-filter providers only in managed networks. It does not mirror
Android modules or permit loading host code. Native network mode has no managed
module entries. This allows ordinary tools to select the supported nft backend.

`network_filter_program` evaluates immediate/verdict, metadata, supported IPv4/IPv6
address/protocol and TCP/UDP port or ICMP type/code payload, compare/range/bitwise,
conntrack state/mark/status, local/source-route classification, reverse-path and
packet-type predicates, set, verdict-map and register-value lookup, single-target
DNAT, single-address SNAT and masquerade operations. Source NAT supports inclusive
TCP/UDP port ranges and random source-port selection for both address families.
Random selection runs only on NAT admission and uses the existing collision
reservations; retained mappings keep their chosen port. Xtables DNAT/SNAT state
aliases are ORed with ordinary conntrack state using the flow's NAT status.
ACCEPT ends a chain, not a hook; later
base chains may deny it. RETURN applies the base policy. Register comparisons
support EQ, NEQ, LT, LTE, GT and GTE in network-byte order for the declared
operand width. NAT publication uses that same comparison owner; an unresolved
ordered predicate is not treated as a finite set of candidate ports.
`route` OUTPUT chains repeat route selection after a mark/address change and
publish the selected output to later chains. They use the same policy-routing
owner as socket admission; unsupported route-chain hooks fail at installation.
Rule counters and
optional base-chain policy counters retain their values in transactional
snapshots. Cached flow decisions retain counter references for one generation,
without walking rules for each transfer. A base-chain counter applies only when
evaluation reaches its policy, not an explicit ACCEPT/DROP rule. In `auto`,
relay counters measure logical UDP datagrams/TCP chunks and payload bytes.
In `packet`, counters at IP hooks count actual IP packets including headers
and retransmissions. One datagram can reach OUTPUT once, then appear as
multiple fragments at a link. Subscribers do not multiply the rule effects.
TCP REJECT is supported through nft `reject with tcp reset` and revision-zero
xtables REJECT/TCP_RESET for IPv4/IPv6. Admission requires an explicit TCP
predicate in the same rule and a filter INPUT/FORWARD/OUTPUT context. Rejection
returns ECONNREFUSED during logical connection admission; relayed new and
established native streams close with SO_LINGER reset, so peers observe RST
rather than waiting for a DROP timeout. Existing direct streams retain the
ordinary policy-update rule: an update requiring mediation returns EBUSY.
`network_reject` owns typed TCP/ICMP refusals and socket error conversion.
nft ICMP/ICMPv6 unreachable, family-dependent raw ICMP in `inet`, inet `icmpx`, and revision-zero xtables unreachable
targets share that owner. Address/connection admission returns the corresponding
Linux-family errno. Raw codes retain their wire value; `icmpx` uses its explicit
IPv4/IPv6 code translation. On TUN/TAP, the packet owner sends an actual ICMP reply with checksum and
a bounded quote of the original header, including IPv4 options. A retained
packet channel in `auto` uses the relay's generation-cached decision. In
`packet`, each traversal evaluates current filters while retaining the NAT
binding. Incoming, validated ICMP
quotes can complete a pending packet-side TCP connection, including its existing
readiness and `SO_ERROR` path. Tuple and SYN-sequence checks reject unrelated
errors. Responses exclude multicast/broadcast, unspecified sources, corrupt
packets and ICMP errors, with a per-namespace limit of 32 refusals per second.

Managed raw IP sockets support `IP_RECVERR` and `IPV6_RECVERR`. ICMP errors
are matched by the quoted packet, address bindings and interface, independently
of ordinary receive filters. `recvmsg(MSG_ERRQUEUE)` returns the quoted data,
destination and extended error with the reporting address. Local MTU failures
report the link MTU and an unspecified offender. Duplicated descriptors share
the bounded queue (256 KiB including metadata). Reading `SO_ERROR` clears
the pending errno, not the queue. Disabling the option discards the queue.
The queue does not independently wake a native poll or epoll waiter.

The scope is logical socket admission and managed packet transport, not host
ICMP injection. Established native UDP sockets do not have a synthetic ICMP error
queue or asynchronous refusal delivery; a later policy denial can discard their
traffic. Use the packet transport when wire-level error delivery is required.
Ordinary socket read/write remains native; these limitations must not be
described as complete Linux error-queue or host-firewall support.
Logging outside the NFLOG contract, packet queues, dynamic sets,
flowtables, unsupported table flags,
monitoring groups and other netfilter subsystems also return errors, not fake
success. Whole stock firewalld configurations remain uncertified.
The iptables-nft rule-compat attribute is validation metadata, not a packet
predicate; expressions still supply the matches. Revision-zero TCP/UDP
matches become typed transport predicates with inclusive source/destination
port ranges and inversion, without altering nft registers. DNAT/SNAT targets
(revisions 0, 1 and 2)
translate a single address and, for SNAT, a source-port range into the same typed
NAT operation. Revision-zero MASQUERADE and native nft masq use that same range
selection; nft minimum/maximum registers must be initialized. Revision
queries advertise these supported adapters and distinguish an absent extension
(`ENOENT`) from an unsupported revision (`EPROTONOSUPPORT`). This lets clients
negotiate an older supported ABI without misdiagnosing a missing module.
Revision-zero ICMP/ICMPv6 matches retain type/code bounds and inversion;
revision-one `connmark`/`CONNMARK` share the flow's conntrack mark and masked
set/save/restore operations with native nft expressions. Packet and conntrack
marks remain distinct. `SO_MARK` belongs to the logical endpoint, requires guest
CAP_NET_ADMIN and participates in routing; it never sets Android's socket mark.
Changing a TCP mark after retaining a data path returns `EBUSY`. A UDP mark
change validates all retained direct paths before publishing the new mark
and invalidates cached relay decisions. Failure leaves the old mark intact.
`pkttype` and `rpfilter` use the common packet and route model. FIB queries share
that model for address type, output interface/name and interface presence.
The xtables adapter rejects TCP flags/options, NAT address pools, DNAT port
ranges and randomization. Use native nft expressions for TCP flag matching
in packet mode. Rule/chain deletion accepts their dumped metadata but
uses the live handle/reference graph, never the caller's stale use count.

`network_flow` records logical OUTPUT/PREROUTING/FORWARD/POSTROUTING/INPUT steps,
original/translated tuples and reverse established traffic through bridge/veth
topology. Each translating step retains its before/after tuple and hook priority.
Source-port selection runs only during connection admission under the fabric
lock. A bounded port bitmap snapshots live translated and direct tuples, including
pending connects, in both directions in the translating namespace. It preserves
the original port when available, otherwise selects an unused port in the requested
range; exhaustion returns `EADDRNOTAVAIL`. Different remote tuples and protocols
may reuse ports. The existing flow/listener lifetime owns the reservation, so
failure and teardown need no separate NAT allocation registry. Policy updates
retain established bindings; payload IO never searches for a port. Without an
explicit range, source ports retain their privileged/unprivileged class.
These are logical fabric ports; Android-facing carriers retain their separate
native socket allocation, not ownership of arbitrary host source ports.
A native listener's accepted local address remains local for FIB queries in its
owning namespace, even when Android's address is not a guest interface address.
This authority is attached to that flow, not a global address list. DNAT changes
the queried tuple; raw ingress and child namespaces do not inherit ownership.
Revalidation replays the retained mapping between base chains, not before the
entire hook: early raw rules see wire addresses, later filters see translated
addresses. Reverse translation uses the corresponding destination/source NAT
hook priority. A retained flow does not reselect NAT after an allocating rule
changes; filtering still uses the current ruleset. A TCP stream accepted by a
guest server owns both relay legs and survives closing its listening socket.
On last close of an established outgoing socket, the relay drains bytes
already accepted by the carrier before forwarding EOF. An orphaned relay
expires after 60 seconds without progress. Explicit disconnect and pending
connect cancellation do not enter this drain phase.
UDP clients borrow the published socket, and DNAT flows depend on the
publication. Removing that frontend closes its dependent flows; namespace
teardown also retires independent streams in that namespace. The admission generation
also preserves a binding, including no NAT, when rules change before the first
payload. This is flow-level conntrack, not emulation of kernel packet queues or
TCP state tracking.
`network_forward` owns real frontend ports and a lazy epoll reactor,
separately from namespace/ruleset storage. It never retains a guest data OFD.
Native Android loopback-to-loopback connections enter the logical OUTPUT path,
just like guest-local connections, not PREROUTING. Both OUTPUT and INPUT policy
still apply; DNAT cannot silently bypass a local proxy through a private bridge.
Other native arrivals retain PREROUTING. This classification occurs only when
admitting a flow, not on each payload transfer.
Only the bridge gateway with explicit mappings and the routed launch root
with `--publish auto` prepare native listeners for DNAT. Other namespaces
still apply NAT to guest traffic without enumerating or reserving host ports.
NAT publications are inferred from finite PREROUTING/OUTPUT port predicates by abstract evaluation,
not a trial packet with guessed source fields. Unbounded publication is rejected.
Every real flow still evaluates the full predicates, including source addresses.
Port reservations are prepared before ACK; failed encoding/publication rolls
them back. A bound-only TCP socket retains its native reservation while NAT
uses a separate acceptor at that address. Rollback or rule removal closes the
acceptor and restores bind-only state without releasing the port. A real guest
`listen` independently retains acceptance after NAT removal. Both bind-before-NAT
and NAT-before-bind use this common frontend lifetime; no per-application path
or extra per-payload syscall is involved.

In `auto`, direct unfiltered TCP and outgoing native UDP keep native connected IO only when
neither direction has potentially denying hooks. Policy updates evaluate each
retained tuple in both directions, including first-payload and established
states. Unrelated rules do not revoke these streams. Mark/conntrack updates are
evaluated on a private copy, including routes affected by changed marks and
later filters. Denying policy or a mark requiring another transport returns
atomic `EBUSY`: an update cannot retroactively move a kernel stream into a
relay. Topology admission is separate; address activation does not make an
unrelated firewall update retarget a retained native connection. Counters do not change admission, so adding them
does not revoke an existing native stream. They account for observed mediated
traffic, not payload on already native connections; this is not complete kernel
packet accounting. New flows reaching counters use mediation. Each endpoint
retains at most 1024 direct paths until close or disconnect. Relayed flows
retain their original NAT binding, as do direct flows. Adding NAT chains and
counters therefore cannot revoke an existing unmediated flow; non-NAT filter
changes still undergo both-direction admission checks. In `auto`, relayed flows
cache decisions by fabric policy generation and revalidate in both directions
after rules/topology changes. Private UDP uses the same relay even without
filter rules: its queued source identity must survive sending-socket closure.
The retained tuple does not authorize delivery to a reused native port; closed
peers cannot receive new traffic. A listener-to-connected-worker handoff resolves
the eligible receiver again only when the endpoint catalogue changes. Queued
datagrams are never retargeted; queued replies retain their admitted source
tuple after sender close. On disconnect or close the relay can drain up to
16 replies per eligible flow against the old binding before invalidating the
receiver. New ingress resolves a live receiver, even for the former peer.
Addressed UDP reuses its established translation instead of interpreting
NEW/NAT for each send. Removed/down interfaces and
disabled forwarding stop mediated traffic; established direct native IO is not
intercepted by such topology updates.

The reactor handles nonblocking native sockets, backpressure and TCP half-close.
TCP has two 64 KiB buffers per mediated flow. UDP preserves datagrams, queues
temporary EAGAIN up to 64 datagrams/256 KiB per direction, and expires idle
mappings after 30 seconds, including retained identity for unread queued data.
Dormant endpoint-owned carriers retain no active conntrack entry, queued payload
or periodic timer; closing/disconnecting their owners releases them. Multicast
keeps its sender carrier while its fanout mappings expire independently.
Queue exhaustion drops datagrams, never reports a
fake protocol reply. Per-fabric limits are 512 listeners, 1024 mediated TCP
streams and 8192 UDP flows, including dormant carriers. Protocol budgets are
separate: private unicast UDP carriers require no listener slot, and retained
UDP reply identities do not consume TCP's larger-buffer allowance. Admission
never evicts a valid mapping or extends its idle lifetime.
Native descriptor and allocation limits still apply, and storage is allocated
only for admitted flows.
Idle listeners have no polling timer. Weak namespace/event identities avoid
ownership cycles and stale FD-reuse events; namespace/endpoint teardown and
reactor join release all associated resources.

This is flow-level compatibility, not native packet conntrack or a host firewall.
Backing ports remain reachable outside the logical policy. The forwarding
owner requires no host firewall mutation, guest daemon or external service.
The native model tests, stock nft traffic fixture and Podman bridge fixture
separately verify rules, data IO and lifecycle. Docker 29's nftables backend runs
through these same operations with userland-proxy disabled; its explicit
iptables-disabled userland-proxy profile remains a separate comparison.
`AF_BRIDGE` link queries expose bridge ports, hairpin mode and port isolation.
Ethernet forwarding and routed IP flows share the same bridge-port admission:
two isolated ports cannot exchange traffic, while delivery to the bridge host
and non-isolated ports remains available. Retained mediated flows recheck both
directions after policy changes. An update that would revoke an already opened
native direct stream fails atomically with EBUSY; it never reports an unenforced
policy as installed. Ordinary unfiltered, non-isolated streams retain native IO.
Detaching a port or moving it to another namespace clears its bridge settings.

## Namespace-Owned Sysctls

`network_sysctl` supplies the managed namespace's
`ip_unprivileged_port_start`, `ping_group_range`, `ip_local_port_range` and
`ip_forward`, plus per-interface `route_localnet`, `rp_filter`, `src_valid_mark`
and `arp_notify`.
Validated updates share one namespace lock, including overlapping port bounds.
Opening captures the network owner; subsequent setns does not retarget that FD.
Writes require CAP_NET_ADMIN in its user owner, without touching host sysctls.
Host-network views retain native access and errors. Logical unprivileged-port
and ephemeral-range settings also govern routed endpoint allocation. Ping group
configuration does not imply an ICMP transport.
`bridge-nf-call-iptables=1` describes the shared IPv4 bridge filtering path;
disabling this separate hook model is unsupported, not silently accepted.
Forwarding starts enabled in the routed launch root and the bridge's
gateway, not in the bridge guest. New child namespaces default to zero.
The boolean gates external
destination selection through a different routing owner, without blocking that
owner's own connections or intercepting data IO on established streams.
Interface controls resolve a name once to a namespace-local policy lifetime.
Rename retains the open description; deletion or movement out of its owner
yields ENODEV even after the same interface returns. Name reuse cannot redirect
it. Topology rollback restores the prior policy lifetime alongside its values.
`conf/default` initializes newly created interfaces;
`conf/all` participates in ingress policy. Strict and loose reverse-path checks
and loopback-source/destination policy apply at logical routing boundaries,
after PREROUTING. `src_valid_mark` includes the restored packet mark in the
reverse route lookup; the effective value combines `conf/all` and the interface.
Native-endpoint routes resolve live addresses directly; packet transports use
the static-neighbor and dynamic ARP/NDP owners described above.
`arp_notify` does not emit packets onto Android's physical network.

`tcp_keepalive_time`, `tcp_keepalive_intvl` and `tcp_keepalive_probes` belong to
the same namespace owner, with Linux defaults 7200/75/9. Socket creation applies
them to the native TCP description; accepted sockets inherit the listener's
options. Explicit per-socket overrides remain kernel-owned. No additional
read/write interception or retained data FD is introduced.
Changing a default while that namespace retains TCP endpoints returns `EBUSY`:
live propagation requires native description custody, not a cached value that
existing connections ignore. Writing the existing value is allowed. Values
outside the native TCP option domain (1..32767 seconds, 1..127 probes) return
`EOPNOTSUPP`; malformed/overflowing sysctl values return `EINVAL`.
`test_network_endpoint.c` checks namespace independence, native options and
atomic admission; `test_network_sysctl.py` covers proc IO, accepted sockets,
explicit overrides and release under Base and lazy entry.
Mounted proc enumerates only the selected namespace's interfaces and supported
controls. Unknown controls are not implemented.

Rtnetlink veth creation can assign a generated local name and create its peer
directly in a namespace selected by an owned namespace FD. Both endpoints share
one topology transaction, including rollback when response publication fails.
Renaming is independent of cross-namespace move support. IPv4/IPv6 routes retain
prefix, metric, preference, interface/nexthop and lifetime for lookup, queries,
notifications and matching deletion. Multiple routes use longest-prefix and
metric selection within the selected table; rules choose tables independently
of prefix length. Established mediated paths recheck routing on topology changes.
A routing update that would redirect an existing native direct stream fails
atomically with `EBUSY`; payload IO does not acquire a new interception path.

Native rlimits retain the launch identity's real kernel ceilings. Virtual root
does not grant Android CAP_SYS_RESOURCE: requests exceeding a hard limit keep
the kernel's EPERM instead of reporting a fictitious successful increase.
Container launch limits must fit the inherited ceilings; the Podman fixture
records those ceilings and offers an explicit inherited-limit diagnostic mode.

Mounted proc controls are selected on the filesystem worker and retain a live
mount anchor. Readonly policy applies to future opens and already opened writers,
including after lazy detach. Ordinary proc spelling uses the same typed provider
without a logical mount anchor. The common descriptor host supplies dup/fork,
offsets and positional IO; numeric writes at a nonzero offset consume bytes without
changing the value. No additional service thread or per-IO FD is created.

`network_proc` supplies `tcp`, `tcp6`, `udp` and `udp6` through that same proc
descriptor contract. It snapshots only live tracked endpoints belonging to the
selected logical network namespace. Logical addresses, ports and guest owner IDs
come from the endpoint model; the matching native socket inode supplies kernel
state and queue counters. This is not a dump of Android's host sockets. The
socket family selects the table, so an IPv4-mapped IPv6 socket appears only
in `tcp6` or `udp6`, even when routing uses its IPv4 address.

Private Unix loopback carriers have no native IP row. They use the managed
bind/listen/connect state, as do IP sockets when host policy conceals the
native table. For these entries queue, timer and retry counters are zero
and TCP shutdown substates are not observed. A snapshot with no matching IP
carrier does not open a host table. Neither path retains socket descriptions
or intercepts ordinary stream IO for observation.
Unowned terminal entries such as TIME_WAIT sockets are not synthesized.
An open retains its selected namespace across setns; dup shares the offset,
and reading from offset zero refreshes the snapshot. A failed refresh leaves
the previous snapshot intact for nonzero offsets. Unmanaged host networking
keeps the native proc path and its permission failures.

## Namespace-Owned Sysfs

`sysfs_view` retains the network namespace selected at legacy mount or fsopen.
Mount authorization belongs to that network namespace's user owner. The limited
tree contains the selected namespace's `class/net` inventory, relative device/subsystem links,
identity/MTU/flags/operstate/carrier attributes and `fs/cgroup` for separate mounts.
Bridges expose read-only `bridge/stp_state=0`: forwarding has no STP state
machine, and netlink does not accept enabling one. A bridge lists its ports
under `brif`. Each port exposes `master`, `brport/bridge` and read-only
`brport/state` (disabled or forwarding). Detaching and reattaching a port
creates a new membership; the old state descriptor returns `ENODEV`.
`network_model` supplies the same atomic link snapshot to sysfs, ioctl and
netlink, including veth peer indices and operational state. A veth has carrier
only when both ends are up; a bridge needs an active port. Loopback retains
Linux's UNKNOWN state while up. Link-state changes notify affected peers and
bridges through the existing netlink source. Mounted views do not follow the reader's later setns.
Topology revisions refresh names during sysfs lookup/enumeration, without a
background observer or changes to ordinary filesystem paths. Rename preserves
attribute inode identities; removal and namespace moves retire open controls,
even when an interface with the same index later returns. Retired descriptors
retain metadata but return ENODEV for data. Only live links occupy the inventory.

The private name tree supplies stable native inode identities and ordinary
directory enumeration, not attribute data or Android device access. Typed control
files use the common IO/cursor contract; retained mount origins keep both the
tree and network owner alive. Bind/copy/detach share ordinary mount ownership.
Closing the final owner retires the temporary tree. An unknown attribute returns
ENOENT; unimplemented mutations and host-network sysfs return EOPNOTSUPP.
Cross-supervisor export is rejected rather than flattening the provider into a
native bind. No host mount, background refresh or per-read descriptor is needed.
