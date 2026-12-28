#ifndef SHROOT_LAUNCH_USAGE_H
#define SHROOT_LAUNCH_USAGE_H

#include <stdio.h>
#include "launch_options.h"

static inline void shroot_launch_usage(FILE *out) {
    fputs("Launch options:\n"
        "  --user current|UID[:GID]|NAME[:GROUP]   --hostname NAME\n"
        "  --cwd PATH   --env KEY=VALUE   --path-prefix PATH\n"
        "  --entrypoint PROGRAM (run only)\n"
        "  " MD_EXIT_WITH_COMMAND "   terminate remaining descendants when the command exits\n"
        "  --network host|none|bridge|routed   --dns IP\n"
        "  --network-stack auto|packet  (packet requires a managed network)\n"
        "  --subnet CIDR   --gateway IP   --ip IPv4   --ip6 IPv6\n"
        "  -p, --publish [IP:]HOST_PORT:GUEST_PORT[/tcp|/udp] (bridge only)\n"
        "  -p, --publish auto  Publish eligible root sockets and DNAT ports on the host (routed only)\n"
        "  --bind HOST GUEST          --bind-ro HOST GUEST  (regular file or directory)\n"
        "  --bind-create HOST GUEST   --bind-ro-create HOST GUEST\n"
        "  --bind-store-ro STORE GUEST\n"
        "  --bind-fuse SOCKET GUEST   --bind-fuse-ro SOCKET GUEST\n"
        "Unix connect routes (guest address first; HOST_NAME is abstract):\n"
        "  --socket-host-path GUEST_PATH HOST_PATH  (absolute filesystem paths)\n"
        "  --socket-path GUEST_PATH HOST_NAME\n"
        "  --socket-abstract GUEST_NAME HOST_NAME\n"
        "  --socket-resource-path GUEST_PATH HOST_NAME\n"
        "  --socket-resource-abstract GUEST_NAME HOST_NAME\n"
        "Integration and diagnostics:\n"
        "  --owner-fd FD   --gamepad-endpoint ENDPOINT\n"
        "  --usb-provider ENDPOINT   attach USB devices via an abstract Unix socket\n"
        "  --render-provider ENDPOINT   enable a local render queue on the virtual DRM node\n"
        "  --statistics   --diagnostics   --diagnostics=signals\n", out);
}
#endif
