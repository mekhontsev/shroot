#define _GNU_SOURCE
#include "client_protocol.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void message(unsigned phase, int error) {
    struct shroot_client_message value = {SHROOT_CLIENT_MAGIC, phase, error, 0};
    assert(send(SHROOT_CLIENT_FD, &value, sizeof(value), MSG_NOSIGNAL) == sizeof(value));
}
int main(int argc, char **argv) {
    if (argc==3 && !strcmp(argv[2],"--probe")) {
        puts(argv[1]); puts(argv[2]); return 42;
    }
    assert(argc >= 3 && !strcmp(argv[1], SHROOT_CLIENT_OPTION));
    assert(argc >= 4);
    int owners = atoi(argv[2]);
    for (int i = 0; i < owners; ++i) assert(fcntl(4 + i, F_GETFD) >= 0);
    argv[2] = argv[1]; ++argv; --argc;
    struct shroot_client_message admission;
    assert(recv(SHROOT_CLIENT_FD, &admission, sizeof(admission), 0) == sizeof(admission));
    assert(admission.magic == SHROOT_CLIENT_MAGIC && admission.phase == SHROOT_CLIENT_ADMIT);
    const char *mode = getenv("SHROOT_TEST_MODE");
    if (mode && !strcmp(mode, "missing")) return 0;
    if (mode && !strcmp(mode, "invalid")) {
        message(SHROOT_CLIENT_DONE, -ENOENT); return 1;
    }
    message(SHROOT_CLIENT_BEGIN, 0);
    if (mode && !strcmp(mode, "duplicate")) {
        message(SHROOT_CLIENT_BEGIN, 0); return 0;
    }
    if (mode && !strcmp(mode, "wait")) {
        assert(!write(1, "", 0));
        assert(write(1, "ready\n", 6) == 6);
        for (;;) pause();
    }
    if (mode && !strcmp(mode, "args")) {
        for (int i = 2; i < argc; ++i) puts(argv[i]);
        message(SHROOT_CLIENT_DONE, 0); return 0;
    }
    if (mode && !strcmp(mode, "launch")) {
        int at=!strcmp(argv[2],"library") ? 4 : 2;
        assert(argc>at && !strcmp(argv[at], "exec"));
        close(SHROOT_CLIENT_FD); return 42;
    }
    if (mode && (!strcmp(mode, "retained") || !strcmp(mode, "retained-incomplete"))) {
        char byte=0;
        struct iovec io={&byte,1};
        _Alignas(struct cmsghdr) char control[CMSG_SPACE(sizeof(int))]={0};
        struct msghdr parcel={.msg_iov=&io,.msg_iovlen=1,.msg_control=control,.msg_controllen=sizeof(control)};
        struct cmsghdr *header=CMSG_FIRSTHDR(&parcel);
        header->cmsg_level=SOL_SOCKET; header->cmsg_type=SCM_RIGHTS; header->cmsg_len=CMSG_LEN(sizeof(int));
        int fd=SHROOT_CLIENT_FD; memcpy(CMSG_DATA(header),&fd,sizeof(fd));
        assert(sendmsg(1,&parcel,MSG_NOSIGNAL)==1);
        if (!strcmp(mode,"retained-incomplete")) return 0;
    }
    if (mode && !strcmp(mode, "incomplete")) return 0;
    if (mode && !strcmp(mode, "error")) { message(SHROOT_CLIENT_DONE, -EBUSY); return 1; }
    assert(!strcmp(argv[2], "format"));
    puts("17"); message(SHROOT_CLIENT_DONE, 0); return 0;
}
