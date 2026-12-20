#ifndef MD_TEST_FD_CUSTODY_H
#define MD_TEST_FD_CUSTODY_H

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

struct custody_transport { int fd; uint64_t cookie; };
static inline uint64_t custody_cookie(int fd) {
    int type=0; socklen_t size=sizeof(type);
    assert(!getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&size) && type==SOCK_SEQPACKET);
    assert(fcntl(fd,F_GETFD)==FD_CLOEXEC && fcntl(fd,F_GETFL)==(O_RDWR|O_NONBLOCK));
    /* A temporary inbox and its accepted endpoint have a bound local name.
     * The channel endpoint is unnamed; its credential-receiving peer can
     * have a kernel-assigned abstract name. */
    struct sockaddr_un addr;
    size=sizeof(addr);
    assert(!getsockname(fd,(struct sockaddr *)&addr,&size) && addr.sun_family==AF_UNIX
        && size==offsetof(struct sockaddr_un,sun_path));
    size=sizeof(addr);
    assert(!getpeername(fd,(struct sockaddr *)&addr,&size) && addr.sun_family==AF_UNIX);
    uint64_t cookie=0; size=sizeof(cookie);
    assert(!getsockopt(fd,SOL_SOCKET,SO_COOKIE,&cookie,&size) && size==sizeof(cookie) && cookie);
    return cookie;
}
struct custody_table { int flags[256]; };
static inline int custody_flags(int fd) {
    int flags=fcntl(fd,F_GETFD);
    assert(flags>=0 || errno==EBADF);
    return flags;
}
static inline void custody_snapshot(struct custody_table *table) {
    for (unsigned i=0;i<sizeof(table->flags)/sizeof(*table->flags);++i)
        table->flags[i]=custody_flags((int)i);
}
/* A successful transfer can establish one table-owned channel. Once observed,
 * the number, cookie and flags must survive reuse and the sender's exit. */
static inline void custody_check(const struct custody_table *table,struct custody_transport *transport,int admit) {
    for (unsigned i=0;i<sizeof(table->flags)/sizeof(*table->flags);++i) {
        int flags=custody_flags((int)i);
        if (table->flags[i]<0 && flags>=0 && (int)i!=transport->fd) {
            if (!admit || transport->fd>=0)
                fprintf(stderr,"unexpected custody fd=%u flags=%#x channel=%d\n",i,flags,transport->fd);
            assert(admit && transport->fd<0);
            transport->cookie=custody_cookie((int)i);
            transport->fd=(int)i;
        }
        if ((int)i!=transport->fd) assert(flags==table->flags[i]);
    }
    if (transport->fd>=0) assert(custody_cookie(transport->fd)==transport->cookie);
}
static inline void custody_release(const struct custody_table *table,struct custody_transport *transport) {
    if (transport->fd<0) return;
    assert(!close(transport->fd));
    transport->fd=-1;
    custody_check(table,transport,0);
}

#endif
