#pragma once
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>

/* Internal control response outside the errno and descriptor ranges. */
#define MD_FD_INBOX_REQUIRED (-8193L)
#define MD_FD_CHANNEL_JOIN (UINT64_C(1)<<40) /* outside the five-byte name */
#define MD_INBOX_FLAGS (SOCK_NONBLOCK|SOCK_CLOEXEC)
#define MD_INBOX_TYPE (SOCK_SEQPACKET|MD_INBOX_FLAGS)

/* One-shot, nonblocking Unix handoff. The name only routes the connection;
 * kernel peer credentials authenticate both ends. No open channel survives
 * the handoff. A negative acknowledgement discards any queued right. */
int md_fd_inbox_open(uint64_t *name);
/* An exporting task needs both the route and the expected peer. The
 * listener and the identity of the expected sender stay with the owner. */
struct md_fd_inbox_address { uint64_t name; pid_t recipient; };
int md_fd_inbox_publish(struct md_fd_inbox_address *);
/* A cold scalar receiver publishes a private reply endpoint to a one-shot
 * mailbox. Only the authenticated endpoint receives the application right.
 * If temporary endpoints do not fit, the table owner can lend its turn. */
enum { MD_FD_INBOX_NEEDS_SLOT=1 };
int md_fd_inbox_receiver(uint64_t name,uint64_t *cookie,int *limited);
int md_fd_inbox_mailbox(uint64_t *name);
int md_fd_inbox_deliver(int mailbox,pid_t recipient,uint64_t cookie,int source);
long md_fd_inbox_close(int);
int md_fd_inbox_offer(uint64_t name,pid_t recipient,int source);
/* A single free slot suffices: the connected socket is itself the channel. */
int md_fd_inbox_join(uint64_t name,pid_t recipient);
long md_fd_inbox_name(int listener);
int md_fd_inbox_joined(int listener,pid_t peer,int pair[2]);
int md_fd_inbox_take(int inbox,pid_t sender);
struct md_fd_receipt;
/* Listener-based loans are internal and always close on exec. */
int md_fd_inbox_receive(int inbox,pid_t sender,struct md_fd_receipt *);
int md_fd_inbox_collect(int connection,struct md_fd_receipt *,int cloexec);
/* An already stopped receiver can connect to a supervisor-owned inbox.
 * The owner retains this address and listener through connect completion. */
struct sockaddr_un;
int md_fd_inbox_listen(struct sockaddr_un *,socklen_t *);
int md_fd_inbox_accept(int inbox,pid_t recipient);
int md_fd_inbox_submit(int inbox,pid_t recipient,int source);
