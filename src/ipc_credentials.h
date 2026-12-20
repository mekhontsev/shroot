#ifndef MD_IPC_CREDENTIALS_H
#define MD_IPC_CREDENTIALS_H
#include "ipc_identity.h"
#include "fs_operation.h"
#include "pid_namespace.h"
#include <sys/socket.h>

/* Store-scoped, live IPC metadata. Kernel sockets own data and descriptor
 * lifetimes; this authority owns connection-time identity/format snapshots. */
struct md_ipc_credentials;
struct ucred;
struct sockaddr_un;
struct md_ipc_claim {
    pid_t native;
    int pidfd;
    uint32_t uid, gid;
    unsigned count;
    struct md_pid_number_value numbers[MD_PID_LEVELS];
};
/* Success pins the claimed process; caller closes pidfd. The sender's captured
 * identity authorizes the claim, independently of the subject's credentials. */
int md_ipc_credentials_claim(const struct md_identity *, const struct md_pid_identity *,
    pid_t peer, const struct ucred *, struct md_ipc_claim *);
/* An adapted link's format comes from its creation-time declarations.
 * NATIVE is still a guest agreement (private identity tokens are possible);
 * a link exported to a native process has no agreement at all. */
enum md_ipc_ancillary_transport { MD_IPC_TRANSPORT_NATIVE, MD_IPC_TRANSPORT_ORIGINS_V1 };
/* Connection association, not protocol negotiation or proof that a peer is
 * alive. Opposite sides share a link, including before accept is published.
 * Meaningful only in the same live store authority. Caller holds the captured
 * socket through lookup; failure leaves output unchanged. No FD is retained. */
struct md_ipc_connection { unsigned char link[16]; unsigned side; };
int md_ipc_credentials_connection(struct md_ipc_credentials *, int socket,
    struct md_ipc_connection *);
/* Host-only connection snapshot with an owned live-epoch/store-maintenance pin.
 * No socket or SQLite connection is retained. Zero-initialize, never copy by assignment;
 * release after the last protocol operation using the connection identity. */
struct md_ipc_scope;
struct md_ipc_binding {
    struct md_ipc_connection connection;
    struct md_ipc_scope *scope;
    enum md_ipc_ancillary_transport transport;
    int receive_only;
};
int md_ipc_credentials_bind(struct md_ipc_credentials *, int socket, struct md_ipc_binding *);
/* Immutable only while the caller retains this socket. The association with
 * a peer, unlike its type and cookie, is read at the time of binding. */
struct md_ipc_socket_key { uint64_t cookie; int type; };
int md_ipc_socket_cookie(int socket,uint64_t *);
int md_ipc_socket_identify(int socket,struct md_ipc_socket_key *);
int md_ipc_carrier_cookie(int socket,uint64_t *);
/* Classify a retained descriptor once. Only mixed-format incoming rights
 * need packet inspection. A candidate is not an authenticated message. */
enum md_ipc_right { MD_IPC_RIGHT_OTHER, MD_IPC_RIGHT_SOCKET, MD_IPC_RIGHT_PACKET };
int md_ipc_right_classify(int fd,int inspect);
/* Both cookies come from the same successful AF_UNIX creation, under
 * its table turn, or from the worker's retained socket descriptions. */
int md_ipc_credentials_pair(struct md_ipc_credentials *,const struct md_identity *,
    const struct md_pid_identity *,pid_t,const uint64_t cookies[2]);
int md_ipc_credentials_bind_key(struct md_ipc_credentials *,const struct md_ipc_socket_key *,
    struct md_ipc_binding *);
/* An addressed datagram selects the receiving endpoint, not the sender's
 * connected peer. A pathname anchor names the exact bound inode. */
int md_ipc_credentials_destination(struct md_ipc_credentials *,const struct sockaddr_un *,
    socklen_t,int anchor,struct md_ipc_binding *);
/* The vector owner passes only private packet candidates to MESSAGE_READ. */
int md_ipc_credentials_message(struct md_ipc_credentials *,const struct md_ipc_binding *,
    const struct md_identity *,const struct md_pid_identity *,const struct md_fs_request *,struct md_fs_result *);
/* Crossing an unadapted boundary latches actual UNIX socket cookies native-only.
 * Only outbound rights can commit a not-yet-bound pair to native IO. The first
 * binding on either side bars export, even after the queue drains. A failed
 * or cancelled send cannot undo exposure. No descriptors are retained. */
int md_ipc_credentials_import(struct md_ipc_credentials *, const int *fds, unsigned count);
/* Captured Unix sockets already classified during mixed-message decoding. */
int md_ipc_credentials_import_keys(struct md_ipc_credentials *,const uint64_t *cookies,unsigned count);
int md_ipc_credentials_export(struct md_ipc_credentials *, const int *fds, unsigned count);
/* Capture before forking the initial guest. It retains these sockets until
 * admission completes; known runtime agreements survive internal exec/launch.
 * Unknown inherited sockets can never acquire an adapted protocol later. */
struct md_ipc_inherited { uint64_t *cookies; unsigned count; };
int md_ipc_inherited_capture(struct md_ipc_inherited *);
int md_ipc_credentials_inherit(struct md_ipc_credentials *, const struct md_ipc_inherited *);
void md_ipc_inherited_release(struct md_ipc_inherited *);
/* No allocation, FD duplication or SQL. Both bindings pin the live epoch;
 * matching retained store identities therefore refer to that same epoch. */
int md_ipc_binding_copy(struct md_ipc_binding *, const struct md_ipc_binding *);
int md_ipc_binding_same_scope(const struct md_ipc_binding *, const struct md_ipc_binding *);
void md_ipc_binding_release(struct md_ipc_binding *);
enum md_ipc_operation {
    MD_IPC_LISTEN_BEGIN = 1, MD_IPC_LISTEN_END, MD_IPC_CONNECT_BEGIN,
    MD_IPC_CONNECT_END, MD_IPC_ACCEPT, MD_IPC_PAIR,
    MD_IPC_MESSAGE_CREATE, MD_IPC_MESSAGE_READ, MD_IPC_MESSAGE_SENDER, MD_IPC_BIND
};
/* Offer applies only to new listeners/connections/pairs; opening another owner
 * cannot upgrade an existing connection. NATIVE adds no data-path work.
 * A transport agreement does not authenticate a message's custodian. */
int md_ipc_credentials_open(const char *store, enum md_ipc_ancillary_transport offer,
    struct md_ipc_credentials **);
void md_ipc_credentials_close(struct md_ipc_credentials *);
/* Worker-owned, event-driven retirement of process-local typed FD custody. */
int md_ipc_credentials_pollfd(const struct md_ipc_credentials *);
int md_ipc_credentials_dispatch(struct md_ipc_credentials *);
/* A bound pathname belongs to the live socket, not the caller's current mount
 * tree. Record its private kernel endpoint once; lookup survives namespace
 * changes, unlink and socket activation without retaining a socket FD. */
int md_ipc_socket_path_publish(struct md_ipc_credentials *,const char *endpoint,const char *path);
/* A private peer maps to the empty string (unnamed), not an abstract
 * address containing one NUL. Unregistered names return -ENOENT. */
int md_ipc_visible_name(struct md_ipc_credentials *,const char *endpoint,char *,size_t);
void md_ipc_credentials_execute(struct md_ipc_credentials *, const struct md_identity *, const struct md_pid_identity *,
    const struct md_fs_request *, struct md_fs_result *, const struct md_fs_output *);
#endif
