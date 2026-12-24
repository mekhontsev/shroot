#define _GNU_SOURCE
#include "ipc_capsule.h"
#include "file_write.h"
#include "ipc_scope.h"
#include "private_tree.h"
#include "fd_bundle.h"
#include "fs_origin_transfer.h"
#include "descriptor_inode.h"
#include "fifo_description.h"
#include "descriptor_parcel.h"
#include "fs_wire.h"
#include <errno.h>
#include <fcntl.h>
#include <mbedtls/constant_time.h>
#include <mbedtls/md.h>
#include <mbedtls/platform_util.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include "host_random.h"
#include <sys/stat.h>
#include <unistd.h>

enum { MAGIC=0x4d444643, VERSION=4, KEY_BYTES=32,
    PORTABLE=0, LOCAL=1, PORTABLE_TYPED=2 };
struct capsule {
    uint32_t magic, version, metadata;
    uint16_t kind, truncated;
    struct md_fd_message_route route;
    unsigned char tag[KEY_BYTES];
};
struct md_ipc_capsules {
    struct md_ipc_binding scope;
    struct md_fs_origin_imports *imports;
    unsigned char key[KEY_BYTES];
};
static int create_epoch_key(int dir,unsigned char *key) {
    /* The gate has one writer. Discard only an unpublished predecessor. */
    if (unlinkat(dir,"auth.pending",0) && errno!=ENOENT) return -errno;
    int error=md_random_bytes(key,KEY_BYTES);
    if (error) return error;
    int fd=openat(dir,"auth.pending",O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
    if (fd<0) return -errno;
    struct stat identity;
    if (fstat(fd,&identity)) {
        error=-errno;
        md_discard_open_file(dir,"auth.pending",fd);
        return error;
    }
    error=md_file_write_close(fd,key,KEY_BYTES);
    return md_publish_closed_file(dir,"auth.pending",&identity,dir,"auth",error);
}
static int load_epoch_key(int dir,unsigned char *key) {
    int fd=openat(dir,"auth",O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if (fd<0) return errno==ENOENT ? create_epoch_key(dir,key) : -errno;
    struct stat st;
    int error=0;
    if (fstat(fd,&st)) error=-errno;
    else if (!S_ISREG(st.st_mode) || st.st_size!=KEY_BYTES || st.st_uid!=getuid()
            || (st.st_mode&0077)) error=-EPROTO;
    for (size_t used=0;!error && used<KEY_BYTES;) {
        ssize_t n=read(fd,key+used,KEY_BYTES-used);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) error=n<0 ? -errno : -EIO;
        else used+=(size_t)n;
    }
    close(fd);
    return error;
}
static int epoch_key(const struct md_ipc_scope *scope, unsigned char *key) {
    int dir=openat(scope->root,"ipc",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if (dir<0) return -errno;
    int gate=openat(dir,"gate",O_RDWR|O_CLOEXEC|O_NOFOLLOW);
    /* EVENT_WAIT: the existing epoch metadata gate releases; interruption fails
     * admission. No IPC message or application table turn is held here. */
    int error=gate<0 || flock(gate,LOCK_EX) ? -errno : load_epoch_key(dir,key);
    if (gate>=0) close(gate);
    close(dir); return error;
}
static int selected(const struct md_ipc_binding *b) {
    if (!b || !b->scope || b->connection.side>1) return -EINVAL;
    return b->transport==MD_IPC_TRANSPORT_ORIGINS_V1 ? 0 : -ENOTSUP;
}
static int binding(struct md_ipc_capsules *s, const struct md_ipc_binding *b) {
    if (!s) return -EINVAL;
    int error=selected(b);
    if (!error && !md_ipc_binding_same_scope(&s->scope,b)) error=-EXDEV;
    return error;
}
int md_ipc_capsules_new(const struct md_ipc_binding *b, struct md_ipc_capsules **out) {
    if (!out || *out) return -EINVAL;
    int error=selected(b);
    if (error) return error;
    struct md_ipc_capsules *s=calloc(1,sizeof(*s));
    if (!s) return -ENOMEM;
    error=md_ipc_binding_copy(&s->scope,b);
    if (!error) error=epoch_key(b->scope,s->key);
    if (error) md_ipc_capsules_free(s); else *out=s;
    return error;
}
void md_ipc_capsules_free(struct md_ipc_capsules *s) {
    if (!s) return;
    md_fs_origin_imports_free(s->imports);
    md_ipc_binding_release(&s->scope);
    mbedtls_platform_zeroize(s->key,sizeof(s->key)); free(s);
}
static int authenticate(struct md_ipc_capsules *s, const struct capsule *p, unsigned char *tag) {
    int r=mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),s->key,sizeof(s->key),
        (const unsigned char *)p,offsetof(struct capsule,tag),tag);
    return r ? (r==MBEDTLS_ERR_MD_ALLOC_FAILED ? -ENOMEM : -EIO) : 0;
}
static unsigned metadata_rights(const struct capsule *p) {
    return p->kind==LOCAL ? 1 : p->metadata;
}
static unsigned direct_rights(const struct capsule *p) {
    unsigned n=p->route.count+metadata_rights(p)+1;
    return n<=MD_FD_RECEIPT_MAX ? n : 0;
}
int md_ipc_capsules_publish(struct md_ipc_capsules *s, const struct md_ipc_binding *b,
        const char *launch, struct md_fd_message *message, const int *fds, unsigned count, int *out) {
    if (!message || !fds || (!count && !md_fd_message_truncated(message))
            || count!=md_fd_message_count(message) || !out || *out>=0) return -EINVAL;
    int error=binding(s,b);
    int local=0, anonymous=0, anchored=0, published=0, lifetime[2]={-1,-1};
    struct md_fd_object *const *origins=md_fd_message_origins(message);
    struct md_mount_namespace *views[MD_FD_RECEIPT_MAX]; unsigned checked=0;
    for (unsigned i=0;!error && i<count;++i) {
        if (fds[i]<0) error=-EBADF;
        else if (origins[i]) {
            int fifo=md_fifo_description_is(origins[i]);
            if (fifo) anonymous=1;
            struct md_fs_anchor *anchor=md_fs_anchor_from_object(origins[i]);
            if (anchor) anchored=1;
            /* A typed provider's placement is not its native carrier inode.
             * Keep its exact authority in local custody, never flatten it into
             * a portable path. FIFO descriptions have their own wire format. */
            if (anchor && origins[i]!=md_fs_anchor_object(anchor) && !fifo
                    && !origins[i]->type->portable_origin) local=1;
            else if (anchor) {
                error=md_fs_anchor_check_fd(anchor,fds[i]);
                struct md_mount_namespace *view=md_fs_anchor_view(anchor);
                if (!error && !local && view) {
                    unsigned v=0; while (v<checked && views[v]!=view) ++v;
                    if (v==checked) views[checked++]=view;
                }
            }
            else if (md_descriptor_inode_is(origins[i])) anonymous=1;
            else if (!md_fd_message_exports_native(message,i)) local=1;
        }
    }
    int pair[2]={-1,-1}, rights[2]={-1,-1};
    struct md_fs_origin_parcel parcel={0};
    struct capsule p={.magic=MAGIC,.version=VERSION,.truncated=md_fd_message_truncated(message)};
    if (!error && socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_NONBLOCK|SOCK_CLOEXEC,0,pair)) error=-errno;
    if (!error) error=md_fd_message_bind(message,b,launch);
    if (!error) error=md_fd_message_issue(message,pair[1]);
    if (!error) error=md_fd_message_route(message,&p.route);
    /* A vector of plain native descriptions has no filesystem metadata.
     * The carrier still authenticates its route and pins the same epoch. */
    if (!error && !local && (anchored || anonymous)) {
        p.kind=anonymous ? PORTABLE_TYPED : PORTABLE;
        error=anonymous ? md_descriptor_parcel_export(message,fds,&parcel) : md_fs_origin_export(message,&parcel);
        /* A successful export already validated each live graph. Only on
         * failure distinguish a local-only layout from an export error. */
        for (unsigned i=0;error==-EOPNOTSUPP && i<checked;++i) {
            int check=md_mount_graph_check_export(views[i]);
            if (check==-EOPNOTSUPP) { local=1; error=0; }
            else if (check) error=check;
        }
    }
    if (!error && local) {
        if (!b->scope->local_messages) error=md_fd_messages_new(&b->scope->local_messages);
        if (!error && pipe2(lifetime,O_CLOEXEC|O_NONBLOCK)) error=-errno;
        if (!error) error=md_fd_messages_hold_issued(b->scope->local_messages,message,lifetime[0]);
        if (!error) { lifetime[0]=-1; published=1; p.kind=LOCAL; }
    }
    p.metadata=parcel.count;
    unsigned direct=direct_rights(&p);
    if (!error) error=authenticate(s,&p,p.tag);
    if (!error && !direct) error=md_fd_bundle_pack(fds,count,&rights[0]);
    if (!error && !direct && p.metadata) error=md_fd_bundle_pack(parcel.fd,parcel.count,&rights[1]);
    if (!error && !direct && local) { rights[1]=lifetime[1]; lifetime[1]=-1; }
    int pin=error ? -1 : md_ipc_scope_pin(s->scope.scope);
    if (!error && pin<0) error=pin;
    if (!error) {
        /* Queued duplicates retain both the key's epoch and maintenance gate,
         * even for wholly unknown origins and after every supervisor exits. */
        int flat[MD_FD_RECEIPT_MAX];
        unsigned used=1+!!metadata_rights(&p);
        if (direct) {
            memcpy(flat,fds,count*sizeof(*flat)); used=count;
            if (local) flat[used++]=lifetime[1];
            else if (p.metadata) { memcpy(flat+used,parcel.fd,parcel.count*sizeof(*flat)); used+=parcel.count; }
        } else memcpy(flat,rights,used*sizeof(*flat));
        flat[used++]=pin;
        long n=md_fs_send_fds(pair[0],&p,sizeof(p),flat,used);
        if (n!=sizeof(p)) error=n<0 ? (int)n : -EPROTO;
    }
    for (unsigned i=0;i<2;++i) if (rights[i]>=0) close(rights[i]);
    for (unsigned i=0;i<2;++i) if (lifetime[i]>=0) close(lifetime[i]);
    md_fs_origin_parcel_close(&parcel);
    if (pair[0]>=0) close(pair[0]);
    if (error) {
        if (pair[1]>=0) close(pair[1]);
        if (published) md_fd_messages_withdraw(b->scope->local_messages,message);
    }
    else *out=pair[1];
    return error;
}
static int verify(struct md_ipc_capsules *s, const struct md_ipc_binding *b,
        int carrier, const struct capsule *p) {
    if (p->magic!=MAGIC || p->version!=VERSION || p->kind>PORTABLE_TYPED
            || (p->kind==LOCAL && p->metadata) || (p->kind==PORTABLE_TYPED && !p->metadata)
            || p->metadata>MD_FS_ORIGIN_MAX_RIGHTS || p->route.magic!=MD_FD_ROUTE_MAGIC
            || p->route.version!=MD_FD_ROUTE_VERSION || p->truncated>1
            || (!p->route.count && (!p->truncated || p->kind!=PORTABLE || p->metadata))
            || p->route.count>MD_FD_RECEIPT_MAX) return -EPROTO;
    uint64_t cookie;
    int error=md_ipc_socket_cookie(carrier,&cookie);
    if (error) return error;
    if (cookie!=p->route.cookie
            || p->route.side!=b->connection.side
            || memcmp(p->route.link,b->connection.link,sizeof(p->route.link))) return -EXDEV;
    unsigned char tag[KEY_BYTES];
    error=authenticate(s,p,tag);
    if (!error && mbedtls_ct_memcmp(tag,p->tag,sizeof(tag))) error=-EACCES;
    mbedtls_platform_zeroize(tag,sizeof(tag)); return error;
}
/* Direct fields are already owned by the validated packet peek. */
static int take_vector(int *rights,unsigned count,int *out,int direct) {
    if (!direct) return md_fd_bundle_peek(*rights,count,out);
    for (unsigned i=0;i<count;++i) { out[i]=rights[i]; rights[i]=-1; }
    return 0;
}
int md_ipc_capsules_receive(struct md_mount_namespace *local_view,
        struct md_ipc_capsules *s, const struct md_ipc_binding *b,
        int carrier, struct md_received_fds **out) {
    if (!out || *out) return -EINVAL;
    int error=binding(s,b);
    if (error) return error;
    struct capsule p={0}, observed={0};
    /* Inspect packet bytes and full length without receiving ancillary rights. */
    ssize_t n=recv(carrier,&p,sizeof(p),MSG_PEEK|MSG_DONTWAIT|MSG_TRUNC);
    /* Readiness may describe a queued accept rather than a packet. Only
     * named datagrams allow ordinary rights alongside private carriers. */
    if (b->receive_only && ((n<0 && (errno==ENOTSOCK || errno==EAGAIN || errno==EINVAL || errno==ENOTCONN))
            || (n>=0 && (n<(ssize_t)sizeof(p.magic) || p.magic!=MAGIC)))) return -ENODATA;
    if (n<0) return -errno;
    if (n!=sizeof(p)) return -EPROTO;
    error=verify(s,b,carrier,&p);
    if (error) return error;
    unsigned direct=direct_rights(&p), expected=direct ? direct : 2+!!metadata_rights(&p);
    int rights[MD_FD_RECEIPT_MAX]; unsigned installed=0;
    n=md_fs_peek_fds(carrier,&observed,sizeof(observed),rights,expected,&installed);
    if (n<0) return (int)n;
    if (n!=sizeof(p) || installed!=expected || memcmp(&observed,&p,sizeof(p))) error=-ESTALE;
    struct md_received_fds *received=NULL;
    struct md_fs_origin_parcel parcel={0};
    struct md_fs_origin_vector *vector=NULL;
    struct md_fd_message *local=NULL;
    if (!error && p.kind==LOCAL) {
        error=md_fd_messages_claim(b->scope->local_messages,b,carrier,&p.route,&local);
        if (error==-ENODATA) error=-EXDEV;
    }
    if (!error && p.metadata) {
        parcel.fd=malloc(p.metadata*sizeof(int));
        if (!parcel.fd) error=-ENOMEM;
    }
    if (!error && p.metadata) {
        error=take_vector(rights+(direct ? p.route.count : 1),p.metadata,parcel.fd,direct);
        if (!error) parcel.count=p.metadata;
    }
    if (!error && p.metadata && !s->imports) error=md_fs_origin_imports_new(b->scope->root,&s->imports);
    if (!error) error=md_received_fds_reserve(&received,p.route.count ? p.route.count : 1);
    if (!error) {
        error=take_vector(rights,p.route.count,received->fds,direct);
        if (!error) { received->count=p.route.count; received->truncated=p.truncated; }
    }
    if (!error && p.kind==PORTABLE && p.metadata)
        error=md_fs_origin_import(local_view,s->imports,&p.route,&parcel,received,&vector);
    if (!error && p.kind==PORTABLE_TYPED) error=md_descriptor_parcel_import(local_view,s->imports,&p.route,&parcel,received);
    if (!error && (p.kind==LOCAL || (p.kind==PORTABLE && p.metadata))) {
        unsigned count=local ? md_fd_message_count(local) : md_fs_origin_vector_count(vector);
        if (count!=p.route.count) error=-EPROTO;
        struct md_fs_anchor *const *entries=md_fs_origin_vector_entries(vector);
        struct md_fd_object *objects[MD_FD_RECEIPT_MAX];
        for (unsigned i=0;!error && i<count;++i) {
            objects[i]=local ? md_fd_message_origins(local)[i] : md_fs_anchor_object(entries[i]);
            struct md_fs_anchor *anchor=local ? md_fs_anchor_from_object(objects[i]) : NULL;
            if (anchor && (objects[i]==md_fs_anchor_object(anchor) || md_fifo_description_is(objects[i])))
                error=md_fs_anchor_check_fd(anchor,received->fds[i]);
        }
        if (!error) error=md_received_fds_annotate(received,objects,count);
    }
    md_fd_message_release(local);
    md_fs_origin_vector_free(vector);
    md_fs_origin_imports_collect(s->imports);
    md_fs_origin_parcel_close(&parcel);
    for (unsigned i=0;i<installed;++i) if (rights[i]>=0) close(rights[i]);
    if (error) md_received_fds_release(received); else *out=received;
    return error;
}
