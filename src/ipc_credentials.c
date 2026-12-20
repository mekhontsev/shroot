#define _GNU_SOURCE
#include "ipc_credentials.h"
#include "ipc_socket_name.h"
#include "descriptor_path.h"
#include "path_number.h"
#include "host_random.h"
#include "socket_abi.h"
#include "socket_endpoint.h"
#include "fd_messages.h"
#include "fd_bundle.h"
#include "ipc_scope.h"
#include "storage_database.h"
#include "sealed_manifest.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sqlite3.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

/* Private states of connections.transport, never returned as a binding.
 * Both rows of a socketpair leave the offered state in one indexed update.
 * Peer IDs remain authoritative whichever operation wins the metadata gate. */
enum { PAIR_OFFER_NATIVE=-1, PAIR_OFFER_ORIGINS=-2, PAIR_EXTERNAL=-3 };
enum lookup {
    NATIVE, PEER, CONNECTION, DESTINATION_NAME, DESTINATION_INODE,
    EXPOSE, MARK_NATIVE, MARK_PAIR, SELECT_PAIR, SAVE_CONNECTION,
    SOCKET_PATH, HIDDEN_PEER, LOOKUP_COUNT
};
struct md_ipc_credentials {
    sqlite3 *db;
    sqlite3_stmt *queries[LOOKUP_COUNT];
    struct md_ipc_scope *scope;
    int gate, directory;
    enum md_ipc_ancillary_transport offer;
};
struct snapshot { struct md_ipc_identity ids; uint32_t process_count; uint32_t groups[]; };
static int sql(int rc) { return md_database_result(rc); }
static int statement(struct md_ipc_credentials *s, const char *text, sqlite3_stmt **q) {
    return md_database_error(s->db,sqlite3_prepare_v2(s->db, text, -1, q, NULL));
}
static int execute(struct md_ipc_credentials *s, const char *text) {
    return md_database_error(s->db,sqlite3_exec(s->db, text, NULL, NULL, NULL));
}
/* One worker per connection. Reuse the program, never its results or read
 * transaction: every lookup resets before releasing the metadata gate. */
static int lookup(struct md_ipc_credentials *s,enum lookup slot,sqlite3_stmt **q) {
    static const char *const queries[LOOKUP_COUNT]={
        [NATIVE]="SELECT 1 FROM native_sockets WHERE cookie=?1",
        [PEER]="SELECT peer,valid FROM connections WHERE cookie=?1",
        [CONNECTION]=("SELECT link,transport,valid,side,0 FROM connections WHERE cookie=?1 "
            "UNION ALL SELECT link,transport,1,1,1 FROM datagrams WHERE cookie=?1 LIMIT 1"),
        [DESTINATION_NAME]="SELECT link,transport FROM datagrams WHERE name=?1",
        [DESTINATION_INODE]="SELECT link,transport FROM datagrams WHERE device=?1 AND inode=?2",
        [SOCKET_PATH]="SELECT path FROM socket_paths WHERE endpoint=?1",
        [HIDDEN_PEER]="SELECT 1 FROM connections WHERE name=?1 AND hidden=1 LIMIT 1",
        [EXPOSE]=("SELECT transport,link FROM connections WHERE cookie=?1 AND valid>=0 "
            "UNION ALL SELECT NULL,NULL FROM endpoints WHERE cookie=?1 "
            "UNION ALL SELECT NULL,NULL FROM datagrams WHERE cookie=?1 LIMIT 1"),
        [MARK_NATIVE]="INSERT OR IGNORE INTO native_sockets VALUES(?1)",
        [MARK_PAIR]="INSERT INTO native_sockets SELECT cookie FROM connections WHERE link=?1",
        [SELECT_PAIR]="UPDATE connections SET transport=?3 WHERE link=?1 AND transport=?2 AND valid=1",
        [SAVE_CONNECTION]=("INSERT INTO connections VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12) "
            "ON CONFLICT(cookie) DO UPDATE SET name=excluded.name,identity=excluded.identity,peer=excluded.peer,"
            "endpoint=excluded.endpoint,revision=excluded.revision,hidden=excluded.hidden,valid=excluded.valid,"
            "link=excluded.link,side=excluded.side,transport=excluded.transport,type=excluded.type WHERE connections.valid<>1"),
    };
    if (!s->queries[slot]) {
        int r=statement(s,queries[slot],&s->queries[slot]);
        if (r) return r;
    }
    *q=s->queries[slot];
    return 0;
}
static int lookup_row(sqlite3_stmt *q,int missing) {
    int step=md_database_step(q);
    if (step<0) return step;
    return step==SQLITE_ROW ? 0 : missing;
}
static int cookie_row(struct md_ipc_credentials *s,enum lookup slot,uint64_t key,sqlite3_stmt **q) {
    int r=lookup(s,slot,q);
    if (!r) r=sql(sqlite3_bind_int64(*q,1,(sqlite3_int64)key));
    return r ? r : lookup_row(*q,-ENODATA);
}
static int transport_value(sqlite3_int64 value,enum md_ipc_ancillary_transport *out) {
    if (value!=MD_IPC_TRANSPORT_NATIVE && value!=MD_IPC_TRANSPORT_ORIGINS_V1) return -EPROTO;
    *out=(enum md_ipc_ancillary_transport)value;
    return 0;
}
static int read_transport(sqlite3_stmt *q,int column,enum md_ipc_ancillary_transport *out) {
    if (sqlite3_column_type(q,column)!=SQLITE_INTEGER) return -EPROTO;
    return transport_value(sqlite3_column_int64(q,column),out);
}
static int read_link(sqlite3_stmt *q,int column,struct md_ipc_connection *connection) {
    if (sqlite3_column_type(q,column)!=SQLITE_BLOB
            || sqlite3_column_bytes(q,column)!=sizeof(connection->link)) return -EPROTO;
    memcpy(connection->link,sqlite3_column_blob(q,column),sizeof(connection->link));
    return 0;
}
static int read_route(sqlite3_stmt *q,int column,struct md_ipc_connection *connection,
        enum md_ipc_ancillary_transport *transport) {
    int error=read_link(q,column,connection);
    return error ? error : read_transport(q,column+1,transport);
}
void md_ipc_credentials_close(struct md_ipc_credentials *s) {
    if (!s) return;
    if (s->scope) {
        struct md_fd_messages *messages=s->scope->local_messages;
        s->scope->local_messages=NULL;
        md_fd_messages_free(messages);
    }
    for (unsigned i=0;i<LOOKUP_COUNT;++i) sqlite3_finalize(s->queries[i]);
    if (s->db) sqlite3_close(s->db);
    if (s->directory>=0) close(s->directory);
    md_ipc_scope_release(s->scope);
    if (s->gate >= 0) close(s->gate);
    free(s);
}
int md_ipc_credentials_pollfd(const struct md_ipc_credentials *s) {
    return s && s->scope ? md_fd_messages_fd(s->scope->local_messages) : -1;
}
int md_ipc_credentials_dispatch(struct md_ipc_credentials *s) {
    return s && s->scope ? md_fd_messages_dispatch(s->scope->local_messages) : 0;
}
int md_ipc_credentials_open(const char *store, enum md_ipc_ancillary_transport offer,
        struct md_ipc_credentials **out) {
    if (!store || !out || (offer!=MD_IPC_TRANSPORT_NATIVE && offer!=MD_IPC_TRANSPORT_ORIGINS_V1))
        return -EINVAL;
    struct md_ipc_credentials *s = calloc(1, sizeof(*s));
    if (!s) return -ENOMEM;
    s->gate = s->directory = -1;
    s->offer = offer;
    s->scope=calloc(1,sizeof(*s->scope));
    if (!s->scope) { free(s); return -ENOMEM; }
    atomic_init(&s->scope->refs,1); atomic_init(&s->scope->pin,-1); s->scope->lease=s->scope->root=-1;
    int root = open(store, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW), dir = -1;
    int r = root < 0 ? -errno : 0;
    s->scope->root=root;
    if (!r && flock(root,LOCK_SH|LOCK_NB)) r=errno==EWOULDBLOCK ? -EBUSY : -errno;
    struct stat opened, named;
    if (!r && (fstat(root,&opened) || lstat(store,&named) || !opened.st_nlink
            || opened.st_dev!=named.st_dev || opened.st_ino!=named.st_ino)) r=-ESTALE;
    if (!r) { s->scope->device=opened.st_dev; s->scope->inode=opened.st_ino; }
    if (!r && mkdirat(root, "ipc", 0700) && errno != EEXIST) r = -errno;
    if (!r && (dir = openat(root, "ipc", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)) < 0) r = -errno;
    if (!r && (s->gate = openat(dir, "gate", O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600)) < 0) r = -errno;
    /* EVENT_WAIT: current metadata transaction releases its gate; syscall
     * interruption fails admission before any snapshot is published. */
    if (!r && flock(s->gate, LOCK_EX)) r = -errno;
    if (!r && (s->scope->lease = openat(dir, "live", O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600)) < 0) r = -errno;
    int first = !r && !flock(s->scope->lease, LOCK_EX | LOCK_NB);
    if (!r && !first && errno != EWOULDBLOCK) r = -errno;
    s->directory=dir;
    if (!r) r=md_database_open(dir,"credentials.db",first,&s->db);
    if (!r && first && unlinkat(dir,"auth",0) && errno!=ENOENT) r=-errno;
    if (!r && first && unlinkat(dir,"auth.pending",0) && errno!=ENOENT) r=-errno;
    if (!r) r=execute(s,first ? "PRAGMA journal_mode=WAL;PRAGMA synchronous=NORMAL" : "PRAGMA synchronous=NORMAL");
    if (!r && first) r = execute(s,
        "BEGIN;DROP TABLE IF EXISTS endpoints;DROP TABLE IF EXISTS connections;DROP TABLE IF EXISTS messages;"
        "DROP TABLE IF EXISTS native_sockets;DROP TABLE IF EXISTS datagrams;DROP TABLE IF EXISTS socket_paths;"
        "CREATE TABLE IF NOT EXISTS endpoints(name BLOB,cookie INTEGER,revision INTEGER,identity BLOB,ready INTEGER,transport INTEGER NOT NULL,type INTEGER NOT NULL,PRIMARY KEY(name,type));"
        "CREATE TABLE IF NOT EXISTS connections(cookie INTEGER PRIMARY KEY,name BLOB,identity BLOB,peer BLOB,endpoint BLOB,revision INTEGER,hidden INTEGER,valid INTEGER,link BLOB,side INTEGER,transport INTEGER NOT NULL,type INTEGER);"
        "CREATE INDEX IF NOT EXISTS connection_name ON connections(name,type);"
        "CREATE INDEX IF NOT EXISTS connection_link ON connections(link,side);"
        "CREATE INDEX IF NOT EXISTS endpoint_cookie ON endpoints(cookie);"
        "CREATE TABLE IF NOT EXISTS datagrams(name BLOB PRIMARY KEY,cookie INTEGER UNIQUE,device INTEGER,inode INTEGER,link BLOB,transport INTEGER NOT NULL);"
        "CREATE INDEX datagram_inode ON datagrams(device,inode) WHERE inode IS NOT NULL;"
        "CREATE TABLE IF NOT EXISTS native_sockets(cookie INTEGER PRIMARY KEY);"
        "CREATE TABLE IF NOT EXISTS socket_paths(endpoint TEXT PRIMARY KEY,path TEXT NOT NULL);"
        "CREATE TABLE IF NOT EXISTS messages(nonce BLOB PRIMARY KEY,link BLOB,device INTEGER,inode INTEGER,pid INTEGER,uid INTEGER,gid INTEGER,side INTEGER,process BLOB);"
        "COMMIT");
    /* The first live owner discards stale metadata, including cookies from an
     * earlier boot. This directory is not part of OCI/image inode metadata. */
    if (!r && flock(s->scope->lease, LOCK_SH)) r = -errno;
    if (!r && flock(s->gate,LOCK_UN)) r=-errno;
    /* On failure, close rolls back unpublished DDL and releases our epoch
     * lease before the gate admits another opener. */
    if (r) md_ipc_credentials_close(s); else *out=s;
    return r;
}
int md_ipc_socket_path_publish(struct md_ipc_credentials *s,const char *endpoint,const char *path) {
    if (!s || !path || !*path || strlen(path)>sizeof(((struct sockaddr_un *)0)->sun_path)
            || !md_inode_endpoint_channel(endpoint)) return -EINVAL;
    sqlite3_stmt *q=NULL;
    int r=statement(s,"INSERT INTO socket_paths(endpoint,path) VALUES(?1,?2)",&q);
    if (!r) r=sql(sqlite3_bind_text(q,1,endpoint,-1,SQLITE_STATIC));
    if (!r) r=sql(sqlite3_bind_text(q,2,path,-1,SQLITE_STATIC));
    if (!r) r=sql(sqlite3_step(q));
    sqlite3_finalize(q); return r;
}
int md_ipc_visible_name(struct md_ipc_credentials *s,const char *endpoint,char *out,size_t size) {
    if (!s || !endpoint) return -EINVAL;
    if (!out) return -EFAULT;
    int peer=md_ipc_peer_endpoint(endpoint);
    if (!peer && !md_inode_endpoint_channel(endpoint)) return -ENOENT;
    sqlite3_stmt *q;
    int r=lookup(s,peer ? HIDDEN_PEER : SOCKET_PATH,&q);
    if (r) return r;
    char abstract[1+MD_IPC_PEER_LENGTH];
    if (peer) {
        abstract[0]=0;
        memcpy(abstract+1,endpoint,MD_IPC_PEER_LENGTH);
        r=sql(sqlite3_bind_blob(q,1,abstract,sizeof(abstract),SQLITE_STATIC));
    } else r=sql(sqlite3_bind_text(q,1,endpoint,MD_INODE_ENDPOINT_LENGTH,SQLITE_STATIC));
    if (!r) r=lookup_row(q,-ENOENT);
    if (!r) {
        if (!size) r=-ERANGE;
        else if (peer) *out=0;
        else {
            const char *path=(const char *)sqlite3_column_text(q,0);
            int bytes=sqlite3_column_bytes(q,0);
            if (!path || bytes<=0 || (size_t)bytes!=strlen(path)) r=-EIO;
            else if ((size_t)bytes>=size) r=-ERANGE;
            else memcpy(out,path,(size_t)bytes+1);
        }
    }
    sqlite3_reset(q);
    sqlite3_clear_bindings(q);
    return r;
}
static int optional_socket_key(int fd, uint64_t *cookie) {
    int kind=md_ipc_right_classify(fd,0);
    if (kind<=0) return kind;
    int error=md_ipc_socket_cookie(fd,cookie);
    return error ? error : 1;
}
static int native_socket(struct md_ipc_credentials *s, uint64_t cookie) {
    sqlite3_stmt *q=NULL;
    int r=cookie_row(s,NATIVE,cookie,&q);
    if (q) sqlite3_reset(q);
    return r==-ENODATA ? 0 : r ? r : 1;
}
static int offered(sqlite3_int64 state) {
    return state==PAIR_OFFER_NATIVE || state==PAIR_OFFER_ORIGINS;
}
static int select_pair(struct md_ipc_credentials *s,const struct md_ipc_connection *connection,
        int offer,int selection) {
    sqlite3_stmt *q=NULL;
    int r=lookup(s,SELECT_PAIR,&q);
    if (r) return r;
    r=sql(sqlite3_bind_blob(q,1,connection->link,sizeof(connection->link),SQLITE_STATIC));
    if (!r) r=sql(sqlite3_bind_int(q,2,offer));
    if (!r) r=sql(sqlite3_bind_int(q,3,selection));
    if (!r) r=sql(md_database_step(q));
    if (!r && sqlite3_changes(s->db)!=2) r=-EPROTO;
    sqlite3_reset(q); sqlite3_clear_bindings(q);
    return r;
}
static int export_pair(struct md_ipc_credentials *s,const struct md_ipc_connection *connection,int offer) {
    int r=select_pair(s,connection,offer,PAIR_EXTERNAL);
    sqlite3_stmt *q=NULL;
    if (!r) r=lookup(s,MARK_PAIR,&q);
    if (r) return r;
    r=sql(sqlite3_bind_blob(q,1,connection->link,sizeof(connection->link),SQLITE_STATIC));
    if (!r) r=sql(md_database_step(q));
    sqlite3_reset(q); sqlite3_clear_bindings(q);
    return r;
}
enum exposure { INHERITED, IMPORTED, EXPORTED };
static int expose_socket(struct md_ipc_credentials *s,uint64_t key,enum exposure how) {
    sqlite3_stmt *q=NULL;
    int r=cookie_row(s,EXPOSE,key,&q);
    if (r==-ENODATA) {
        sqlite3_reset(q);
        r=lookup(s,MARK_NATIVE,&q);
        if (r) return r;
        r=sql(sqlite3_bind_int64(q,1,(sqlite3_int64)key));
        if (!r) r=sql(md_database_step(q));
    } else if (!r && how!=INHERITED) {
        /* Listeners and named datagrams have no pair offer. Importing
         * rights is never authority to change an existing agreement. */
        sqlite3_int64 state=sqlite3_column_type(q,0)==SQLITE_INTEGER ? sqlite3_column_int64(q,0) : 0;
        if (how==EXPORTED && offered(state)) {
            struct md_ipc_connection connection={0};
            r=read_link(q,1,&connection);
            sqlite3_reset(q);
            return r ? r : export_pair(s,&connection,(int)state);
        }
        if (state!=PAIR_EXTERNAL) r=-EXDEV;
    }
    if (q) sqlite3_reset(q);
    return r;
}
static int expose(struct md_ipc_credentials *s, const uint64_t *keys, unsigned count, enum exposure how) {
    if (!count) return 0;
    /* EVENT_WAIT: connection/exposure transaction releases the metadata gate;
     * interruption fails admission without performing application IO. */
    if (flock(s->gate,LOCK_EX)) return -errno;
    int r=execute(s,"BEGIN IMMEDIATE");
    for (unsigned i=0;!r && i<count;++i) r=expose_socket(s,keys[i],how);
    if (!r) r=execute(s,"COMMIT");
    if (r) execute(s,"ROLLBACK");
    flock(s->gate,LOCK_UN); return r;
}
static int native_rights(struct md_ipc_credentials *s,const int *fds,unsigned count,enum exposure how) {
    if (!s || (count && !fds) || count>MD_FD_RECEIPT_MAX) return -EINVAL;
    uint64_t keys[MD_FD_RECEIPT_MAX]; unsigned n=0;
    for (unsigned i=0;i<count;++i) {
        int r=optional_socket_key(fds[i],&keys[n]);
        if (r<0) return r;
        n+=(unsigned)r;
    }
    return expose(s,keys,n,how);
}
int md_ipc_credentials_import(struct md_ipc_credentials *s,const int *fds,unsigned count) {
    return native_rights(s,fds,count,IMPORTED);
}
int md_ipc_credentials_import_keys(struct md_ipc_credentials *s,const uint64_t *keys,unsigned count) {
    if (!s || (count && !keys) || count>MD_FD_RECEIPT_MAX) return -EINVAL;
    return expose(s,keys,count,IMPORTED);
}
int md_ipc_credentials_export(struct md_ipc_credentials *s,const int *fds,unsigned count) {
    return native_rights(s,fds,count,EXPORTED);
}
int md_ipc_inherited_capture(struct md_ipc_inherited *out) {
    if (!out || out->cookies || out->count) return -EINVAL;
    DIR *dir=opendir(MD_LOCAL_FD_DIRECTORY);
    if (!dir) return -errno;
    struct md_ipc_inherited found={0}; int r=0;
    size_t capacity=0;
    for (;;) {
        errno=0; struct dirent *entry=readdir(dir);
        if (!entry) { if (errno) r=-errno; break; }
        int fd=md_path_number(entry->d_name,NULL);
        if (fd<0 || fd==dirfd(dir)) continue;
        int flags=fcntl(fd,F_GETFD);
        if (flags<0) { r=-errno; break; }
        if (flags&FD_CLOEXEC) continue;
        uint64_t cookie;
        r=optional_socket_key(fd,&cookie);
        if (r<0) break;
        if (!r) continue;
        if (found.count==capacity) {
            capacity=capacity ? 2*capacity : 8;
            uint64_t *more=realloc(found.cookies,capacity*sizeof(*more));
            if (!more) { r=-ENOMEM; break; }
            found.cookies=more;
        }
        found.cookies[found.count++]=cookie; r=0;
    }
    closedir(dir);
    if (r) free(found.cookies); else *out=found;
    return r;
}
int md_ipc_credentials_inherit(struct md_ipc_credentials *s, const struct md_ipc_inherited *inherited) {
    if (!s || !inherited) return -EINVAL;
    return expose(s,inherited->cookies,inherited->count,INHERITED);
}
void md_ipc_inherited_release(struct md_ipc_inherited *inherited) {
    free(inherited->cookies); *inherited=(struct md_ipc_inherited){0};
}
static int address(int fd, int peer, struct sockaddr_un *out, int *size) {
    int n=md_ipc_socket_name(fd,peer,out);
    if (n<0) return n;
    *size=n-(int)offsetof(struct sockaddr_un,sun_path);
    return 0;
}
static int decode_name(const char *hex, struct sockaddr_un *a, int *size) {
    *a = (struct sockaddr_un){.sun_family=AF_UNIX};
    size_t n = hex ? strlen(hex) : 0;
    if (!n || n % 2 || n > 2 * sizeof(a->sun_path)) return -EINVAL;
    static const char digits[]="0123456789abcdef";
    for (size_t i = 0; i < n / 2; ++i) {
        const char *hi = strchr(digits, hex[2*i]), *lo = strchr(digits, hex[2*i+1]);
        if (!hi || !lo) return -EINVAL;
        a->sun_path[i] = (char)(((hi - digits) << 4) | (lo - digits));
    }
    *size = (int)n/2; return 0;
}
static struct snapshot *snapshot(const struct md_identity *id, const struct md_pid_identity *process, pid_t pid, size_t *bytes) {
    unsigned n = md_identity_group_count(id);
    struct md_pid_number_value numbers[MD_PID_LEVELS];
    unsigned count=md_pid_identity_export(process,numbers);
    *bytes = sizeof(struct snapshot) + n * sizeof(uint32_t) + count*sizeof(*numbers);
    struct snapshot *p = malloc(*bytes);
    if (!p) return NULL;
    p->ids = (struct md_ipc_identity){pid, id->uid.effective, id->gid.effective, n};
    p->process_count=count;
    if (n) memcpy(p->groups, md_identity_group_data(id), n * sizeof(uint32_t));
    if (count) memcpy(p->groups+n,numbers,count*sizeof(*numbers));
    return p;
}
static int blob_view(sqlite3_stmt *q, int column, const void **out, size_t *bytes) {
    int n = sqlite3_column_bytes(q, column);
    const void *p = sqlite3_column_blob(q, column);
    if (!p || n < (int)sizeof(struct snapshot)) return -EPROTO;
    const struct snapshot *value=p;
    if (value->ids.group_count>MD_IDENTITY_GROUPS_MAX || value->process_count>MD_PID_LEVELS
            || (size_t)n!=sizeof(*value)+value->ids.group_count*sizeof(uint32_t)
                +value->process_count*sizeof(struct md_pid_number_value)) return -EPROTO;
    *out=p; *bytes=(size_t)n; return 0;
}
static int blob_copy(sqlite3_stmt *q, int column, void **out, size_t *bytes) {
    const void *p;
    int error=blob_view(q,column,&p,bytes);
    if (error) return error;
    *out = malloc(*bytes);
    if (!*out) return -ENOMEM;
    memcpy(*out, p, *bytes); return 0;
}
/* Caller owns the metadata gate and transaction. In particular both ends of a
 * socketpair must commit together; a failed second insertion rolls back both. */
static int save_connection(struct md_ipc_credentials *s, uint64_t key, int type,const struct sockaddr_un *name, int size,
        const void *self, size_t self_size, const void *peer, size_t peer_size,
        const struct sockaddr_un *endpoint, int endpoint_size, int64_t revision, int hidden, int valid,
        const struct md_ipc_connection *connection, int transport) {
    sqlite3_stmt *q = NULL;
    int r = 0;
    if (!r && size) {
        /* close can release a bound name before accept. Keep unresolved
         * candidates: selecting the newest would misidentify queued peers.
         * Accepted endpoints already have their own cookie-bound snapshot. */
        r = statement(s, "UPDATE connections AS old SET name=NULL WHERE name=?1 AND cookie<>?2 AND type=?3 "
            "AND (valid<0 OR EXISTS(SELECT 1 FROM connections AS accepted "
            "WHERE accepted.link=old.link AND accepted.side=1))", &q);
        if (!r) {
            sqlite3_bind_blob(q, 1, name->sun_path, size, SQLITE_STATIC);
            sqlite3_bind_int64(q, 2, (sqlite3_int64)key);
            sqlite3_bind_int(q,3,type);
            r = sql(sqlite3_step(q));
        }
        sqlite3_finalize(q); q = NULL;
    }
    if (!r) r=lookup(s,SAVE_CONNECTION,&q);
    if (!r) {
        r=sql(sqlite3_bind_int64(q,1,(sqlite3_int64)key));
        if (!r) r=sql(sqlite3_bind_blob(q,2,name ? name->sun_path : NULL,size,SQLITE_STATIC));
        if (!r) r=sql(sqlite3_bind_blob(q,3,self,(int)self_size,SQLITE_STATIC));
        if (!r) r=sql(sqlite3_bind_blob(q,4,peer,(int)peer_size,SQLITE_STATIC));
        if (!r) r=sql(sqlite3_bind_blob(q,5,endpoint ? endpoint->sun_path : NULL,endpoint_size,SQLITE_STATIC));
        if (!r) r=sql(sqlite3_bind_int64(q,6,revision));
        if (!r) r=sql(sqlite3_bind_int(q,7,hidden));
        if (!r) r=sql(sqlite3_bind_int(q,8,valid));
        if (!r) r=sql(sqlite3_bind_blob(q,9,connection->link,sizeof(connection->link),SQLITE_STATIC));
        if (!r) r=sql(sqlite3_bind_int(q,10,(int)connection->side));
        if (!r) r=sql(sqlite3_bind_int(q,11,transport));
        if (!r && type) r=sql(sqlite3_bind_int(q,12,type));
        if (!r) r=sql(md_database_step(q));
        if (!r && !sqlite3_changes(s->db)) r=-EALREADY;
        sqlite3_reset(q); sqlite3_clear_bindings(q);
    }
    return r;
}
static int listen_update(struct md_ipc_credentials *s, const struct md_fs_request *req,
        const struct md_ipc_socket_key *socket, const void *self, size_t bytes,struct md_fs_result *result) {
    uint64_t key=socket->cookie;
    int native=native_socket(s,key);
    if (native<0) return native;
    struct sockaddr_un name; int n;
    int r = address(req->directory[0], 0, &name, &n);
    if (r || !n) return r; /* No named registration; the kernel decides listen(). */
    result->position=req->flags==MD_IPC_LISTEN_BEGIN;
    sqlite3_stmt *q = NULL;
    if (native) {
        r=statement(s,"DELETE FROM endpoints WHERE name=?1 AND type=?2",&q);
        if (!r) {
            sqlite3_bind_blob(q,1,name.sun_path,n,SQLITE_STATIC);
            sqlite3_bind_int(q,2,socket->type);
            r=sql(sqlite3_step(q));
        }
        sqlite3_finalize(q); return r;
    }
    if (req->flags == MD_IPC_LISTEN_BEGIN) {
        r = statement(s, "INSERT INTO endpoints VALUES(?1,?2,1,?3,0,?4,?5) ON CONFLICT(name,type) DO UPDATE SET "
            "cookie=excluded.cookie,revision=revision+1,identity=excluded.identity,ready=0,transport=excluded.transport", &q);
    } else {
        r = statement(s, "UPDATE endpoints SET ready=?3 WHERE name=?1 AND cookie=?2 AND type=?5", &q);
    }
    if (!r) {
        sqlite3_bind_blob(q, 1, name.sun_path, n, SQLITE_STATIC); sqlite3_bind_int64(q, 2, (sqlite3_int64)key);
        sqlite3_bind_int(q,5,socket->type);
        if (req->flags == MD_IPC_LISTEN_BEGIN) {
            sqlite3_bind_blob(q, 3, self, (int)bytes, SQLITE_STATIC);
            sqlite3_bind_int(q, 4, s->offer);
        }
        else sqlite3_bind_int(q, 3, req->offset == 0);
        r = sql(sqlite3_step(q));
    }
    sqlite3_finalize(q); return r;
}
static int connect_begin(struct md_ipc_credentials *s, const struct md_fs_request *req,
        const struct md_ipc_socket_key *socket, const void *self, size_t bytes, struct md_fs_result *result) {
    uint64_t key=socket->cookie;
    int native=native_socket(s,key);
    if (native) return native<0 ? native : 0;
    struct sockaddr_un endpoint, local; int size, local_size;
    if (!address(req->directory[0], 1, &endpoint, &size)) return 0;
    int r = decode_name(req->path[0], &endpoint, &size);
    sqlite3_stmt *q = NULL;
    if (!r) r = statement(s, "SELECT identity,revision,ready,transport FROM endpoints WHERE name=?1 AND type=?2", &q);
    void *peer = NULL; size_t peer_size = 0; int64_t revision = 0;
    enum md_ipc_ancillary_transport transport=MD_IPC_TRANSPORT_NATIVE;
    if (!r) {
        sqlite3_bind_blob(q, 1, endpoint.sun_path, size, SQLITE_STATIC);
        sqlite3_bind_int(q,2,socket->type);
        int step = sqlite3_step(q);
        if (step == SQLITE_DONE) { sqlite3_finalize(q); return 0; } // External endpoint.
        if (step != SQLITE_ROW) r = -EIO;
        else if (!sqlite3_column_int(q, 2)) r = -EAGAIN;
        else {
            enum md_ipc_ancillary_transport offered;
            if (read_transport(q,3,&offered)) r=-EPROTONOSUPPORT;
            else {
                if (offered==s->offer) transport=s->offer;
                revision=sqlite3_column_int64(q,1);
                r=blob_copy(q,0,&peer,&peer_size);
            }
        }
    }
    sqlite3_finalize(q);
    int hidden = 0;
    if (!r) r = address(req->directory[0], 0, &local, &local_size);
    if (!r && local_size) {
        sqlite3_stmt *old = NULL;
        r = statement(s, "SELECT hidden FROM connections WHERE cookie=?1", &old);
        if (!r) {
            sqlite3_bind_int64(old, 1, (sqlite3_int64)key);
            int step = sqlite3_step(old);
            if (step == SQLITE_ROW) hidden = sqlite3_column_int(old, 0);
            else if (step != SQLITE_DONE) r = -EIO;
        }
        sqlite3_finalize(old);
    }
    if (!r && !local_size) {
        /* A private transport name identifies this exact connecting socket to
         * accept(), without payload framing, PID guesses or netlink privilege.
         * The address adapter hides this implementation name from the guest. */
        static const char prefix[]=MD_IPC_PEER_PREFIX;
        r=md_random_id(local.sun_path+sizeof(prefix));
        if (!r) {
            memcpy(local.sun_path+1,prefix,sizeof(prefix)-1);
            local_size=1+MD_IPC_PEER_LENGTH;
            if (bind(req->directory[0], (void *)&local, (socklen_t)(offsetof(struct sockaddr_un, sun_path)+local_size))) r = -errno;
            else hidden = 1;
        }
    }
    struct md_ipc_connection connection={0};
    if (!r) r=md_random_bytes(connection.link,sizeof(connection.link));
    if (!r) r = save_connection(s, key, socket->type, &local, local_size, self, bytes, peer, peer_size,
        &endpoint, size, revision, hidden, 2, &connection, transport);
    if (!r) result->position = 1;
    free(peer); return r;
}
static int peer_matches(int fd, const struct md_ipc_identity *expected) {
    struct ucred actual; socklen_t size=sizeof(actual);
    if (getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&actual,&size)) return -errno;
    return size==sizeof(actual) && actual.pid==expected->pid ? 0 : -ESTALE;
}
static int connect_end(struct md_ipc_credentials *s, const struct md_fs_request *req, uint64_t key) {
    sqlite3_stmt *q = NULL;
    if (!req->offset) {
        int r=statement(s,"SELECT peer FROM connections WHERE cookie=?1",&q);
        if (!r) {
            sqlite3_bind_int64(q,1,(sqlite3_int64)key);
            int step=sqlite3_step(q);
            if (step!=SQLITE_ROW) r=step==SQLITE_DONE ? -ENODATA : -EIO;
            else {
                const void *peer; size_t bytes;
                r=blob_view(q,0,&peer,&bytes);
                if (!r) r=peer_matches(req->directory[0],peer);
            }
        }
        sqlite3_finalize(q); q=NULL;
        if (r) return r; // A reused native listen address cannot confirm this connection.
    }
    int r = statement(s, "UPDATE connections SET valid=CASE WHEN ?2=0 AND (EXISTS(SELECT 1 FROM endpoints "
        "WHERE endpoints.name=connections.endpoint AND endpoints.type=connections.type AND endpoints.revision=connections.revision AND ready=1) "
        "OR EXISTS(SELECT 1 FROM connections AS accepted WHERE accepted.link=connections.link "
        "AND accepted.side=1 AND accepted.valid=1)) "
        "THEN 1 ELSE CASE WHEN ?2=0 THEN 0 ELSE -1 END END WHERE cookie=?1 AND valid<>1", &q);
    if (!r) {
        sqlite3_bind_int64(q, 1, (sqlite3_int64)key); sqlite3_bind_int64(q, 2, req->offset);
        r = sql(sqlite3_step(q));
    }
    sqlite3_finalize(q); return r;
}
static int accept_peer(struct md_ipc_credentials *s, int fd, const struct md_ipc_socket_key *socket,
        const struct sockaddr_un *peer,int size) {
    struct sockaddr_un local; int local_size;
    int r=address(fd,0,&local,&local_size);
    struct ucred actual; socklen_t actual_size=sizeof(actual);
    if (!r && getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&actual,&actual_size)) r=-errno;
    if (r) return r;
    if (actual_size!=sizeof(actual)) return -ESTALE;
    sqlite3_stmt *q = NULL;
    /* Names identify a candidate only for a new cookie. A later observation
     * of a known socket cannot republish it, even while connect is pending. */
    r = statement(s, "SELECT identity,link,transport,valid,side,EXISTS(SELECT 1 FROM endpoints "
        "WHERE endpoints.name=connections.endpoint AND endpoints.type=connections.type AND endpoints.revision=connections.revision AND ready=1) "
        "FROM connections WHERE name=?1 AND endpoint=?2 AND type=?3 AND valid>=0 "
        "AND NOT EXISTS(SELECT 1 FROM connections AS known WHERE known.cookie=?4)", &q);
    void *id = NULL; size_t bytes = 0;
    struct md_ipc_connection connection={.side=1};
    enum md_ipc_ancillary_transport transport=MD_IPC_TRANSPORT_NATIVE;
    if (!r) {
        sqlite3_bind_blob(q, 1, peer->sun_path, size, SQLITE_STATIC);
        sqlite3_bind_blob(q, 2, local.sun_path, local_size, SQLITE_STATIC);
        sqlite3_bind_int(q,3,socket->type);
        sqlite3_bind_int64(q,4,(sqlite3_int64)socket->cookie);
        int step;
        while (!r && (step=sqlite3_step(q))==SQLITE_ROW) {
            const void *candidate; size_t candidate_bytes;
            r=blob_view(q,0,&candidate,&candidate_bytes);
            if (r) break;
            if (((const struct md_ipc_identity *)candidate)->pid!=actual.pid) continue;
            if (id) { r=-ESTALE; break; }
            sqlite3_int64 valid=sqlite3_column_int64(q,3);
            if (valid!=1 && !(valid==2 && sqlite3_column_int(q,5))) { r=-ESTALE; break; }
            if (sqlite3_column_type(q,4)!=SQLITE_INTEGER || sqlite3_column_int64(q,4)!=0) { r=-EPROTO; break; }
            r=read_route(q,1,&connection,&transport);
            if (!r) {
                id=malloc(candidate_bytes);
                if (!id) { r=-ENOMEM; break; }
                memcpy(id,candidate,candidate_bytes); bytes=candidate_bytes;
            }
        }
        if (!r && step!=SQLITE_DONE) r=-EIO;
    }
    sqlite3_finalize(q);
    if (!r && id) r = save_connection(s, socket->cookie, socket->type,NULL, 0, NULL, 0, id, bytes, NULL, 0, 0, 0, 1, &connection, transport);
    free(id); return r;
}
static int peer_snapshot(struct md_ipc_credentials *s, const struct md_identity *viewer, const struct md_pid_identity *process, const struct md_fs_request *req,
        uint64_t key, struct md_fs_result *result, const struct md_fs_output *output) {
    sqlite3_stmt *q = NULL;
    int r=cookie_row(s,PEER,key,&q);
    const void *id = NULL; size_t bytes = 0;
    if (!r) {
        sqlite3_int64 valid=sqlite3_column_int64(q,1);
        if (valid<0) r=-ENODATA;
        else if (valid!=1) r=-ESTALE;
        else r=blob_view(q,0,&id,&bytes);
    }
    if (!r) r=peer_matches(req->directory[0],id);
    const struct snapshot *saved=id;
    if (!r) bytes=sizeof(struct md_ipc_identity)+(req->mode ? saved->ids.group_count*sizeof(uint32_t) : 0);
    if (!r && (!output || !output->data)) r=-EFAULT;
    if (!r && output->capacity<bytes) r=-EOVERFLOW;
    if (!r) {
        struct md_ipc_identity *visible=output->data;
        *visible=saved->ids;
        int pid=md_pid_numbers_visible(saved->groups+saved->ids.group_count,
            saved->process_count*sizeof(struct md_pid_number_value),md_pid_identity_namespace(process),saved->ids.pid);
        if (pid<0) { sqlite3_reset(q); return pid; }
        visible->pid=pid;
        uint32_t *groups=(void *)(visible+1);
        if (req->mode) memcpy(groups,saved->groups,saved->ids.group_count*sizeof(uint32_t));
        result->size=bytes;
        if (viewer->user_namespace) {
            visible->uid=md_identity_visible_id(viewer,0,visible->uid);
            visible->gid=md_identity_visible_id(viewer,1,visible->gid);
            if (req->mode) for (unsigned i=0;i<visible->group_count;++i)
                groups[i]=md_identity_visible_id(viewer,1,groups[i]);
        }
    }
    if (q) sqlite3_reset(q);
    return r;
}
static int connection_key(struct md_ipc_credentials *s, uint64_t key, struct md_ipc_connection *out,
        enum md_ipc_ancillary_transport *transport, int *receive_only) {
    sqlite3_stmt *q = NULL;
    struct md_ipc_connection connection={0};
    int r=cookie_row(s,CONNECTION,key,&q);
    enum md_ipc_ancillary_transport selected=MD_IPC_TRANSPORT_NATIVE;
    int endpoint=0,offer=0;
    if (!r) {
        endpoint=sqlite3_column_int(q,4);
        if (sqlite3_column_int64(q,2)!=1) r=-ESTALE;
        else if (sqlite3_column_type(q,3)!=SQLITE_INTEGER || (uint64_t)sqlite3_column_int64(q,3)>1)
            r=-EPROTO;
        else if (sqlite3_column_type(q,1)!=SQLITE_INTEGER) r=-EPROTO;
        else {
            sqlite3_int64 state=sqlite3_column_int64(q,1);
            if (!endpoint && state==PAIR_EXTERNAL) r=-ENODATA;
            else if (!endpoint && offered(state)) {
                offer=(int)state;
                selected=offer==PAIR_OFFER_NATIVE ? MD_IPC_TRANSPORT_NATIVE : MD_IPC_TRANSPORT_ORIGINS_V1;
            } else r=transport_value(state,&selected);
            if (!r) r=read_link(q,0,&connection);
            connection.side=(unsigned)sqlite3_column_int(q,3);
        }
    }
    if (q) sqlite3_reset(q);
    if (!r && offer) r=select_pair(s,&connection,offer,selected);
    if (!r) {
        *out=connection;
        if (transport) *transport=selected;
        if (receive_only) *receive_only=endpoint;
    }
    return r;
}
static int connection_snapshot(struct md_ipc_credentials *s, uint64_t key, struct md_ipc_connection *out,
        enum md_ipc_ancillary_transport *transport, int *receive_only) {
    /* EVENT_WAIT: metadata gate release; interruption returns an error without
     * publishing a connection or running any application IO. */
    if (flock(s->gate,LOCK_EX)) return -errno;
    int r=connection_key(s,key,out,transport,receive_only);
    flock(s->gate,LOCK_UN);
    return r;
}
int md_ipc_credentials_connection(struct md_ipc_credentials *s, int fd, struct md_ipc_connection *out) {
    if (!s) return -ENOTSUP;
    if (!out) return -EINVAL;
    struct md_ipc_socket_key key;
    int r=md_ipc_socket_identify(fd,&key);
    return r ? r : connection_snapshot(s,key.cookie,out,NULL,NULL);
}
int md_ipc_credentials_bind(struct md_ipc_credentials *s, int fd, struct md_ipc_binding *out) {
    if (!out || out->scope) return -EINVAL;
    if (!s) return -ENOTSUP;
    struct md_ipc_socket_key key;
    int r=md_ipc_socket_identify(fd,&key);
    return r ? r : md_ipc_credentials_bind_key(s,&key,out);
}
int md_ipc_credentials_bind_key(struct md_ipc_credentials *s,const struct md_ipc_socket_key *key,
        struct md_ipc_binding *out) {
    if (!s) return -ENOTSUP;
    if (!key || !key->type || !out || out->scope) return -EINVAL;
    struct md_ipc_connection connection;
    enum md_ipc_ancillary_transport transport;
    int receive_only=0;
    int r=connection_snapshot(s,key->cookie,&connection,&transport,&receive_only);
    if (!r) {
        atomic_fetch_add_explicit(&s->scope->refs,1,memory_order_relaxed);
        *out=(struct md_ipc_binding){.connection=connection,.scope=s->scope,.transport=transport,
            .receive_only=receive_only};
    }
    return r;
}
static int datagram_bind(struct md_ipc_credentials *s,int fd,uint64_t key) {
    int native=native_socket(s,key);
    if (native) return native<0 ? native : 0;
    struct md_ipc_connection existing;
    int r=connection_key(s,key,&existing,NULL,NULL);
    if (!r) return 0; /* A named socketpair keeps its existing agreement. */
    if (r!=-ENODATA) return r;
    struct sockaddr_un name; int length;
    r=address(fd,0,&name,&length);
    if (r || !length) return r ? r : -EINVAL;
    struct stat st={0};
    if (name.sun_path[0]) {
        char path[sizeof(name.sun_path)+1];
        memcpy(path,name.sun_path,length); path[length]=0;
        if (stat(path,&st)) return -errno;
    }
    unsigned char link[16];
    r=md_random_bytes(link,sizeof(link));
    if (r) return r;
    sqlite3_stmt *q=NULL;
    r=statement(s,"INSERT INTO datagrams VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(name) DO UPDATE SET "
        "cookie=excluded.cookie,device=excluded.device,inode=excluded.inode,link=excluded.link,transport=excluded.transport",&q);
    if (!r) {
        r=sql(sqlite3_bind_blob(q,1,name.sun_path,length,SQLITE_STATIC));
        if (!r) r=sql(sqlite3_bind_int64(q,2,(sqlite3_int64)key));
        /* Abstract endpoints have no filesystem identity to index. */
        if (!r && name.sun_path[0]) r=sql(sqlite3_bind_int64(q,3,st.st_dev));
        if (!r && name.sun_path[0]) r=sql(sqlite3_bind_int64(q,4,st.st_ino));
        if (!r) r=sql(sqlite3_bind_blob(q,5,link,sizeof(link),SQLITE_STATIC));
        if (!r) r=sql(sqlite3_bind_int(q,6,s->offer));
        if (!r) r=sql(sqlite3_step(q));
    }
    sqlite3_finalize(q); return r;
}
int md_ipc_credentials_destination(struct md_ipc_credentials *s,const struct sockaddr_un *name,
        socklen_t length,int anchor,struct md_ipc_binding *out) {
    if (!s || !out || out->scope || !name || name->sun_family!=AF_UNIX
            || length<=offsetof(struct sockaddr_un,sun_path) || length>sizeof(*name)) return -EINVAL;
    struct stat st={0};
    if (anchor>=0 && fstat(anchor,&st)) return -errno;
    /* EVENT_WAIT: the endpoint metadata transaction. No application send is
     * performed while this gate is held; interruption fails preparation. */
    if (flock(s->gate,LOCK_EX)) return -errno;
    sqlite3_stmt *q=NULL;
    int r=lookup(s,anchor>=0 ? DESTINATION_INODE : DESTINATION_NAME,&q);
    struct md_ipc_connection route={0};
    enum md_ipc_ancillary_transport transport;
    if (!r && anchor>=0) {
        r=sql(sqlite3_bind_int64(q,1,st.st_dev));
        if (!r) r=sql(sqlite3_bind_int64(q,2,st.st_ino));
    } else if (!r) {
        r=sql(sqlite3_bind_blob(q,1,name->sun_path,(int)(length - offsetof(struct sockaddr_un,sun_path)),SQLITE_STATIC));
    }
    if (!r) r=lookup_row(q,-ENODATA);
    if (!r) r=read_route(q,0,&route,&transport);
    if (q) {
        sqlite3_reset(q);
        if (anchor<0) sqlite3_clear_bindings(q);
    }
    flock(s->gate,LOCK_UN);
    if (!r) {
        atomic_fetch_add_explicit(&s->scope->refs,1,memory_order_relaxed);
        *out=(struct md_ipc_binding){.connection=route,.scope=s->scope,
            .transport=transport==s->offer ? s->offer : MD_IPC_TRANSPORT_NATIVE};
    }
    return r;
}
struct message_token { uint64_t magic; unsigned char nonce[16]; uint64_t sender_device, sender_inode; };
#define MESSAGE_MAGIC UINT64_C(0x4d44495043494431)
int md_ipc_credentials_claim(const struct md_identity *id, const struct md_pid_identity *process,
        pid_t peer, const struct ucred *claim, struct md_ipc_claim *out) {
    uint32_t uid=md_user_namespace_into(id->user_namespace,0,claim->uid);
    uint32_t gid=md_user_namespace_into(id->user_namespace,1,claim->gid);
    if (uid==UINT32_MAX || gid==UINT32_MAX) return -EINVAL;
    struct md_pid_namespace *space=md_pid_identity_namespace(process);
    pid_t self=process ? md_pid_identity_number(process,space) : peer;
    if ((claim->pid!=self && !md_identity_capable_in(id,md_pid_namespace_owner(space),CAP_SYS_ADMIN))
            || (!md_identity_capable(id,CAP_SETUID) && uid!=id->uid.real
                && uid!=id->uid.effective && uid!=id->uid.saved)
            || (!md_identity_capable(id,CAP_SETGID) && gid!=id->gid.real
                && gid!=id->gid.effective && gid!=id->gid.saved)) return -EPERM;
    struct md_pid_identity *selected=NULL;
    const struct md_pid_identity *subject=process;
    if (claim->pid!=self) {
        if (space) {
            selected=md_pid_namespace_lookup(space,claim->pid);
            if (!selected) return -ESRCH;
        } else if (claim->pid<=0) return -ESRCH;
        subject=selected;
    }
    pid_t native=subject ? md_pid_identity_native(subject) : claim->pid;
    int fd=(int)syscall(SYS_pidfd_open,native,0), error=fd<0 ? -errno : 0;
    if (!error && selected) {
        /* Reaping may race the worker. Never bind a reused native PID to the
         * retired logical identity that was found before pidfd_open. */
        struct md_pid_identity *current=md_pid_namespace_lookup(space,claim->pid);
        if (current!=selected) error=-ESRCH;
        md_pid_identity_release(current);
    }
    if (error) {
        if (fd>=0) close(fd);
        md_pid_identity_release(selected); return error;
    }
    *out=(struct md_ipc_claim){.native=native,.pidfd=fd,.uid=uid,.gid=gid};
    out->count=md_pid_identity_export(subject,out->numbers);
    md_pid_identity_release(selected);
    return 0;
}
static int message_record(struct md_ipc_credentials *s, const struct md_identity *id, const struct md_pid_identity *process,
        const struct md_fs_request *req, struct md_ipc_connection connection, int sender,
        const struct md_ipc_claim *claim, struct md_fs_result *out) {
    int r=0;
    sqlite3_stmt *q=NULL;
    struct message_token token = {.magic=MESSAGE_MAGIC};
    int fd = -1;
    struct stat sender_stat;
    if (fstat(sender,&sender_stat)) return -errno;
    if (req->flags == MD_IPC_MESSAGE_CREATE || req->flags == MD_IPC_MESSAGE_SENDER) {
        int error=md_random_bytes(token.nonce,sizeof(token.nonce));
        if (error) return error;
        token.sender_device=sender_stat.st_dev; token.sender_inode=sender_stat.st_ino;
        fd=md_sealed_manifest_create("guest-ipc-message",&token,sizeof(token));
        if (fd<0) return fd;
        struct stat st;
        if (fstat(fd,&st)) r=-errno;
        if (!r) r = statement(s, "INSERT INTO messages VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)", &q);
        if (!r) {
            sqlite3_bind_blob(q, 1, token.nonce, sizeof(token.nonce), SQLITE_STATIC);
            sqlite3_bind_blob(q, 2, connection.link, sizeof(connection.link), SQLITE_STATIC);
            sqlite3_bind_int64(q, 3, st.st_dev); sqlite3_bind_int64(q, 4, st.st_ino);
            sqlite3_bind_int(q, 5, claim->native); sqlite3_bind_int64(q, 6, claim->uid); sqlite3_bind_int64(q, 7, claim->gid);
            sqlite3_bind_int(q, 8, (int)connection.side);
            sqlite3_bind_blob(q,9,claim->numbers,(int)(claim->count*sizeof(*claim->numbers)),SQLITE_TRANSIENT);
            r = sql(sqlite3_step(q));
        }
        if (!r) out->fd = fd; else close(fd);
    } else {
        struct md_fd_identity identity; size_t size;
        if (md_sealed_manifest_read(req->directory[1],&token,sizeof(token),&size,&identity)
                || size!=sizeof(token) || token.magic!=MESSAGE_MAGIC) return -ENODATA;
        if (token.sender_device!=(uint64_t)sender_stat.st_dev || token.sender_inode!=(uint64_t)sender_stat.st_ino)
            return -EXDEV;
        r = statement(s, "SELECT pid,uid,gid,process FROM messages WHERE nonce=?1 AND link=?2 AND device=?3 AND inode=?4 AND side=?5", &q);
        if (!r) {
            sqlite3_bind_blob(q, 1, token.nonce, sizeof(token.nonce), SQLITE_STATIC);
            sqlite3_bind_blob(q, 2, connection.link, sizeof(connection.link), SQLITE_STATIC);
            sqlite3_bind_int64(q, 3, identity.device); sqlite3_bind_int64(q, 4, identity.inode);
            sqlite3_bind_int(q, 5, (int)(connection.side^1));
            int step = sqlite3_step(q);
            if (step != SQLITE_ROW) r = step == SQLITE_DONE ? -ENODATA : -EIO;
            else {
                int pid=md_pid_numbers_visible(sqlite3_column_blob(q,3),(size_t)sqlite3_column_bytes(q,3),
                    md_pid_identity_namespace(process),sqlite3_column_int(q,0));
                if (pid<0) r=pid;
                else out->position=pid;
                out->info.uid = md_identity_visible_id(id,0,(uint32_t)sqlite3_column_int64(q, 1));
                out->info.gid = md_identity_visible_id(id,1,(uint32_t)sqlite3_column_int64(q, 2));
            }
        }
    }
    sqlite3_finalize(q); return r;
}
static int message_identity(struct md_ipc_credentials *s,const struct md_identity *id,const struct md_pid_identity *process,
        const struct md_fs_request *req,struct md_ipc_connection connection,struct md_fs_result *out) {
    if (req->flags!=MD_IPC_MESSAGE_READ) {
        /* Automatic SCM_CREDENTIALS carries real IDs at send time. SO_PEERCRED
         * instead captures effective IDs when the connection is established. */
        struct md_ipc_claim claim={.native=req->peer,.uid=id->uid.real,.gid=id->gid.real};
        if (req->flags==MD_IPC_MESSAGE_CREATE) {
            struct ucred requested={(pid_t)req->offset,req->attributes.uid,req->attributes.gid};
            int error=md_ipc_credentials_claim(id,process,req->peer,&requested,&claim);
            if (error) return error;
        } else {
            claim.count=md_pid_identity_export(process,claim.numbers);
            claim.pidfd=(int)syscall(SYS_pidfd_open,claim.native,0);
        }
        int sender=claim.pidfd;
        if (sender<0) return -errno;
        int error=message_record(s,id,process,req,connection,sender,&claim,out);
        if (!error) {
            int token=out->fd, bundle=-1;
            int pin=md_ipc_scope_pin(s->scope);
            int rights[]={token,sender,pin};
            error=pin<0 ? pin : md_fd_bundle_pack(rights,3,&bundle);
            close(token); out->fd=bundle;
        }
        close(sender); return error;
    }
    int rights[3];
    int error=md_fd_bundle_probe(req->directory[1],3,rights);
    if (error) return error==-ENOMEM || error==-EMFILE || error==-ENFILE ? error : -ENODATA;
    struct md_fs_request q=*req; q.directory[1]=rights[0];
    error=message_record(s,id,process,&q,connection,rights[1],NULL,out);
    if (!error) { out->fd=rights[1]; rights[1]=-1; }
    for (unsigned i=0;i<3;++i) if (rights[i]>=0) close(rights[i]);
    return error;
}
int md_ipc_credentials_message(struct md_ipc_credentials *s,const struct md_ipc_binding *binding,
        const struct md_identity *id,const struct md_pid_identity *process,
        const struct md_fs_request *request,struct md_fs_result *out) {
    *out=(struct md_fs_result){.fd=-1};
    if (!s || !binding || binding->scope!=s->scope
            || (request->flags!=MD_IPC_MESSAGE_CREATE && request->flags!=MD_IPC_MESSAGE_SENDER
                && request->flags!=MD_IPC_MESSAGE_READ)) return -EINVAL;
    /* A retained binding pins the epoch. Message rows are insert-only in
     * that epoch; one SQLite snapshot authenticates a read without a writer turn. */
    if (request->flags==MD_IPC_MESSAGE_READ)
        return message_identity(s,id,process,request,binding->connection,out);
    /* EVENT_WAIT: credential metadata gate; no message publication on interruption. */
    if (flock(s->gate,LOCK_EX)) return -errno;
    int error=message_identity(s,id,process,request,binding->connection,out);
    flock(s->gate,LOCK_UN); return error;
}
int md_ipc_credentials_pair(struct md_ipc_credentials *s,const struct md_identity *identity,
        const struct md_pid_identity *process,pid_t peer,const uint64_t cookies[2]) {
    if (!s) return -ENOTSUP;
    if (!cookies[0] || !cookies[1] || cookies[0]==cookies[1]) return -EINVAL;
    size_t bytes=0;
    struct snapshot *self=snapshot(identity,process,peer,&bytes);
    if (!self) return -ENOMEM;
    /* EVENT_WAIT: one credential write transaction publishes both sides. */
    int error=flock(s->gate,LOCK_EX) ? -errno : 0;
    if (!error) {
        error=execute(s,"BEGIN IMMEDIATE");
        if (!error) {
            int native=native_socket(s,cookies[0]);
            if (!native) native=native_socket(s,cookies[1]);
            if (native<0) error=native;
            if (!native) {
                struct md_ipc_connection connection={0};
                error=md_random_bytes(connection.link,sizeof(connection.link));
                int offer=s->offer==MD_IPC_TRANSPORT_NATIVE ? PAIR_OFFER_NATIVE : PAIR_OFFER_ORIGINS;
                for (unsigned i=0;i<2 && !error;++i) {
                    connection.side=i;
                    error=save_connection(s,cookies[i],0,NULL,0,self,bytes,self,bytes,NULL,0,0,0,1,&connection,offer);
                }
            }
            if (!error) error=execute(s,"COMMIT");
            if (error) execute(s,"ROLLBACK");
        }
        flock(s->gate,LOCK_UN);
    }
    free(self);
    return error;
}
void md_ipc_credentials_execute(struct md_ipc_credentials *s, const struct md_identity *identity, const struct md_pid_identity *process,
        const struct md_fs_request *q, struct md_fs_result *out, const struct md_fs_output *output) {
    *out = (struct md_fs_result){.fd=-1};
    if (!s) { out->error = -ENOTSUP; return; }
    struct md_ipc_socket_key socket;
    int r=md_ipc_socket_identify(q->directory[0],&socket);
    unsigned operation=q->operation==MD_FS_IPC ? q->flags : 0;
    if (r) {
        /* A captured nonparticipant is not a failure of the native accept. */
        if (operation!=MD_IPC_ACCEPT || (r!=-ENOTSOCK && r!=-EAFNOSUPPORT && r!=-EPROTOTYPE)) out->error=r;
        return;
    }
    uint64_t key=socket.cookie;
    if (operation==MD_IPC_PAIR) {
        struct md_ipc_socket_key other;
        r=md_ipc_socket_identify(q->directory[1],&other);
        out->error=r ? r : md_ipc_credentials_pair(s,identity,process,q->peer,
            (uint64_t[2]){key,other.cookie});
        return;
    }
    /* Datagram peers are registered at bind; connection-oriented endpoints
     * at listen/connect. The other half has no credential state to update. */
    if (operation==MD_IPC_BIND && socket.type!=SOCK_DGRAM) return;
    if (socket.type==SOCK_DGRAM && (operation==MD_IPC_CONNECT_BEGIN || operation==MD_IPC_LISTEN_BEGIN
            || operation==MD_IPC_ACCEPT)) return;
    struct sockaddr_un peer;
    int peer_size=0;
    if (operation==MD_IPC_ACCEPT) {
        r=address(q->directory[0],1,&peer,&peer_size);
        if (r==-ENOTCONN || (!r && !peer_size)) return;
        if (r) { out->error=r; return; }
    } else if (operation==MD_IPC_LISTEN_BEGIN) {
        /* An accepted socket shares its listener's local name, not its
         * registration. Only an unconnected stream/seqpacket can listen. */
        socklen_t length=0;
        if (!getpeername(q->directory[0],(void *)&peer,&length)) return;
        if (errno!=ENOTCONN) { out->error=-errno; return; }
    }
    if (flock(s->gate, LOCK_EX)) { out->error=-errno; return; }
    if (q->operation==MD_FS_IPC_PEER) {
        out->error=peer_snapshot(s,identity,process,q,key,out,output);
        flock(s->gate,LOCK_UN); return;
    }
    size_t bytes = 0;
    struct snapshot *self = NULL;
    if (operation==MD_IPC_LISTEN_BEGIN || operation==MD_IPC_CONNECT_BEGIN) {
        self = snapshot(identity, process, q->peer, &bytes);
        if (!self) r = -ENOMEM;
    }
    int transaction=operation==MD_IPC_CONNECT_BEGIN || operation==MD_IPC_ACCEPT;
    if (!r && transaction) r=execute(s,"BEGIN IMMEDIATE");
    if (!r) switch (operation) {
    case MD_IPC_BIND: r=datagram_bind(s,q->directory[0],key); break;
    case MD_IPC_LISTEN_BEGIN: case MD_IPC_LISTEN_END: r = listen_update(s, q, &socket, self, bytes,out); break;
    case MD_IPC_CONNECT_BEGIN: r = connect_begin(s, q, &socket, self, bytes, out); break;
    case MD_IPC_CONNECT_END: r = connect_end(s, q, key); break;
    case MD_IPC_ACCEPT: r = accept_peer(s, q->directory[0], &socket,&peer,peer_size); break;
    case MD_IPC_MESSAGE_CREATE: case MD_IPC_MESSAGE_SENDER: case MD_IPC_MESSAGE_READ: {
        struct md_ipc_connection connection;
        r=connection_key(s,key,&connection,NULL,NULL);
        /* Unlike the preclassified vector path, this request supplies a
         * single arbitrary right, not necessarily a credential bundle. */
        if (!r && operation==MD_IPC_MESSAGE_READ) {
            int kind=md_ipc_right_classify(q->directory[1],1);
            if (kind!=MD_IPC_RIGHT_PACKET) r=kind<0 ? kind : -ENODATA;
        }
        if (!r) r=message_identity(s,identity,process,q,connection,out);
        break;
    }
    default: r = -EINVAL; break;
    }
    if (transaction) {
        if (!r) r=execute(s,"COMMIT");
        if (r) execute(s,"ROLLBACK");
    }
    free(self); flock(s->gate, LOCK_UN); out->error = r;
}
