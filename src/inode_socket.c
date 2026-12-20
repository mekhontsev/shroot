#define _GNU_SOURCE
#include "inode_internal.h"
#include "socket_endpoint.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/inotify.h>
#include <sys/un.h>
#include <unistd.h>

static int endpoint(struct md_inode_store *s,const struct mdi_node *node, char *out, size_t size) {
    if (size<=MD_INODE_ENDPOINT_LENGTH) return -ENAMETOOLONG;
    memcpy(out,MD_INODE_ENDPOINT_PREFIX,sizeof(MD_INODE_ENDPOINT_PREFIX)-1);
    return mdi_channel(s,node,out+sizeof(MD_INODE_ENDPOINT_PREFIX)-1,NULL);
}
int md_inode_socket_bind(struct md_inode_store *s, int dirfd, const char *path, const char *name,
        mode_t mode, int socket, struct sockaddr_un *bound) {
    if (!bound || (mode & ~0777)) return -EINVAL;
    if (!path || !*path || !name || !*name || strlen(name) > sizeof(((struct sockaddr_un *)0)->sun_path))
        return -ENAMETOOLONG;
    int r = mdi_begin(s, 1);
    if (r) return r;
    struct mdi_location loc;
    r = mdi_walk(s, dirfd, path, MDI_ENTRY, 1, &loc);
    if (!r && loc.exists) r = -EADDRINUSE;
    if (!r && loc.trailing) r = -ENOENT;
    if (!r) r = mdi_parent_writable(s, &loc.parent);
    if (!r) r=mdi_landlock(s,&loc.parent,NULL,MD_LL_MAKE_SOCK);
    struct mdi_node node;
    if (!r) r = mdi_allocate(s, S_IFSOCK, mode, O_PATH, NULL, loc.parent.id, &node, NULL);
    sqlite3_stmt *query = NULL;
    if (!r) r = mdi_prepare(s, "INSERT INTO sockets(object,address) VALUES(?1,?2)", &query);
    if (!r) r = mdi_bind_id(query, 1, node.id);
    if (!r) r = mdi_sql_error(sqlite3_bind_text(query, 2, name, -1, SQLITE_TRANSIENT));
    if (!r) r = mdi_sql_error(mdi_step(s, query));
    sqlite3_finalize(query);
    if (!r) r = mdi_add_name(s, loc.parent.id, loc.name, node.id);
    if (!r) r = mdi_event(s, loc.parent.id, &node, loc.name, IN_CREATE, NULL);
    if (!r) {
        *bound=(struct sockaddr_un){.sun_family=AF_UNIX};
        r=endpoint(s,&node,bound->sun_path+1,sizeof(bound->sun_path)-1);
    }
    if (!r && bind(socket,(struct sockaddr *)bound,
            offsetof(struct sockaddr_un,sun_path)+1+MD_INODE_ENDPOINT_LENGTH)) r=-errno;
    // Binding and committing cannot be atomically undone after a lost reply.
    // A failed/unconfirmed bind is never replayed on the same socket.
    return mdi_commit(s, r);
}
int md_inode_socket_address(struct md_inode_store *s, int dirfd, const char *path, char *out, size_t size) {
    if (!out) return -EFAULT;
    int r = mdi_begin(s, 0);
    if (r) return r;
    struct mdi_node node;
    /* A bind-mounted endpoint is already selected, including after unlink. */
    r = path && *path ? mdi_walk_node(s,dirfd,path,MDI_FOLLOW,&node,NULL) : mdi_fd(s,dirfd,&node);
    if (!r && node.kind != S_IFSOCK) r = -ECONNREFUSED;
    struct stat st;
    if (!r) r=mdi_stat(s,&node,&st);
    if (!r) r=mdi_permission(s,&node,W_OK,0,&st);
    if (!r) r=endpoint(s,&node,out,size);
    return mdi_finish(s, r);
}
int md_inode_socket_name(struct md_inode_store *s, const char *address, char *out, size_t size) {
    if (!out) return -EFAULT;
    const char *channel=md_inode_endpoint_channel(address);
    if (!channel) return -ENOENT;
    int r = mdi_begin(s, 0);
    if (r) return r;
    sqlite3_stmt *query = NULL;
    r = mdi_prepare(s, "SELECT s.address FROM sockets s JOIN inode_channels c ON c.object=s.object "
        "WHERE c.channel=?1 LIMIT 1", &query);
    if (!r) r = mdi_bind_id(query,1,channel);
    if (!r) {
        int rc = mdi_step(s, query);
        if (rc != SQLITE_ROW) r = rc == SQLITE_DONE ? -ENOENT : mdi_sql_failure(rc);
        else {
            const char *name = (const char *)sqlite3_column_text(query, 0);
            int bytes = sqlite3_column_bytes(query, 0);
            if (!name || bytes <= 0 || strlen(name) != (size_t)bytes) r = -EIO;
            else if ((size_t)bytes >= size) r = -ERANGE;
            else memcpy(out, name, (size_t)bytes + 1);
        }
    }
    sqlite3_finalize(query);
    return mdi_finish(s, r);
}
