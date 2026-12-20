#include "received_fds.h"
#include "fd_object.h"
#include "socket_control.h"
#include "ipc_io.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum { MAX_FDS=MD_SOCKET_RECEIVED_FDS*MD_IPC_IO_BATCH+1 };

static int grow(struct md_received_fds **owner,unsigned needed,int annotated) {
    struct md_received_fds *p=*owner;
    unsigned capacity=p ? p->capacity : 0;
    unsigned next=needed>capacity ? needed*2 : capacity;
    if (next>MAX_FDS) next=MAX_FDS;
    struct md_fd_object **origins=NULL;
    /* Prepare annotations before realloc so a failed growth changes neither
     * the vector nor any of its owned descriptors or references. */
    if ((annotated || (p && p->origins)) && (!p || !p->origins || next!=capacity)) {
        origins=calloc(next,sizeof(*origins));
        if (!origins) return -ENOMEM;
        if (p && p->origins) memcpy(origins,p->origins,p->count*sizeof(*origins));
    }
    if (next!=capacity) {
        struct md_received_fds *grown=realloc(p,sizeof(*p)+next*sizeof(int));
        if (!grown) { free(origins); return -ENOMEM; }
        if (!capacity) { grown->references=1; grown->count=0; grown->truncated=0; grown->origins=NULL; }
        grown->capacity=next;
        *owner=p=grown;
    }
    if (origins) { free(p->origins); p->origins=origins; }
    return 0;
}
int md_received_fds_reserve(struct md_received_fds **owner, unsigned needed) {
    if (!owner || !needed || needed>MAX_FDS) return -EINVAL;
    struct md_received_fds *p=*owner;
    if (p && (p->references!=1 || p->origins || p->truncated)) return -EBUSY;
    return grow(owner,needed,0);
}
int md_received_fds_append(struct md_received_fds **owner,int fd,struct md_fd_object *origin) {
    if (!owner || fd<0) return -EINVAL;
    struct md_received_fds *p=*owner;
    if (p && (p->references!=1 || p->truncated)) return -EBUSY;
    if (p && p->count>=MAX_FDS) return -EOVERFLOW;
    unsigned index=p ? p->count : 0;
    int error=grow(owner,index+1,origin!=NULL);
    if (error) return error;
    p=*owner;
    if (origin) p->origins[index]=md_fd_object_retain(origin);
    p->fds[p->count++]=fd;
    return 0;
}
int md_received_fds_annotate(struct md_received_fds *p, struct md_fd_object *const *origins,
        unsigned count) {
    if (!p || !origins || !count || count!=p->count) return -EINVAL;
    if (p->references!=1 || p->origins) return -EBUSY;
    unsigned known=0;
    for (unsigned i=0;i<count;++i) known+=origins[i]!=NULL;
    if (!known) return 0;
    struct md_fd_object **next=calloc(p->capacity,sizeof(*next));
    if (!next) return -ENOMEM;
    for (unsigned i=0;i<count;++i) next[i]=md_fd_object_retain(origins[i]);
    p->origins=next;
    return 0;
}
int md_received_fds_identify(struct md_received_fds *p,unsigned index,struct md_fd_object *origin) {
    if (!p || index>=p->count || !origin) return -EINVAL;
    if (!p->origins) {
        p->origins=calloc(p->capacity,sizeof(*p->origins));
        if (!p->origins) return -ENOMEM;
    }
    if (p->origins[index]) return p->origins[index]==origin ? 0 : -ESTALE;
    p->origins[index]=md_fd_object_retain(origin);
    return 0;
}
int md_received_fds_join(struct md_received_fds **owner,struct md_received_fds **tail) {
    if (!owner || !tail || owner==tail || !*tail || *owner==*tail) return -EINVAL;
    struct md_received_fds *a=*owner,*b=*tail;
    if ((a && (a->references!=1 || a->truncated)) || b->references!=1 || b->truncated) return -EBUSY;
    if (!a) { *owner=b; *tail=NULL; return 0; }
    if (a->count>MAX_FDS || b->count>MAX_FDS-a->count) return -EOVERFLOW;
    int error=grow(owner,a->count+b->count,b->origins!=NULL);
    if (error) return error;
    a=*owner;
    if (b->origins) memcpy(a->origins+a->count,b->origins,b->count*sizeof(*a->origins));
    memcpy(a->fds+a->count,b->fds,b->count*sizeof(int));
    a->count+=b->count;
    free(b->origins); free(b); *tail=NULL;
    return 0;
}
int md_received_fds_take_raw(struct md_received_fds *p,int *fds,unsigned count) {
    if (!fds || !count) return -EINVAL;
    if (!p || p->truncated || p->count!=count) return -EPROTO;
    if (p->references!=1) return -EBUSY;
    if (p->origins) return -EOPNOTSUPP;
    memcpy(fds,p->fds,count*sizeof(*fds));
    p->count=0;
    return 0;
}
int md_received_fds_select(const struct md_received_fds *p, const int *indices, unsigned count,
        int *fds, struct md_fd_object **origins) {
    if (!p || !indices || !fds || !count || count>MD_FD_RECEIPT_MAX) return -EINVAL;
    for (unsigned i=0;i<count;++i) {
        if (indices[i]<0 || (unsigned)indices[i]>=p->count) return -EINVAL;
        if (!origins && p->origins && p->origins[indices[i]]) return -EOPNOTSUPP;
    }
    for (unsigned i=0;i<count;++i) {
        fds[i]=p->fds[indices[i]];
        if (origins) origins[i]=p->origins ? p->origins[indices[i]] : NULL;
    }
    return 0;
}
struct md_received_fds *md_received_fds_retain(struct md_received_fds *p) {
    if (p) ++p->references;
    return p;
}
void md_received_fds_release(struct md_received_fds *p) {
    if (!p || --p->references) return;
    for (unsigned i=0;i<p->count;++i) {
        close(p->fds[i]);
        if (p->origins) md_fd_object_release(p->origins[i]);
    }
    free(p->origins);
    free(p);
}
