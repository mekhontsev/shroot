#include "inode_internal.h"
#include "inode_publication.h"
#include "path_cursor.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum { PREFIX_SETS=64, PREFIX_WAYS=2 };
struct prefix_node {
    struct mdi_node node;
    struct mdi_dependency dependencies[2];
};
struct prefix {
    uint64_t hash, epoch, used;
    size_t length;
    unsigned count, directory_generation;
    char root[33];
    struct prefix_node nodes[];
};
struct mdi_path_cache {
    uint64_t clock;
    struct prefix *entries[PREFIX_SETS][PREFIX_WAYS];
};
static uint64_t hash_byte(uint64_t hash,unsigned char byte) {
    return (hash^byte)*UINT64_C(1099511628211);
}
static uint64_t start_hash(struct md_inode_store *s,const struct mdi_node *start) {
    uint64_t hash=UINT64_C(14695981039346656037);
    for (unsigned i=0;i<32;++i) hash=hash_byte(hash,(unsigned char)mdi_root(s)[i]);
    for (unsigned i=0;i<32;++i) hash=hash_byte(hash,(unsigned char)start->id[i]);
    return hash;
}
static char *text(struct prefix *p) { return (char *)(p->nodes+p->count); }
static int same_start(const struct mdi_node *a,const struct mdi_node *b) {
    /* A segment may start below a newly promoted anchor. Its directory
     * identity alone does not determine the physical suffix. */
    return a->device==b->device && a->inode==b->inode && !strcmp(a->id,b->id)
        && a->native==b->native && (!a->native || !strcmp(a->backing,b->backing));
}
static int current(struct md_inode_store *s,const struct prefix *p) {
    if (p->epoch!=mdi_cache_epoch(s)) return 0;
    /* Native chmod, rename and rmdir can change the proof without SQL.
     * Moving a prefix into the catalogue changes its physical suffix. */
    if (p->directory_generation && p->directory_generation!=mdi_directory_generation(s)) return 0;
    for (unsigned i=0;i<p->count;++i)
        if (!mdi_cache_dependencies_current(s,p->nodes[i].dependencies,i ? 2 : 1)) return 0;
    return 1;
}
static struct prefix *longest(struct md_inode_store *s,const char *path,const struct mdi_node *start) {
    if (!s->path_cache) return NULL;
    uint64_t hash=start_hash(s,start);
    struct prefix *matches[MDI_PATH_PREFIX_DEPTH*PREFIX_WAYS];
    unsigned depth=1,count=0;
    for (size_t i=0;path[i];++i) {
        /* Prefixes end before a slash and always leave an unresolved entry. */
        if (path[i]=='/' && i && path[i-1]!='/') {
            if (!*md_path_skip_slashes(path+i)) break;
            struct prefix **set=s->path_cache->entries[hash%PREFIX_SETS];
            for (unsigned j=0;j<PREFIX_WAYS;++j) {
                struct prefix *p=set[j];
                if (p && p->hash==hash && p->length==i) matches[count++]=p;
            }
            if (++depth==MDI_PATH_PREFIX_DEPTH) break;
        }
        hash=hash_byte(hash,(unsigned char)path[i]);
    }
    /* A walk that built every ancestor can leave every shorter prefix
     * resident. Check their shared dependencies only on fallback. */
    while (count) {
        struct prefix *p=matches[--count];
        if (!strcmp(p->root,mdi_root(s)) && same_start(&p->nodes[0].node,start)
                && !memcmp(text(p),path,p->length) && current(s,p)) return p;
    }
    return NULL;
}
int mdi_path_prefix_start(struct md_inode_store *s,struct md_path_cursor *path,
        struct mdi_node *start,struct mdi_path_prefix *proof) {
    /* A single entry has no directory route to look up or publish. */
    const char *separator=strchr(md_path_skip_slashes(path->tail),'/');
    if (!separator || !*md_path_skip_slashes(separator) || !mdi_cache_epoch(s)) {
        proof->count=0;
        return 0;
    }
    struct prefix *best=longest(s,path->tail,start);
    if (!best) {
        proof->count=1; proof->nodes[0]=*start;
        return 0;
    }
    /* Revalidate each ancestor with the CURRENT credentials and mount view.
     * A route never remembers the caller's authorization result. */
    struct md_path_cursor cursor=*path;
    for (unsigned i=0;i+1<best->count;++i) {
        const struct mdi_node *dir=&best->nodes[i].node;
        int r=mdi_access(s,dir,X_OK);
        if (!r && s->boundary) {
            char name[NAME_MAX+1];
            int n=md_path_take(&cursor,name);
            if (n<=0) return n ? n : -EIO;
            r=mdi_host_boundary(s,best->nodes[i].node.id,name,cursor.tail,0);
        }
        if (r) return r;
        if (s->mount_boundary && md_inode_mount_contains(s->mount_boundary,
                best->nodes[i+1].node.device,best->nodes[i+1].node.inode)) return -EXDEV;
    }
    *start=best->nodes[best->count-1].node;
    path->tail+=best->length;
    /* A complete hit has no new directory to publish. Keep only the selected
     * parent, not a second copy of every visited inode. */
    proof->count=strchr(md_path_skip_slashes(path->tail),'/') ? best->count : 0;
    if (proof->count<MDI_PATH_PREFIX_DEPTH)
        for (unsigned i=0;i<proof->count;++i) proof->nodes[i]=best->nodes[i].node;
    best->used=++s->path_cache->clock;
    if (s->statistics) ++s->statistics->path_prefix_hits;
    return 0;
}
void mdi_path_prefix_put(struct md_inode_store *s,const char *path,size_t length,
        const struct mdi_path_prefix *proof) {
    if (!length || proof->count<2) return;
    uint64_t epoch=mdi_cache_epoch(s);
    if (!epoch) return;
    unsigned generation=0;
    if (proof->nodes[proof->count-1].native && !(generation=mdi_directory_generation(s))) return;
    if (!s->path_cache && !(s->path_cache=calloc(1,sizeof(*s->path_cache)))) return;
    uint64_t hash=start_hash(s,&proof->nodes[0]);
    for (size_t i=0;i<length;++i) hash=hash_byte(hash,(unsigned char)path[i]);
    struct prefix **set=s->path_cache->entries[hash%PREFIX_SETS],**slot=&set[0];
    for (unsigned i=0;i<PREFIX_WAYS;++i) {
        struct prefix *p=set[i];
        if (p && p->hash==hash && p->length==length
                && !strcmp(p->root,mdi_root(s)) && same_start(&p->nodes[0].node,&proof->nodes[0])
                && !memcmp(text(p),path,length) && current(s,p)) return;
        if (!p || p->epoch!=epoch || (*slot && p->used<(*slot)->used)) slot=&set[i];
    }
    struct prefix *p=malloc(sizeof(*p)+proof->count*sizeof(*p->nodes)+length+1);
    if (!p) return;
    *p=(struct prefix){.hash=hash,.epoch=epoch,.directory_generation=generation,.used=++s->path_cache->clock,
        .length=length,.count=proof->count};
    strcpy(p->root,mdi_root(s));
    struct md_path_cursor cursor={path,path+length};
    for (unsigned i=0;i<proof->count;++i) {
        struct prefix_node *node=&p->nodes[i];
        node->node=proof->nodes[i];
        node->dependencies[0]=mdi_cache_dependency(s,MDI_DEP_OBJECT,node->node.id,32,NULL,0);
        if (!i) continue;
        int n=md_path_take(&cursor,NULL);
        if (n<=0) { free(p); return; }
        node->dependencies[1]=mdi_cache_dependency(s,MDI_DEP_ENTRY,proof->nodes[i-1].id,32,
            cursor.tail-n,(size_t)n);
    }
    memcpy(text(p),path,length); text(p)[length]=0;
    free(*slot); *slot=p;
}
void mdi_path_cache_destroy(struct md_inode_store *s) {
    if (!s->path_cache) return;
    for (unsigned i=0;i<PREFIX_SETS;++i) for (unsigned j=0;j<PREFIX_WAYS;++j)
        free(s->path_cache->entries[i][j]);
    free(s->path_cache); s->path_cache=NULL;
}
