#define _GNU_SOURCE
#include "image_library.h"
#include "image_maintenance.h"
#include "image_publish.h"
#include "image_registry.h"
#include "private_tree.h"
#include "storage_database.h"
#include "storage_paths.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct graph { struct md_library *lib; const char *group, *excluded; int layer; };
static int sql(sqlite3 *db,const char *text) {
    return md_database_result(sqlite3_exec(db,text,NULL,NULL,NULL));
}
static int query(sqlite3 *db,const char *text,const char *first,const char *second,sqlite3_stmt **out) {
    *out=NULL;
    int r=md_database_result(sqlite3_prepare_v2(db,text,-1,out,NULL));
    if (!r && first) r=md_database_result(sqlite3_bind_text(*out,1,first,-1,SQLITE_STATIC));
    if (!r && second) r=md_database_result(sqlite3_bind_text(*out,2,second,-1,SQLITE_STATIC));
    return r;
}
static int update(sqlite3 *db,const char *text,const char *first,const char *second) {
    sqlite3_stmt *q=NULL;
    int r=query(db,text,first,second,&q);
    if (!r) r=md_database_result(sqlite3_step(q));
    sqlite3_finalize(q); return r;
}
static int exists(sqlite3 *db,const char *text,const char *path) {
    sqlite3_stmt *q=NULL;
    int r=query(db,text,path,NULL,&q);
    if (!r) {
        int step=md_database_step(q);
        r=step<0 ? step : step==SQLITE_ROW;
    }
    sqlite3_finalize(q); return r;
}
static int directory(struct md_library *lib,const char *group,int (*visit)(int,const char *,void *),void *opaque) {
    int fd=openat(lib->root,group,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (fd<0) return -errno;
    int r=md_directory_each(fd,visit,opaque);
    close(fd); return r;
}
/* The key exists only for this locked GC pass. Keep the owned pathname
 * separately: a recorded alias is evidence of use, never a deletion target. */
static void directory_key(const struct stat *st,char key[64]) {
    snprintf(key,64,"%ju:%ju",(uintmax_t)st->st_dev,(uintmax_t)st->st_ino);
}
static int lookup_key(const char *path,char key[64],const char **ref) {
    struct stat st;
    if (stat(path,&st)) {
        if (errno!=ENOENT) return -errno;
        *ref=NULL; return 0;
    }
    if (!S_ISDIR(st.st_mode)) return -ENOTDIR;
    directory_key(&st,key); *ref=key; return 0;
}
static int add_resource(int parent,const char *name,void *opaque) {
    struct graph *g=opaque;
    if (md_image_stage_name(name)) return 0;
    char path[PATH_MAX];
    const char *original=!strncmp(name,".md-remove-",11) ? name+11 : name;
    int r=md_library_path(g->lib,g->group,original,path);
    if (!r && g->excluded && !strcmp(g->excluded,path)) return 0;
    if (!r) r=md_library_path(g->lib,g->group,name,path);
    struct stat st;
    if (!r && fstatat(parent,name,&st,AT_SYMLINK_NOFOLLOW)) r=-errno;
    if (!r && !S_ISDIR(st.st_mode)) r=-EINVAL;
    if (!r) {
        char key[64]; directory_key(&st,key);
        r=update(g->lib->json,"INSERT INTO resource(path,id) VALUES(?1,?2)",path,key);
    }
    return r;
}
struct edge { sqlite3 *db; const char *owner,*id; };
static int add_edge(const char *source,void *opaque) {
    struct edge *edge=opaque;
    char path[PATH_MAX];
    struct stat st;
    int r=md_storage_source_parent(edge->owner,source,&st,path,sizeof(path));
    if (r && r!=-ENOENT) return r;
    char key[64]; const char *ref=path;
    if (!r) { directory_key(&st,key); ref=key; }
    return !strcmp(ref,edge->id) ? 0
        : update(edge->db,"INSERT OR IGNORE INTO dependency VALUES(?1,?2)",edge->id,ref);
}
static int graph(struct md_library *lib,const char *excluded) {
    /* Index only the ready queue. An index starting with retained also
     * invites a scan of all pending nodes for every outgoing edge. */
    int r=sql(lib->json,
        "CREATE TABLE resource(path TEXT PRIMARY KEY,id TEXT UNIQUE NOT NULL,retained INTEGER NOT NULL DEFAULT 0,indegree INTEGER NOT NULL DEFAULT 0);"
        "CREATE INDEX resource_ready ON resource(path) WHERE retained=0 AND indegree=0;"
        "CREATE TABLE dependency(owner TEXT,source TEXT,PRIMARY KEY(owner,source));"
        "CREATE INDEX dependency_source ON dependency(source,owner);");
    struct graph g={.lib=lib,.group="instances",.excluded=excluded};
    if (!r) r=directory(lib,g.group,add_resource,&g);
    g.group="images";
    if (!r) r=directory(lib,g.group,add_resource,&g);
    sqlite3_stmt *q=NULL;
    if (!r) r=query(lib->json,"SELECT path,id FROM resource",NULL,NULL,&q);
    int step=SQLITE_DONE;
    while (!r && (step=md_database_step(q))==SQLITE_ROW) {
        struct edge edge={lib->json,(const char *)sqlite3_column_text(q,0),(const char *)sqlite3_column_text(q,1)};
        r=edge.owner && edge.id ? md_image_source_visit(edge.owner,add_edge,&edge) : -ENOMEM;
    }
    if (!r && step<0) r=step;
    sqlite3_finalize(q); return r;
}
static int check_alias(struct md_library *lib,const struct md_environment *item,void *opaque) {
    (void)lib;
    const struct md_environment *target=opaque;
    return strcmp(item->name,target->name) && !strcmp(item->key,target->key) ? -EBUSY : 0;
}
int md_library_check_remove(struct md_library *lib,const struct md_environment *item) {
    int r=md_library_records(lib,check_alias,(void *)item);
    char path[PATH_MAX];
    if (!r) r=md_library_path(lib,"instances",item->key,path);
    if (!r) r=graph(lib,path);
    if (!r) {
        char key[64]; const char *ref=NULL;
        r=lookup_key(path,key,&ref);
        if (!r) r=exists(lib->json,"SELECT 1 FROM dependency WHERE source=?1 LIMIT 1",ref ? ref : path);
        if (r>0) r=-EBUSY;
    }
    return r;
}
static int retain_record(struct md_library *lib,const struct md_environment *item,void *opaque) {
    (void)opaque;
    char path[PATH_MAX];
    int r=md_library_path(lib,"instances",item->key,path);
    if (!r) r=update(lib->json,"UPDATE resource SET retained=1 WHERE path=?1",path,NULL);
    if (!r && *item->image) {
        r=md_library_path(lib,"images",item->image,path);
        if (!r) r=update(lib->json,"UPDATE resource SET retained=1 WHERE path=?1",path,NULL);
    }
    return r;
}
static int plan(struct md_library *lib) {
    int r=md_library_records(lib,retain_record,NULL);
    if (!r) r=sql(lib->json,
        "WITH RECURSIVE kept(id) AS (SELECT id FROM resource WHERE retained=1 UNION "
        "SELECT source FROM dependency JOIN kept ON owner=kept.id) "
        "UPDATE resource SET retained=1 WHERE id IN kept;"
        "UPDATE resource SET indegree=(SELECT count(*) FROM dependency JOIN resource owner ON owner.id=dependency.owner "
        "WHERE source=resource.id AND owner.retained=0) WHERE retained=0;"
        "CREATE TABLE removal(sequence INTEGER PRIMARY KEY,path TEXT NOT NULL);"
        "CREATE TRIGGER schedule AFTER DELETE ON resource BEGIN "
        "INSERT INTO removal(path) VALUES(OLD.path);"
        "UPDATE resource SET indegree=indegree-1 WHERE retained=0 "
        "AND id IN (SELECT source FROM dependency WHERE owner=OLD.id); END;");
    /* Each step schedules one dependent and releases its outgoing edges.
     * Keep the loop outside SQL so chain length never sets trigger depth. */
    sqlite3_stmt *q=NULL;
    if (!r) r=query(lib->json,"DELETE FROM resource WHERE path="
        "(SELECT path FROM resource WHERE retained=0 AND indegree=0 LIMIT 1)",NULL,NULL,&q);
    while (!r) {
        r=md_database_result(sqlite3_step(q));
        if (r || !sqlite3_changes(lib->json)) break;
        r=md_database_result(sqlite3_reset(q));
    }
    sqlite3_finalize(q);
    if (!r) { r=exists(lib->json,"SELECT 1 FROM resource WHERE retained=0 LIMIT 1",NULL); if (r>0) r=-ELOOP; }
    return r;
}
static int finish_removal(int parent,const char *name,void *opaque) {
    struct graph *g=opaque;
    if (strncmp(name,".md-remove-",11)) return 0;
    struct stat st;
    if (!fstatat(parent,name+11,&st,AT_SYMLINK_NOFOLLOW)) return -EEXIST;
    if (errno!=ENOENT) return -errno;
    char path[PATH_MAX];
    int r=md_library_path(g->lib,g->group,name+11,path);
    if (!r) r=md_image_remove(path,g->layer);
    return r;
}
static int clean_input(int directory,const char *name,void *opaque) {
    const char *group=opaque;
    int work=!strcmp(group,"work"),names=!strcmp(group,"names");
    if (work) return !strncmp(name,"install-",8) ? md_private_tree_discard(directory,name) : 0;
    int match=names ? !strncmp(name,".publish-",9)
        : (strlen(name)==64 && strspn(name,"0123456789abcdef")==64) || md_registry_download_name(name);
    if (!match) return 0;
    struct stat st;
    if (fstatat(directory,name,&st,AT_SYMLINK_NOFOLLOW)) return -errno;
    if (!S_ISREG(st.st_mode)) return -EINVAL;
    return unlinkat(directory,name,0) ? -errno : 0;
}
static int remove_layer(int directory,const char *name,void *opaque) {
    struct md_library *lib=opaque;
    if (md_image_stage_name(name)) return 0;
    char path[PATH_MAX];
    int r=md_library_path(lib,"layers",name,path);
    struct stat st;
    if (!r && fstatat(directory,name,&st,AT_SYMLINK_NOFOLLOW)) r=-errno;
    if (!r) {
        char key[64]; directory_key(&st,key);
        r=exists(lib->json,"SELECT 1 FROM dependency JOIN resource ON resource.id=dependency.owner "
            "WHERE resource.retained=1 AND source=?1 LIMIT 1",key);
    }
    if (r<0) return r;
    return r ? 0 : md_image_remove(path,1);
}
int md_library_prune(struct md_library *lib) {
    int r=0;
    const char *groups[]={"instances","images","layers"};
    for (size_t i=0; !r && i<3; ++i) {
        char path[PATH_MAX];
        r=md_library_path(lib,groups[i],NULL,path);
        if (!r) r=md_image_publish_recover(path);
        struct graph g={.lib=lib,.group=groups[i],.layer=i==2};
        if (!r) r=directory(lib,groups[i],finish_removal,&g);
    }
    if (!r) r=graph(lib,NULL);
    if (!r) r=plan(lib);
    /* Validate the complete dependency graph, including cycles, before removal. */
    sqlite3_stmt *q=NULL;
    if (!r) r=query(lib->json,"SELECT path FROM removal ORDER BY sequence",NULL,NULL,&q);
    int step=SQLITE_DONE;
    while (!r && (step=md_database_step(q))==SQLITE_ROW) {
        const char *path=(const char *)sqlite3_column_text(q,0);
        r=path ? md_image_remove(path,0) : -ENOMEM;
    }
    if (!r && step<0) r=step;
    sqlite3_finalize(q);
    if (!r) r=directory(lib,"layers",remove_layer,lib);
    char work[PATH_MAX];
    if (!r) r=md_library_path(lib,"work",NULL,work);
    if (!r) r=md_image_publish_recover(work);
    const char *inputs[]={"names","work","cache"};
    for (size_t i=0; !r && i<3; ++i) r=directory(lib,inputs[i],clean_input,(void *)inputs[i]);
    return r;
}
