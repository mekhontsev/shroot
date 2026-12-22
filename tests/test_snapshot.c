#define _GNU_SOURCE
#include "inode_store.h"
#include "inode_watch.h"
#include "inode_internal.h"
#include "inode_custody.h"
#include "fs_operation.h"
#include "storage_paths.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/inotify.h>
#include "test_watch_record.h"
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#define COLLISION "11111111111111111111111111111111"
static const char collision[]=COLLISION;
static const char stage[]=".copy-" COLLISION;
static int crash_root=-1;
int __real_fsync(int);
int __wrap_fsync(int fd) {
    if (crash_root>=0) {
        struct stat st,opened;
        if (!fstatat(crash_root,stage,&st,AT_SYMLINK_NOFOLLOW) && !fstat(fd,&opened)
                && st.st_dev==opened.st_dev && st.st_ino==opened.st_ino) _exit(45);
    }
    return __real_fsync(fd);
}
static int collide;
int __real_mdi_random_id(char [33]);
int __wrap_mdi_random_id(char out[33]) {
    if (!collide) return __real_mdi_random_id(out);
    collide=0;
    memcpy(out,collision,sizeof(collision));
    return 0;
}

static struct md_inode_store *store(const char *base, const char *name) {
    char path[4096]; assert(snprintf(path, sizeof(path), "%s/%s", base, name) < (int)sizeof(path));
    struct md_inode_store *s = NULL; assert(md_inode_store_open(path, 1, &s) == 0); return s;
}
static struct md_inode_store *reopen(const char *base, const char *name) {
    char path[4096]; assert(snprintf(path,sizeof(path),"%s/%s",base,name)<(int)sizeof(path));
    struct md_inode_store *s=NULL; assert(!md_inode_store_open(path,0,&s)); return s;
}
static int open_file(struct md_inode_store *s, const char *path, int flags) {
    int fd = md_inode_open(s, MD_INODE_ROOT, path, flags, 0600);
    if (fd < 0) fprintf(stderr, "open %s flags=%x errno=%d\n", path, flags, -fd);
    assert(fd >= 0); return fd;
}
static void value(struct md_inode_store *s, const char *path, const char *expected) {
    int fd = open_file(s, path, O_RDONLY);
    char data[32] = {0}; assert(read(fd, data, sizeof(data)-1) == (ssize_t)strlen(expected));
    assert(!strcmp(data, expected)); close(fd);
}
static void source_object(struct md_inode_store *s, int retained, const struct stat *expected) {
    char source[96]; assert(!md_inode_descriptor_source(s,retained,source,sizeof(source),1));
    int flags=O_PATH|O_NOFOLLOW|O_CLOEXEC;
    int reopened=open(source,flags); assert(reopened>=0);
    struct stat actual; assert(!fstat(reopened,&actual));
    assert(actual.st_dev==expected->st_dev && actual.st_ino==expected->st_ino
        && actual.st_mode==expected->st_mode && fcntl(reopened,F_GETFL)==(flags&~O_CLOEXEC));
    close(reopened);
}
static void copy_up_collision(struct md_inode_store *s,int final) {
    int parent=final ? s->objects : s->lifetime->root;
    const char *name=final ? collision : stage;
    int pin=openat(parent,name,O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600);
    assert(pin>=0 && write(pin,"keep",4)==4);
    collide=1;
    int fd=md_inode_open(s,MD_INODE_ROOT,"/alias",O_RDWR,0600);
    assert(!collide && fd==-EEXIST);
    struct stat expected,actual;
    assert(!fstat(pin,&expected) && !fstatat(parent,name,&actual,AT_SYMLINK_NOFOLLOW));
    assert(expected.st_ino==actual.st_ino && expected.st_dev==actual.st_dev && actual.st_size==4);
    assert(!unlinkat(parent,name,0)); close(pin);
    value(s,"/alias","lower");
}
static void interrupted_copy(const char *base) {
    char path[PATH_MAX];
    assert(snprintf(path,sizeof(path),"%s/generation-child",base)<(int)sizeof(path));
    pid_t pid=fork();
    assert(pid>=0);
    if (!pid) {
        struct md_inode_store *s=reopen(base,"generation-child");
        crash_root=s->lifetime->root;
        collide=1;
        md_inode_open(s,MD_INODE_ROOT,"/alias",O_RDWR,0600);
        _exit(46);
    }
    int status;
    assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && WEXITSTATUS(status)==45);
    struct md_inode_store *s=reopen(base,"generation-child"),*other=NULL;
    int root=s->lifetime->root;
    struct stat st;
    assert(!fstatat(root,stage,&st,AT_SYMLINK_NOFOLLOW) && st.st_size==5);
    assert(md_inode_store_open_exclusive(path,&other)==-EBUSY && !other);
    const char keep[]=".copy-" COLLISION ".keep",directory[]=".copy-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    int fd=openat(root,keep,O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600);
    assert(fd>=0 && !close(fd) && !mkdirat(root,directory,0700));
    value(s,"/alias","lower");
    md_inode_store_close(s);
    assert(!md_inode_store_open_exclusive(path,&s));
    root=s->lifetime->root;
    assert(fstatat(root,stage,&st,AT_SYMLINK_NOFOLLOW)<0 && errno==ENOENT);
    assert(!unlinkat(root,keep,0) && !unlinkat(root,directory,AT_REMOVEDIR));
    value(s,"/changed","lower");
    md_inode_store_close(s);
}
static void generations(const char *path) {
    struct md_inode_store *base=store(path,"generation-base"), *child=store(path,"generation-child");
    const char *names[]={"/unchanged","/changed"};
    struct stat original[2],logical;
    for (int i=0;i<2;++i) {
        int fd=open_file(base,names[i],O_CREAT|O_RDWR);
        assert(write(fd,"lower",5)==5); close(fd);
    }
    assert(!md_inode_link(base,MD_INODE_ROOT,"/changed",MD_INODE_ROOT,"/alias",0));
    assert(!md_inode_store_seal(base));
    for (int i=0;i<2;++i) {
        int fd=open_file(base,names[i],O_RDONLY);
        assert(!fstat(fd,&original[i])); close(fd);
    }
    assert(!md_inode_snapshot(base,child));
    md_inode_store_close(child); md_inode_store_close(base);
    interrupted_copy(path);
    child=reopen(path,"generation-child");
    copy_up_collision(child,0);
    copy_up_collision(child,1);
    int fd=open_file(child,"/alias",O_RDWR);
    struct stat copied;
    assert(pwrite(fd,"upper",5,0)==5 && !fstat(fd,&copied) && !md_inode_fstat(child,fd,&logical)); close(fd);
    assert(copied.st_ino!=original[1].st_ino);
    assert(!md_inode_store_seal(child));
    struct md_inode_store *next=store(path,"generation-next");
    assert(!md_inode_snapshot(child,next));
    md_inode_store_close(next); md_inode_store_close(child);
    next=reopen(path,"generation-next");
    for (int i=0;i<2;++i) {
        struct stat actual;
        fd=open_file(next,names[i],O_RDONLY);
        assert(!fstat(fd,&actual));
        const struct stat *expected=i ? &copied : &original[0];
        assert(actual.st_dev==expected->st_dev && actual.st_ino==expected->st_ino);
        source_object(next,fd,expected); close(fd);
    }
    struct stat alias;
    assert(!md_inode_stat(next,MD_INODE_ROOT,"/alias",0,&alias));
    assert(alias.st_dev==logical.st_dev && alias.st_ino==logical.st_ino && alias.st_nlink==2);
    fd=open_file(next,"/changed",O_RDWR); assert(pwrite(fd,"third",5,0)==5); close(fd);
    value(next,"/alias","third"); value(next,"/unchanged","lower");
    child=reopen(path,"generation-child"); base=reopen(path,"generation-base");
    value(child,"/alias","upper"); value(base,"/alias","lower");
    md_inode_store_close(base); md_inode_store_close(child); md_inode_store_close(next);
    puts("PASS reopened COW generations retain direct source bodies, hardlink identity and independent writes");
}
static void relocated_sources(const char *base) {
    char tree[PATH_MAX],moved[PATH_MAX],nested[PATH_MAX],source_path[PATH_MAX];
    assert(snprintf(tree,sizeof(tree),"%s/relocation",base)<(int)sizeof(tree));
    assert(snprintf(moved,sizeof(moved),"%s/relocated",base)<(int)sizeof(moved));
    assert(snprintf(nested,sizeof(nested),"%s/nested",tree)<(int)sizeof(nested));
    assert(!mkdir(tree,0700) && !mkdir(nested,0700));
    struct md_inode_store *a=store(tree,"image"),*b=store(tree,"child");
    enum { files=80 };
    for (int i=0;i<files;++i) {
        char name[32]; snprintf(name,sizeof(name),"/item-%d",i);
        assert(!close(open_file(a,name,O_CREAT|O_RDWR)));
    }
    int fd=open_file(a,"/file",O_CREAT|O_RDWR);
    assert(write(fd,"lower",5)==5); close(fd);
    assert(!md_inode_store_seal(a));
    struct md_inode_statistics stats={0};
    md_inode_measure(b,&stats);
    assert(!md_inode_snapshot(a,b));
    md_inode_measure(b,NULL);
    /* A snapshot must not compile a fresh update for each object. */
    assert(stats.prepare.calls && stats.prepare.calls<files);
    assert(!md_inode_store_seal(b));
    struct md_inode_store *c=store(nested,"next");
    assert(!md_inode_snapshot(b,c));
    sqlite3_stmt *q=NULL;
    assert(sqlite3_prepare_v2(c->db,"SELECT path FROM sources",-1,&q,NULL)==SQLITE_OK);
    assert(sqlite3_step(q)==SQLITE_ROW);
    assert(!strcmp((const char *)sqlite3_column_text(q,0),"../../image/objects"));
    sqlite3_finalize(q);
    md_inode_store_close(a); md_inode_store_close(b); md_inode_store_close(c);
    assert(!rename(tree,moved));
    assert(snprintf(nested,sizeof(nested),"%s/nested",moved)<(int)sizeof(nested));
    c=reopen(nested,"next"); value(c,"/file","lower");
    fd=open_file(c,"/file",O_RDWR); assert(pwrite(fd,"upper",5,0)==5); close(fd);
    a=reopen(moved,"image"); value(a,"/file","lower");
    md_inode_store_close(a); md_inode_store_close(c);
    /* Existing absolute source rows are converted transactionally before move. */
    b=reopen(moved,"child");
    assert(snprintf(source_path,sizeof(source_path),"%s/body",moved)<(int)sizeof(source_path));
    assert(!symlink("image/objects",source_path));
    assert(snprintf(source_path,sizeof(source_path),"%s/body/.",moved)<(int)sizeof(source_path));
    assert(sqlite3_prepare_v2(b->db,"UPDATE sources SET path=?1",-1,&q,NULL)==SQLITE_OK);
    assert(sqlite3_bind_text(q,1,source_path,-1,SQLITE_STATIC)==SQLITE_OK);
    assert(sqlite3_step(q)==SQLITE_DONE); sqlite3_finalize(q);
    md_inode_store_close(b);
    b=reopen(moved,"child"); value(b,"/file","lower");
    char directory[PATH_MAX];
    assert(!md_storage_directory_path(b->lifetime->root,directory,sizeof(directory)));
    /* GC must retain the same source owner as runtime admission, including
     * when a link to objects is followed by a directory component. */
    struct stat expected,actual;
    assert(!fstatat(b->lifetime->root,"../image",&expected,0));
    const char *names[]={source_path,"../body/","../body//./","../image/objects/."};
    for (unsigned i=0;i<sizeof(names)/sizeof(*names);++i) {
        char missing[PATH_MAX];
        assert(!md_storage_source_parent(directory,names[i],&actual,missing,sizeof(missing)));
        assert(expected.st_dev==actual.st_dev && expected.st_ino==actual.st_ino);
    }
    char missing[PATH_MAX];
    assert(!symlinkat("absent",b->lifetime->root,"dangling"));
    assert(md_storage_source_parent(directory,"dangling/.",&actual,missing,sizeof(missing))==-ESTALE);
    assert(!unlinkat(b->lifetime->root,"dangling",0));
    assert(!md_storage_source_parent(directory,"../image/absent/.",&actual,missing,sizeof(missing)));
    assert(expected.st_dev==actual.st_dev && expected.st_ino==actual.st_ino);
    assert(!mdi_runtime_begin(b));
    assert(!md_storage_sources_rebase(b->db,directory,directory,NULL));
    assert(!mdi_commit(b,0)); md_inode_store_close(b);
    assert(!rename(moved,tree)); b=reopen(tree,"child"); value(b,"/file","lower");
    md_inode_store_close(b);
    puts("PASS relative source links: nested snapshots, tree relocation, COW and absolute-link conversion");
}
static int reject_commit(void *ignored) { (void)ignored; return 1; }
static void source_transaction(const char *base,const char *external,int reject) {
    struct md_inode_store *s=store(base,reject ? "reject" : "rollback");
    const char *names[]={"source-kept","source-cancelled","source-reused"};
    int ids[3],pins[3];
    for (int i=0;i<3;++i) {
        char path[PATH_MAX];
        assert(snprintf(path,sizeof(path),"%s/%s-%s",i ? external : base,
            reject ? "reject" : "rollback",names[i])<(int)sizeof(path));
        struct md_inode_store *lower=NULL;
        assert(!md_inode_store_open(path,1,&lower));
        pins[i]=dup(lower->objects); assert(pins[i]>=0);
        md_inode_store_close(lower);
        assert(!mdi_begin(s,1));
        assert(!mdi_source_register(s,pins[i],&ids[i]) && !mdi_sources_open(s));
        unsigned committed_rights=MD_INODE_CUSTODY_ROOT_FDS+(i ? 2 : 0);
        assert(md_inode_custody_rights(s->lifetime)==committed_rights);
        struct md_inode_custody_parcel parcel={0};
        assert(!md_inode_custody_export(s->lifetime,&parcel) && parcel.count==committed_rights);
        md_inode_custody_parcel_close(&parcel);
        if (i==1 && reject) sqlite3_commit_hook(s->db,reject_commit,NULL);
        int r=mdi_commit(s,i==1 && !reject ? -ECANCELED : 0);
        if (i==1) {
            sqlite3_commit_hook(s->db,NULL,NULL);
            assert(reject ? r<0 : r==-ECANCELED);
            struct md_inode_store *exclusive=NULL;
            assert(!md_inode_store_open_exclusive(path,&exclusive));
            md_inode_store_close(exclusive);
        } else assert(!r);
        struct stat st; dev_t label;
        assert(!fstat(pins[i],&st));
        int foreign_rollback=i==1 && st.st_dev!=s->lifetime->device;
        assert(mdi_volume_label(s,st.st_dev,&label)==(foreign_rollback ? -EXDEV : 0));
    }
    assert(ids[1]==ids[2] && ids[0]!=ids[2]);
    struct md_inode_store *image=store(base,reject ? "image-reject" : "image-rollback");
    assert(!md_inode_store_seal(image));
    /* No visible names in s, but replacing its catalogue would discard two
     * committed sources while their lease descriptions are still held. */
    assert(md_inode_snapshot(image,s)==-ENOTEMPTY);
    md_inode_store_close(image);
    assert(!mdi_begin(s,1) && !mdi_sources_prune(s));
    assert(md_inode_custody_rights(s->lifetime)==MD_INODE_CUSTODY_ROOT_FDS+4);
    sqlite3_commit_hook(s->db,reject_commit,NULL);
    assert(mdi_commit(s,0)<0);
    sqlite3_commit_hook(s->db,NULL,NULL);
    assert(md_inode_custody_rights(s->lifetime)==MD_INODE_CUSTODY_ROOT_FDS+4);
    for (int i=0;i<3;++i) {
        struct stat expected,actual;
        if (i!=1) {
            assert(!fstat(pins[i],&expected) && !fstat(s->lifetime->sources[ids[i]],&actual));
            assert(expected.st_ino==actual.st_ino && expected.st_dev==actual.st_dev);
        }
        close(pins[i]);
    }
    md_inode_store_close(s);
}
static void channel_volume(const char *base,const char *image_base) {
    struct md_inode_store *source=store(image_base,"channel-source"),*s=store(base,"channel-store");
    assert(!md_inode_mkfifo(source,-1,"fifo",0600) && !md_inode_mkfifo(s,-1,"fifo",0600));
    struct mdi_node from,to;
    assert(!mdi_begin(source,0) && !mdi_begin(s,1));
    assert(!mdi_catalogue_lookup(source,MDI_ROOT,"fifo",&from) && !mdi_catalogue_lookup(s,MDI_ROOT,"fifo",&to));
    assert(!mdi_channel_copy(s,&to,source,&from) && !mdi_finish(s,0) && !mdi_finish(source,0));
    long long old=(long long)(s->lifetime->device^65536);
    long long old_source=(long long)(source->lifetime->device^65536);
    /* Local: the directory row alone was edited. Cross-volume: both original
     * numbers changed. Neither fixture has a regular body in this source. */
    char *sql=sqlite3_mprintf("UPDATE objects SET device=%lld; UPDATE backings SET device=%lld;"
        "UPDATE sources SET device=%lld",old,old,source->lifetime->device==s->lifetime->device
            ? (long long)source->lifetime->device : old_source);
    assert(sql && !mdi_sql(s,sql)); sqlite3_free(sql); md_inode_store_close(s);
    s=reopen(base,"channel-store");
    char channel[33]; int origin;
    assert(!mdi_begin(s,0) && !mdi_channel(s,&to,channel,&origin) && !mdi_finish(s,0));
    assert(origin>0 && !strcmp(channel,from.id));
    md_inode_store_close(s); md_inode_store_close(source);
}
static void replaced_upper(struct md_inode_store *s,int lower,int upper) {
    struct mdi_node node;
    assert(!mdi_begin(s,0) && !mdi_fd(s,upper,&node) && !mdi_finish(s,0));
    assert(!renameat(s->objects,node.backing,s->objects,"held-upper"));
    int other=openat(s->objects,node.backing,O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600);
    assert(other>=0 && write(other,"keep",4)==4);
    /* A retained lower descriptor identifies the logical object, not the
     * file now occupying its upper backing name. Check before any effect. */
    int truncated=md_inode_reopen(s,lower,O_WRONLY|O_TRUNC,0);
    char data[5];
    assert(pread(other,data,sizeof(data),0)==4 && !memcmp(data,"keep",4));
    assert(truncated==-EIO);
    struct md_identity root=md_identity_new(0,0);
    s->identity=&root;
    assert(md_inode_reopen(s,lower,O_PATH,0)==-EIO);
    assert(md_inode_reopen(s,lower,O_PATH|O_NOFOLLOW,0)==-EIO);
    struct md_open_completion plan;
    assert(md_inode_plan_reopen(s,lower,O_PATH,0,&plan,1)==-EIO);
    s->identity=NULL;
    md_identity_release(&root);
    assert(pread(lower,data,sizeof(data),0)==5 && !memcmp(data,"lower",5));
    assert(pread(upper,data,sizeof(data),0)==5 && !memcmp(data,"upper",5));
    assert(!close(other) && !renameat(s->objects,"held-upper",s->objects,node.backing));
    int restored=md_inode_reopen(s,lower,O_RDONLY,0);
    assert(restored>=0 && pread(restored,data,sizeof(data),0)==5 && !memcmp(data,"upper",5));
    assert(!close(restored));
}
static void renumbered(const char *base,const char *image_base,int repaired) {
    const char *name=repaired ? "repaired-device" : "old-device";
    struct md_inode_store *lower=store(image_base,repaired ? "image-r" : "image-d");
    struct md_inode_store *s=store(base,name);
    int fd=open_file(lower,"/body",O_CREAT|O_RDWR);
    assert(write(fd,"lower",5)==5); close(fd);
    assert(!md_inode_store_seal(lower) && !md_inode_snapshot(lower,s));
    struct stat expected,actual;
    assert(!md_inode_stat(s,MD_INODE_ROOT,"/body",0,&expected));
    /* Change only the cold catalogue; real descriptors retain their host identity. */
    long long old=(long long)(s->lifetime->device^65536);
    long long previous_lower=(long long)(lower->lifetime->device^65536);
    char *sql=sqlite3_mprintf("DELETE FROM properties WHERE key GLOB 'volume-*';"
        "UPDATE objects SET device=CASE source WHEN 0 THEN %lld ELSE %lld END;"
        "UPDATE backings SET device=CASE source WHEN 0 THEN %lld ELSE %lld END;"
        "UPDATE sources SET device=%lld;"
        "CREATE TRIGGER no_rekey_o BEFORE UPDATE ON objects BEGIN SELECT RAISE(ABORT,'rewrote object'); END;"
        "CREATE TRIGGER no_rekey_b BEFORE UPDATE ON backings BEGIN SELECT RAISE(ABORT,'rewrote backing'); END;",
        old,previous_lower,old,previous_lower,repaired ? (long long)lower->lifetime->device : previous_lower);
    assert(sql && !mdi_sql(s,sql)); sqlite3_free(sql);
    md_inode_store_close(s);
    s=reopen(base,name);
    assert(!mdi_sql(s,"DROP TRIGGER no_rekey_o; DROP TRIGGER no_rekey_b"));
    int before=open_file(s,"/body",O_RDONLY);
    struct mdi_node wrong;
    assert(!fstat(before,&actual));
    actual.st_dev=(dev_t)previous_lower;
    assert(!mdi_begin(s,0) && mdi_descriptor_node(s,&actual,&wrong)==-EXDEV && !mdi_finish(s,0));
    assert(!md_inode_fstat(s,before,&actual) && actual.st_dev==expected.st_dev && actual.st_ino==expected.st_ino);
    value(s,"/body","lower");
    fd=open_file(s,"/body",O_RDWR);
    assert(pwrite(fd,"upper",5,0)==5 && !md_inode_fstat(s,before,&actual));
    replaced_upper(s,before,fd);
    assert(!mdi_begin(s,1) && !mdi_sources_prune(s) && !mdi_commit(s,0));
    assert(!fstat(before,&actual));
    source_object(s,before,&actual);
    close(fd); close(before);
    md_inode_store_close(s);
    s=reopen(base,name); value(s,"/body","upper"); value(lower,"/body","lower");
    struct mdi_node node;
    fd=open_file(s,"/body",O_RDONLY);
    assert(!mdi_begin(s,0) && !mdi_fd(s,fd,&node) && !mdi_finish(s,0));
    assert(!renameat(s->objects,node.backing,s->objects,"saved"));
    int substitute=openat(s->objects,node.backing,O_CREAT|O_EXCL|O_RDWR,0600);
    assert(substitute>=0 && md_inode_stat(s,MD_INODE_ROOT,"/body",0,&actual)==-EIO);
    close(substitute); close(fd);
    assert(!renameat(s->objects,"saved",s->objects,node.backing));
    assert(!md_inode_store_seal(s));
    struct md_inode_store *child=store(base,repaired ? "next-r" : "next-d");
    assert(!md_inode_snapshot(s,child));
    value(child,"/body","upper");
    md_inode_store_close(child);
    md_inode_store_close(s);
    assert(!renameat(lower->lifetime->root,"objects",lower->lifetime->root,"saved"));
    assert(!mkdirat(lower->lifetime->root,"objects",0700));
    char path[PATH_MAX]; assert(snprintf(path,sizeof(path),"%s/%s",base,name)<(int)sizeof(path));
    assert(md_inode_store_open(path,0,&s)==-ESTALE && !s);
    assert(!unlinkat(lower->lifetime->root,"objects",AT_REMOVEDIR));
    assert(!renameat(lower->lifetime->root,"saved",lower->lifetime->root,"objects"));
    s=reopen(base,name);
    assert(!renameat(s->objects,MDI_ROOT,s->objects,"saved-root"));
    assert(!mkdirat(s->objects,MDI_ROOT,0700));
    md_inode_store_close(s);
    assert(md_inode_store_open_inspect(path,&s)==-ESTALE && !s);
    md_inode_store_close(lower);
}
int main(int argc, char **argv) {
    if (argc==4 && !strcmp(argv[1],"--two-volumes")) {
        struct stat a,b;
        assert(!stat(argv[2],&a) && !stat(argv[3],&b) && a.st_dev!=b.st_dev);
        renumbered(argv[2],argv[3],0);
        renumbered(argv[2],argv[3],1);
        channel_volume(argv[2],argv[3]);
        source_transaction(argv[2],argv[3],0);
        source_transaction(argv[2],argv[3],1);
        puts("PASS independent renumbering of two physical filesystems");
        return 0;
    }
    if (argc == 4 && !strcmp(argv[1], "--imported")) {
        struct md_inode_store *s = NULL, *other = NULL;
        assert(!md_inode_store_open(argv[2], 0, &s));
        assert(md_inode_store_open_exclusive(argv[2], &other) == -EBUSY && !other);
        int source = open(argv[3], O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        assert(source >= 0 && flock(source, LOCK_EX | LOCK_NB) == -1 && errno == EWOULDBLOCK);
        int old = open_file(s, "/data/file", O_RDONLY);
        struct stat before, after;
        assert(!md_inode_fstat(s, old, &before));
        int fd = open_file(s, "/data/alias", O_RDWR);
        assert(pwrite(fd, "upper", 5, 0) == 5);
        assert(!md_inode_fstat(s, fd, &after));
        assert(before.st_ino == after.st_ino && before.st_dev == after.st_dev && after.st_nlink == 2);
        close(fd);
        value(s, "/data/file", "upper"); value(s, "/data/alias", "upper");
        char old_data[5]; assert(pread(old, old_data, 5, 0) == 5 && !memcmp(old_data, "lower", 5));
        close(old); md_inode_store_close(s);
        assert(!flock(source, LOCK_EX | LOCK_NB)); close(source);
        assert(!md_inode_store_open_exclusive(argv[2], &s)); md_inode_store_close(s);
        puts("PASS imported pool copy-up, hardlink identity, retained FD and lifetime leases");
        return 0;
    }
    assert(argc == 2 && argv[1][0] == '/'); assert(!mkdir(argv[1], 0700));
    renumbered(argv[1],argv[1],0);
    renumbered(argv[1],argv[1],1);
    channel_volume(argv[1],argv[1]);
    source_transaction(argv[1],argv[1],0);
    source_transaction(argv[1],argv[1],1);
    struct md_inode_store *base = store(argv[1], "base"), *a = store(argv[1], "a"), *b = store(argv[1], "b");
    assert(!md_inode_mkdir(base, MD_INODE_ROOT, "/data", 0700));
    int fd = open_file(base, "/data/file", O_CREAT | O_RDWR);
    assert(write(fd, "lower", 5) == 5); close(fd);
    assert(!md_inode_link(base, MD_INODE_ROOT, "/data/file", MD_INODE_ROOT, "/data/alias", 0));
    assert(!md_inode_symlink(base, "/data/file", MD_INODE_ROOT, "/link"));
    assert(!md_inode_store_seal(base));
    assert(md_inode_open(base, MD_INODE_ROOT, "/data/file", O_RDWR, 0) == -EROFS);
    int result = md_inode_snapshot(base, a);
    if (result) fprintf(stderr, "snapshot errno=%d\n", -result);
    assert(!result); assert(!md_inode_snapshot(base, b));
    int lower = open_file(a, "/data/file", O_RDONLY), image = open_file(base, "/data/file", O_RDONLY);
    struct stat first, shared, logical;
    assert(!fstat(lower, &first) && !fstat(image, &shared));
    assert(first.st_dev == shared.st_dev && first.st_ino == shared.st_ino);
    source_object(a,lower,&first);
    assert(!md_inode_fstat(a, lower, &logical));
    int watch = md_inode_watch_create(a, IN_NONBLOCK);
    assert(watch >= 0);
    int wd = md_inode_watch_add(a, watch, lower, IN_MODIFY | IN_CLOSE_WRITE);
    assert(wd > 0);
    fd = open_file(a, "/data/alias", O_RDWR);
    struct stat copied, stable;
    assert(!fstat(fd, &copied) && !md_inode_fstat(a, fd, &stable));
    assert(copied.st_ino != first.st_ino && stable.st_ino == logical.st_ino
        && stable.st_dev == logical.st_dev && stable.st_nlink == 2);
    assert(pwrite(fd, "upper", 5, 0) == 5);
    assert(md_inode_watch_add(a, watch, fd, IN_MODIFY | IN_CLOSE_WRITE) == wd);
    close(fd);
    char events[4096];
    ssize_t n = md_inode_watch_read(a, watch, events, sizeof(events), NULL, NULL);
    assert(n > 0);
    int modified = 0;
    for (size_t offset = 0; offset < (size_t)n;) {
        struct md_test_watch_event e;
        assert(md_test_watch_next(events,(size_t)n,&offset,&e));
        if (e.wd == wd && (e.mask & IN_MODIFY)) modified++;
    }
    assert(modified == 1);
    value(a, "/data/file", "upper"); value(a, "/data/alias", "upper");
    value(b, "/data/file", "lower"); value(base, "/data/file", "lower");
    char old[6] = {0}; assert(pread(lower, old, 5, 0) == 5 && !strcmp(old, "lower"));
    /* A pre-copy FD keeps its original bytes, not its original permissions. */
    struct md_identity root=md_identity_new(0,0),reader=md_identity_new(2301,2301);
    struct md_fs_request check={.operation=MD_FS_ACCESS,.directory={lower,-1},.mode=R_OK};
    a->identity=&root;
    assert(!md_inode_import_metadata(a,lower,2301,2301,0400));
    a->identity=&reader;
    assert(!md_inode_metadata(a,&check));
    check.mode=W_OK;
    assert(md_inode_metadata(a,&check)==-EACCES);
    a->identity=NULL; md_identity_release(&reader); md_identity_release(&root);
    int metadata = md_inode_reopen(a, lower, O_PATH | O_CLOEXEC, 1); assert(metadata >= 0);
    assert(!fstat(metadata, &shared) && shared.st_ino == copied.st_ino); close(metadata);
    assert(!md_inode_rename(a, MD_INODE_ROOT, "/data/file", MD_INODE_ROOT, "/data/renamed", 0));
    assert(!md_inode_unlink(a, MD_INODE_ROOT, "/data/alias", 0));
    assert(!md_inode_unlink(a, MD_INODE_ROOT, "/data/renamed", 0));
    metadata = md_inode_reopen(a, lower, O_RDONLY | O_CLOEXEC, 0); assert(metadata >= 0);
    assert(pread(metadata, old, 5, 0) == 5 && !strcmp(old, "upper")); close(metadata);
    assert(!md_inode_fstat(a, lower, &stable) && stable.st_nlink == 0 && stable.st_ino == logical.st_ino);
    source_object(a,lower,&first);
    int sibling = open_file(b, "/data/file", O_RDONLY);
    struct md_fs_request attr={.operation=MD_FS_XATTR_OBJECT,.directory={sibling,-1},
        .path={NULL,"user.md-copy"},.mode=MD_FS_XATTR_SET,.value="own",.value_size=3,.capacity=3};
    struct md_fs_result reply={.fd=-1};
    md_inode_xattr(b,&attr,&reply,NULL); assert(!reply.error && reply.fd<0);
    char names[256]; struct md_fs_output output={.data=names,.capacity=sizeof(names)};
    attr.mode=MD_FS_XATTR_LIST; attr.path[1]=NULL; attr.value=NULL; attr.value_size=0; attr.capacity=sizeof(names);
    md_inode_xattr(b,&attr,&reply,&output); assert(!reply.error && reply.position>0);
    ssize_t bytes=reply.position;
    int found = 0;
    for (ssize_t i=0;i<bytes;i+=strlen(names+i)+1) found |= !strcmp(names+i,"user.md-copy");
    attr.mode=MD_FS_XATTR_GET; attr.path[1]="user.md-copy"; attr.capacity=sizeof(old);
    output=(struct md_fs_output){.data=old,.capacity=sizeof(old)};
    md_inode_xattr(b,&attr,&reply,&output);
    assert(found && !reply.error && reply.position==3 && !memcmp(old,"own",3));
    close(sibling);
    errno=0; assert(fgetxattr(image,"user.md-copy",old,sizeof(old))==-1 && errno==ENODATA);
    fd = open_file(b, "/data/file", O_RDWR);
    void *map = mmap(NULL, 5, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0); assert(map != MAP_FAILED);
    memcpy(map, "mmaps", 5); assert(!msync(map, 5, MS_SYNC)); munmap(map, 5); close(fd);
    value(b, "/data/alias", "mmaps"); value(base, "/data/file", "lower");
    close(watch); close(lower); close(image);
    md_inode_store_close(b); md_inode_store_close(a); md_inode_store_close(base);
    generations(argv[1]);
    relocated_sources(argv[1]);
    puts("PASS backing-source lease retains the exact lower object across copy-up, rename and unlink");
    puts("PASS shared snapshots, copy-up, hardlinks, stable identity, retained FDs, file watches and native mmap");
    return 0;
}
