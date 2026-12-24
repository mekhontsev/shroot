#define _GNU_SOURCE
#include "image_layer.h"
#include "image_export.h"
#include "image_files.h"
#include "image_maintenance.h"
#include "image_pool.h"
#include "image_publish.h"
#include "image_backup.h"
#include "inode_internal.h"
#include "inode_xattr.h"
#include "storage_database.h"
#include "fs_operation.h"
#include "test_fd_capacity.h"
#include <archive.h>
#include <archive_entry.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <sys/xattr.h>

static int count_work(void *value) { ++*(unsigned long long *)value; return 0; }
static void entry_cap(struct archive *a,const char *name,const char *link,const char *symlink,unsigned cap) {
    struct archive_entry *e=archive_entry_new(); assert(e);
    archive_entry_set_pathname(e,name);
    archive_entry_set_filetype(e,symlink ? S_IFLNK : name[strlen(name)-1]=='/' ? S_IFDIR : S_IFREG);
    archive_entry_set_perm(e,0600);
    if (link) archive_entry_set_hardlink(e,link);
    if (symlink) archive_entry_set_symlink(e,symlink);
    uint32_t capability[]={0x02000001,cap,0,0,0};
    if (cap) archive_entry_xattr_add_entry(e,"security.capability",capability,sizeof(capability));
    assert(archive_write_header(a,e)==ARCHIVE_OK);
    archive_entry_free(e);
}
static void entry(struct archive *a,const char *name,const char *link,const char *symlink) {
    entry_cap(a,name,link,symlink,0);
}
static void proot_backup(const char *base) {
    enum { VALID, NO_MANIFEST, MIXED, CROSS_LINK, FLAT, NO_ROOT, WRONG_ROOT, EMPTY, UNKNOWN_MEMBER };
    for (int test=VALID; test<=UNKNOWN_MEMBER; ++test) {
        char image[PATH_MAX],tar[PATH_MAX];
        snprintf(image,sizeof(image),"%s/proot-%d",base,test);
        snprintf(tar,sizeof(tar),"%s/archive",base);
        int fd=open(tar,O_CREAT|O_TRUNC|O_RDWR|O_CLOEXEC,0600); assert(fd>=0);
        struct archive *a=archive_write_new(); assert(a);
        assert(archive_write_set_format_pax_restricted(a)==ARCHIVE_OK);
        assert(archive_write_open_fd(a,fd)==ARCHIVE_OK);
        if (test!=NO_MANIFEST) entry(a,"demo/manifest.json",NULL,NULL);
        if (test!=NO_ROOT) entry(a,"demo/rootfs/",NULL,test==WRONG_ROOT ? "elsewhere" : NULL);
        if (test!=EMPTY) {
            entry(a,"demo/rootfs/ref",test==CROSS_LINK ? "demo/manifest.json" : "demo/rootfs/home/file",NULL);
            entry(a,"demo/rootfs/home/file",NULL,NULL);
            entry(a,"demo/rootfs/sym",NULL,"/home/file");
        }
        if (test==MIXED) entry(a,"other/rootfs/file",NULL,NULL);
        if (test==FLAT) entry(a,"etc/os-release",NULL,NULL);
        if (test==UNKNOWN_MEMBER) entry(a,"demo/rootfs-extra/file",NULL,NULL);
        assert(archive_write_close(a)==ARCHIVE_OK); archive_write_free(a);
        int r=md_image_archive_snapshot(fd,image,MD_ARCHIVE_PROOT_DISTRO); close(fd);
        if (test>NO_MANIFEST) { assert(r<0 && access(image,F_OK)<0 && errno==ENOENT); continue; }
        assert(!r);
        struct md_inode_store *s=NULL; assert(!md_inode_store_open(image,0,&s));
        struct stat file,ref,sym;
        assert(!md_inode_stat(s,-1,"/home/file",0,&file));
        assert(!md_inode_stat(s,-1,"/ref",0,&ref) && ref.st_ino==file.st_ino && file.st_nlink==2);
        assert(!md_inode_stat(s,-1,"/sym",0,&sym) && sym.st_ino==file.st_ino);
        assert(md_inode_stat(s,-1,"/demo",0,&ref)==-ENOENT);
        assert(md_inode_stat(s,-1,"/manifest.json",0,&ref)==-ENOENT);
        md_inode_store_close(s);
        if (test==VALID) {
            char *text=NULL; size_t size=0;
            FILE *out=open_memstream(&text,&size); assert(out);
            char *read[]={"/missing","/home","/sym","--next","/absent"};
            assert(!md_image_files(out,image,"read","8",5,read));
            char *list[]={"/ref","/home"};
            assert(!md_image_files(out,image,"list","5",2,list));
            assert(!md_image_files(out,image,"list","4",2,list));
            char *invalid[]={"/ref","--next"};
            assert(md_image_files(out,image,"read","1",2,invalid)==-EINVAL);
            assert(md_image_files(out,image,"read","131073",2,list)==-EINVAL);
            assert(!fclose(out));
            assert(!strcmp(text,"2:\n-\n1:66696c6500\n-\n")); free(text);
        }
    }
    puts("PASS PRoot-Distro: root projection, hardlinks, symlinks and atomic rejection of incorrect backups");
}
static unsigned long long chain(const char *base,unsigned count,int cycle,int symlinks) {
    char path[PATH_MAX]; snprintf(path,sizeof(path),"%s/%u-%d-%d",base,count,cycle,symlinks);
    struct md_inode_store *s=NULL; assert(!md_inode_store_open(path,1,&s));
    char tar[PATH_MAX]; snprintf(tar,sizeof(tar),"%s/archive",base);
    int fd=open(tar,O_CREAT|O_TRUNC|O_RDWR|O_CLOEXEC,0600); assert(fd>=0);
    struct archive *a=archive_write_new(); assert(a);
    assert(archive_write_set_format_pax_restricted(a)==ARCHIVE_OK);
    assert(archive_write_open_fd(a,fd)==ARCHIVE_OK);
    for (unsigned i=0;i<count;++i) {
        char name[32],target[32];
        snprintf(name,sizeof(name),"link-%u",i);
        snprintf(target,sizeof(target),"link-%u",cycle && i+1==count ? 0 : i+1);
        entry(a,name,target,NULL);
    }
    if (!cycle) {
        char name[32]; snprintf(name,sizeof(name),"link-%u",count);
        entry(a,name,NULL,symlinks ? "destination" : NULL);
    }
    assert(archive_write_close(a)==ARCHIVE_OK); archive_write_free(a);
    uint64_t bytes=0,entries=0; unsigned long long work=0;
    sqlite3_progress_handler(s->db,1,count_work,&work);
    struct md_inode_statistics stats={0};
    md_inode_measure(s,&stats);
    int r=md_image_rootfs(s,fd,&bytes,&entries);
    sqlite3_progress_handler(s->db,0,NULL,NULL);
    assert(r==(cycle ? -ENOENT : 0)); close(fd);
    /* No per-link SQL compilation, including deferred targets and rollback. */
    assert(stats.prepare.calls && stats.prepare.calls < count);
    if (!cycle) {
        struct stat first,last; char name[32]; snprintf(name,sizeof(name),"link-%u",count);
        assert(!md_inode_stat(s,-1,"link-0",AT_SYMLINK_NOFOLLOW,&first));
        assert(!md_inode_stat(s,-1,name,AT_SYMLINK_NOFOLLOW,&last));
        assert(first.st_ino==last.st_ino && first.st_nlink==count+1);
        assert((first.st_mode&S_IFMT)==(symlinks ? S_IFLNK : S_IFREG));
    } else {
        struct stat st; assert(md_inode_stat(s,-1,"link-0",0,&st)==-ENOENT);
    }
    md_inode_store_close(s); return work;
}
static void literal_tree(const char *base) {
    char path[PATH_MAX],tar[PATH_MAX];
    snprintf(path,sizeof(path),"%s/literal",base);
    snprintf(tar,sizeof(tar),"%s/archive",base);
    struct md_inode_store *s=NULL;
    assert(!md_inode_store_open(path,1,&s));
    for (unsigned attempt=0;attempt<2;++attempt) {
        int fd=open(tar,O_CREAT|O_TRUNC|O_RDWR|O_CLOEXEC,0600); assert(fd>=0);
        struct archive *a=archive_write_new(); assert(a);
        assert(archive_write_set_format_pax_restricted(a)==ARCHIVE_OK);
        assert(archive_write_add_filter_gzip(a)==ARCHIVE_OK);
        assert(archive_write_open_fd(a,fd)==ARCHIVE_OK);
        entry(a,"literal",NULL,NULL);
        entry(a,".wh.literal",NULL,NULL);
        if (!attempt) entry(a,"./literal",NULL,NULL);
        assert(archive_write_close(a)==ARCHIVE_OK); archive_write_free(a);
        uint64_t bytes=0,entries=0;
        int r=md_image_rootfs(s,fd,&bytes,&entries);
        close(fd);
        struct stat st;
        if (!attempt) {
            assert(r<0 && md_inode_stat(s,-1,"literal",0,&st)==-ENOENT);
            assert(md_inode_stat(s,-1,".wh.literal",0,&st)==-ENOENT);
        } else {
            assert(!r && entries==2 && !bytes);
            assert(!md_inode_stat(s,-1,"literal",0,&st));
            assert(!md_inode_stat(s,-1,".wh.literal",0,&st));
        }
    }
    md_inode_store_close(s);
}
static void dependency_paths(const char *base) {
    for (unsigned test=0;test<3;++test) {
        char path[PATH_MAX]; snprintf(path,sizeof(path),"%s/paths-%u",base,test);
        struct md_inode_store *s=NULL; assert(!md_inode_store_open(path,1,&s));
        char tar[PATH_MAX]; snprintf(tar,sizeof(tar),"%s/archive",base);
        int fd=open(tar,O_CREAT|O_TRUNC|O_RDWR|O_CLOEXEC,0600); assert(fd>=0);
        struct archive *a=archive_write_new(); assert(a);
        assert(archive_write_set_format_pax_restricted(a)==ARCHIVE_OK);
        assert(archive_write_open_fd(a,fd)==ARCHIVE_OK);
        entry(a,"result","alias/file",NULL);
        entry(a,"second","result",NULL);
        entry(a,"alias","sym",NULL);
        entry(a,"sym",NULL,"dir");
        entry(a,"dir/",NULL,NULL);
        if (test!=1) entry(a,"dir/file",NULL,NULL);
        if (test==2) entry(a,"forbidden","dir",NULL);
        assert(archive_write_close(a)==ARCHIVE_OK); archive_write_free(a);
        uint64_t bytes=0,entries=0;
        struct md_inode_statistics stats={0}; md_inode_measure(s,&stats);
        assert(md_image_rootfs(s,fd,&bytes,&entries)==(test==1 ? -ENOENT : test==2 ? -EPERM : 0));
        assert(!s->directory_sync_batch && stats.sync_directory.calls==(test ? 0 : 1));
        /* One local file body, independent of hardlink count. */
        assert(stats.sync_object.calls==(test==1 ? 0 : 1));
        close(fd);
        struct stat st;
        if (test) assert(md_inode_stat(s,-1,"result",0,&st)==-ENOENT);
        else {
            assert(!md_inode_stat(s,-1,"result",0,&st) && st.st_nlink==3);
            struct stat alias; assert(!md_inode_stat(s,-1,"alias",AT_SYMLINK_NOFOLLOW,&alias));
            assert(S_ISLNK(alias.st_mode) && alias.st_nlink==2);
        }
        md_inode_store_close(s);
    }
    puts("PASS image hardlinks: missing intermediate aliases, branching, absent target and directory rejection");
}
static void metadata_order(const char *base) {
    char path[PATH_MAX]; snprintf(path,sizeof(path),"%s/order",base);
    struct md_inode_store *s=NULL; assert(!md_inode_store_open(path,1,&s));
    char tar[PATH_MAX]; snprintf(tar,sizeof(tar),"%s/archive",base);
    int fd=open(tar,O_CREAT|O_TRUNC|O_RDWR|O_CLOEXEC,0600); assert(fd>=0);
    struct archive *a=archive_write_new(); assert(a);
    assert(archive_write_set_format_pax_restricted(a)==ARCHIVE_OK);
    assert(archive_write_open_fd(a,fd)==ARCHIVE_OK);
    entry_cap(a,"first","last",NULL,1);
    entry_cap(a,"middle","file",NULL,2);
    entry_cap(a,"last","file",NULL,4);
    entry(a,"file",NULL,NULL);
    assert(archive_write_close(a)==ARCHIVE_OK); archive_write_free(a);
    uint64_t bytes=0,entries=0; assert(!md_image_rootfs(s,fd,&bytes,&entries)); close(fd);
    fd=md_inode_open(s,-1,"file",O_RDONLY,0); assert(fd>=0);
    uint32_t capability[5];
    struct md_fs_request q={.operation=MD_FS_GETCAP,.directory={fd,-1}};
    assert(md_inode_capability(s,&q,capability,sizeof(capability))==sizeof(capability));
    assert(capability[1]==1); /* first resolves in pass 1, after middle and last. */
    close(fd); md_inode_store_close(s);
    puts("PASS image hardlinks preserve pass/entry capability ordering");
}
static void library_relocation(const char *base) {
    char root[PATH_MAX],target[PATH_MAX],images[PATH_MAX],instances[PATH_MAX],layers[PATH_MAX];
    char image[PATH_MAX],instance[PATH_MAX];
    assert(snprintf(root,sizeof(root),"%s/library",base)<(int)sizeof(root));
    assert(snprintf(target,sizeof(target),"%s/relocated-library",base)<(int)sizeof(target));
    assert(!mkdir(root,0700));
    assert(snprintf(images,sizeof(images),"%s/images",root)<(int)sizeof(images));
    assert(snprintf(instances,sizeof(instances),"%s/instances",root)<(int)sizeof(instances));
    assert(snprintf(layers,sizeof(layers),"%s/layers",root)<(int)sizeof(layers));
    assert(!mkdir(images,0700) && !mkdir(instances,0700) && !mkdir(layers,0700));
    assert(snprintf(image,sizeof(image),"%s/base",images)<(int)sizeof(image));
    assert(snprintf(instance,sizeof(instance),"%s/child",instances)<(int)sizeof(instance));
    struct md_inode_store *a=NULL,*b=NULL;
    assert(!md_inode_store_open(image,1,&a));
    int fd=md_inode_open(a,MD_INODE_ROOT,"/file",O_CREAT|O_RDWR,0600); assert(fd>=0);
    assert(write(fd,"data",4)==4); close(fd);
    assert(!md_inode_store_seal(a));
    struct md_image_publish publication;
    assert(!md_image_publish_begin(instance,&publication));
    assert(!md_inode_store_open(publication.path,1,&b));
    assert(!md_inode_snapshot(a,b)); md_inode_store_close(b); b=NULL;
    assert(!md_image_publish_store(&publication)); md_image_publish_close(&publication);
    assert(!md_inode_store_open(instance,0,&b));
    fd=md_inode_open(b,MD_INODE_ROOT,"/file",O_RDONLY,0); assert(fd>=0);
    struct stat body; assert(!fstat(fd,&body)); close(fd);
    /* Model an installed absolute-source store before the layout update. */
    char *sql=sqlite3_mprintf("UPDATE sources SET path='%q/objects'",image); assert(sql);
    assert(sqlite3_exec(b->db,sql,NULL,NULL,NULL)==SQLITE_OK); sqlite3_free(sql);
    assert(md_image_relocate_library(root,target)==-EBUSY);
    assert(!access(root,F_OK) && access(target,F_OK));
    md_inode_store_close(a); md_inode_store_close(b);
    assert(!mkdir(target,0700));
    assert(md_image_relocate_library(root,target)==-EEXIST); assert(!rmdir(target));
    int lease=open(image,O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(lease>=0);
    assert(!flock(lease,LOCK_SH|LOCK_NB));
    assert(md_image_relocate_library(root,target)==-EBUSY); close(lease);
    /* A path stored with an embedded NUL must not be resolved as its prefix. */
    int dir=open(instance,O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(dir>=0);
    sqlite3 *db=NULL;
    assert(!md_database_open(dir,"namespace.db",0,&db));
    assert(sqlite3_exec(db,"UPDATE sources SET path=path||char(0)||'suffix'",NULL,NULL,NULL)==SQLITE_OK);
    assert(sqlite3_close(db)==SQLITE_OK);
    assert(md_image_relocate_library(root,target)==-EINVAL);
    b=NULL;
    assert(md_inode_store_open_inspect(instance,&b)<0 && !b);
    assert(!md_database_open(dir,"namespace.db",0,&db));
    assert(sqlite3_exec(db,"UPDATE sources SET path=substr(path,1,instr(path,char(0))-1)",NULL,NULL,NULL)==SQLITE_OK);
    assert(sqlite3_close(db)==SQLITE_OK);
    close(dir);
    char objects[PATH_MAX],external[PATH_MAX];
    assert(snprintf(objects,sizeof(objects),"%s/objects",image)<(int)sizeof(objects));
    assert(snprintf(external,sizeof(external),"%s/external-objects",base)<(int)sizeof(external));
    assert(!rename(objects,external) && !symlink(external,objects));
    assert(md_image_relocate_library(root,target)==-EXDEV);
    assert(!access(root,F_OK) && access(target,F_OK));
    assert(!unlink(objects) && !rename(external,objects));
    assert(!md_image_relocate_library(root,target));
    assert(access(root,F_OK) && !access(target,F_OK));
    assert(snprintf(instance,sizeof(instance),"%s/instances/child",target)<(int)sizeof(instance));
    assert(!md_inode_store_open(instance,0,&b));
    fd=md_inode_open(b,MD_INODE_ROOT,"/file",O_RDONLY,0); assert(fd>=0);
    char value[4]; struct stat moved;
    assert(read(fd,value,4)==4 && !memcmp(value,"data",4) && !fstat(fd,&moved)); close(fd);
    assert(body.st_ino==moved.st_ino && body.st_dev==moved.st_dev);
    sqlite3_stmt *q=NULL;
    assert(sqlite3_prepare_v2(b->db,"SELECT path FROM sources",-1,&q,NULL)==SQLITE_OK);
    assert(sqlite3_step(q)==SQLITE_ROW && *(const char *)sqlite3_column_text(q,0)!='/');
    sqlite3_finalize(q); md_inode_store_close(b);
    char archive[PATH_MAX],restored[PATH_MAX];
    assert(snprintf(archive,sizeof(archive),"%s/backup.tar.zst",base)<(int)sizeof(archive));
    assert(snprintf(restored,sizeof(restored),"%s/restored",base)<(int)sizeof(restored));
    assert(!md_image_backup(instance,archive));
    assert(!md_image_archive_import(archive,restored,MD_ARCHIVE_BACKUP));
    assert(!md_inode_store_open(restored,0,&b));
    fd=md_inode_open(b,MD_INODE_ROOT,"/file",O_RDONLY,0); assert(fd>=0);
    assert(read(fd,value,4)==4 && !memcmp(value,"data",4)); close(fd);
    md_inode_store_close(b);
    puts("PASS offline library relocation retains bodies; live/occupied destinations and escaping sources are refused");
    puts("PASS relocated library backup and independent restore publish regular archives and directory stores");
}

/* Emit plain POSIX extended headers independently of the writer's locale
 * and its automatic hdrcharset=BINARY fallback. */
static void pax_member(int fd, char type, const char *path, const char *link) {
    char record[3][512]={{0}};
    int n=snprintf(record[1],512,"%zu path=%s\n",strlen(path)+9,path);
    assert(n>=10 && n<100);
    if (type=='0') {
        const char attr[]="SCHILY.xattr.trusted.a%20b=v\n";
        int extra=snprintf(record[1]+n,512-n,"%zu %s",strlen(attr)+3,attr);
        assert(extra==(int)strlen(attr)+3);
        n+=extra;
    }
    if (link) {
        int extra=snprintf(record[1]+n,512-n,"%zu linkpath=%s\n",strlen(link)+13,link);
        assert(extra>=10 && extra<100);
        n+=extra;
    }
    for (int i=0;i<=2;i+=2) {
        char *h=record[i];
        strcpy(h,i ? "fallback" : "PaxHeader");
        strcpy(h+100,"0000600");
        snprintf(h+124,12,"%011o",i ? 0 : (unsigned)n);
        memset(h+148,' ',8);
        h[156]=i ? type : 'x';
        memcpy(h+257,"ustar\0" "00",8);
        unsigned sum=0;
        for (int j=0;j<512;++j) sum+=(unsigned char)h[j];
        snprintf(h+148,7,"%06o",sum);
    }
    assert(write(fd,record,sizeof(record))==sizeof(record));
}
static void pax_names(const char *base) {
    const char composed[]="caf\xc3\xa9", decomposed[]="cafe\xcc\x81";
    char path[PATH_MAX];
    snprintf(path,sizeof(path),"%s/archive",base);
    int fd=open(path,O_CREAT|O_TRUNC|O_RDWR|O_CLOEXEC,0600); assert(fd>=0);
    pax_member(fd,'0',composed,NULL);
    pax_member(fd,'0',decomposed,NULL);
    pax_member(fd,'1',"hard",composed);
    pax_member(fd,'2',"sym",decomposed);
    assert(write(fd,(char[1024]){0},1024)==1024);
    for (int layer=0;layer<=1;++layer) {
        snprintf(path,sizeof(path),"%s/pax-%d",base,layer);
        struct md_inode_store *s=NULL;
        assert(!md_inode_store_open(path,1,&s));
        uint64_t bytes=0,entries=0;
        if (layer) {
            struct md_image_pool pool;
            const char id[]="sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
            assert(!md_image_pool_open(base,id,fd,&pool));
            assert(!md_image_layer_shared(s,fd,pool.objects,&bytes,&entries));
            md_image_pool_close(&pool);
        } else assert(!md_image_rootfs(s,fd,&bytes,&entries));
        assert(entries==4);
        struct stat a,b,ref;
        assert(!md_inode_stat(s,MD_INODE_ROOT,composed,0,&a));
        assert(!md_inode_stat(s,MD_INODE_ROOT,decomposed,0,&b) && a.st_ino!=b.st_ino);
        assert(!md_inode_stat(s,MD_INODE_ROOT,"hard",0,&ref) && ref.st_ino==a.st_ino);
        assert(!md_inode_stat(s,MD_INODE_ROOT,"sym",0,&ref) && ref.st_ino==b.st_ino);
        struct mdi_node node;
        assert(!mdi_begin(s,0) && !mdi_walk_node(s,-1,composed,MDI_FOLLOW,&node,NULL));
        char value;
        assert(mdi_xattr_get(s,&node,"trusted.a%20b",&value,1)==1 && value=='v');
        assert(mdi_xattr_get(s,&node,"trusted.a b",&value,1)==-ENODATA);
        assert(!mdi_finish(s,0));
        md_inode_store_close(s);
    }
    close(fd);
    puts("PASS rootfs and shared OCI preserve distinct PAX path and link bytes");
}
static void backup_names(const char *base) {
    /* Linux filenames and link targets are bytes, not text in the host locale. */
    const char file[]="/F\xc5\x91tan\xc3\xba.pem", alias[]="/z\xff", link[]="/cert";
    char source[PATH_MAX],archive[PATH_MAX],target[PATH_MAX];
    assert(snprintf(source,sizeof(source),"%s/names",base)<(int)sizeof(source));
    assert(snprintf(archive,sizeof(archive),"%s/names.tar.zst",base)<(int)sizeof(archive));
    assert(snprintf(target,sizeof(target),"%s/names-restored",base)<(int)sizeof(target));
    struct md_inode_store *s=NULL;
    assert(!md_inode_store_open(source,1,&s));
    int fd=md_inode_open(s,MD_INODE_ROOT,file,O_CREAT|O_RDWR,0600); assert(fd>=0);
    assert(write(fd,"cert",4)==4); close(fd);
    assert(!md_inode_link(s,MD_INODE_ROOT,file,MD_INODE_ROOT,alias,0));
    assert(!md_inode_symlink(s,file,MD_INODE_ROOT,link));
    md_inode_store_close(s);
    assert(!md_image_backup(source,archive));
    assert(!md_image_archive_import(archive,target,MD_ARCHIVE_BACKUP));
    assert(!md_inode_store_open(target,0,&s));
    char buffer[sizeof(file)];
    assert(md_inode_readlink(s,MD_INODE_ROOT,link,buffer,sizeof(buffer))==sizeof(file)-1);
    assert(!memcmp(buffer,file,sizeof(file)-1));
    struct stat original,other;
    fd=md_inode_open(s,MD_INODE_ROOT,file,O_RDONLY,0); assert(fd>=0);
    assert(!fstat(fd,&original)); close(fd);
    fd=md_inode_open(s,MD_INODE_ROOT,alias,O_RDONLY,0); assert(fd>=0);
    assert(!fstat(fd,&other) && other.st_dev==original.st_dev && other.st_ino==original.st_ino);
    assert(read(fd,buffer,4)==4 && !memcmp(buffer,"cert",4)); close(fd);
    md_inode_store_close(s);
    puts("PASS backup retains UTF-8 and non-UTF-8 names, symlink contents and hardlink identity");
}

static void backup_xattrs(const char *base) {
    char longest[256]="user.",store[PATH_MAX],archive[PATH_MAX];
    memset(longest+5,0xff,250);
    const char *names[]={"user.a b","user.a%20b","user.%3D=","user.\xc3\xa9\n",longest};
    const char trusted[]="trusted.a b%20";
    snprintf(store,sizeof(store),"%s/xattr",base);
    struct md_inode_store *s;
    for (unsigned round=0;round<=2;++round) {
        if (round) {
            snprintf(archive,sizeof(archive),"%s/xattr-%u.tar.zst",base,round);
            assert(!md_image_backup(store,archive));
            snprintf(store,sizeof(store),"%s/xattr-%u",base,round);
            assert(!md_image_archive_import(archive,store,MD_ARCHIVE_BACKUP));
        }
        assert(!md_inode_store_open(store,!round,&s));
        int fd=md_inode_open(s,-1,"/file",round ? O_RDONLY : O_CREAT|O_RDWR,0600);
        assert(fd>=0);
        for (unsigned i=0;i<sizeof(names)/sizeof(*names);++i) {
            if (!round) assert(!fsetxattr(fd,names[i],&i,sizeof(i),XATTR_CREATE));
            unsigned value;
            assert(fgetxattr(fd,names[i],&value,sizeof(value))==sizeof(value) && value==i);
        }
        close(fd);
        struct mdi_node root;
        assert(!mdi_begin(s,!round) && !mdi_walk_node(s,-1,"/",MDI_FOLLOW,&root,NULL));
        if (!round) assert(!mdi_xattr_virtual_set(s,&root,trusted,"v",1));
        char byte;
        assert(mdi_xattr_get(s,&root,trusted,&byte,1)==1 && byte=='v');
        assert(!mdi_finish(s,0));
        md_inode_store_close(s);
    }
    puts("PASS two backup cycles preserve distinct literal escapes, raw bytes and maximum-length xattr names");
}

static void owner_layout(const char *base,int reverse) {
    char boundary[NAME_MAX+3]="x/y/",directory[NAME_MAX+3]="u/v/",child[NAME_MAX+5];
    memset(boundary+4,'f',NAME_MAX-2); memset(directory+4,'d',NAME_MAX-2);
    snprintf(child,sizeof(child),"%s/z",directory);
    const struct {
        const char *path;
        mode_t kind,mode;
        unsigned uid,gid;
        int native;
    } members[]={
        {"other",S_IFDIR,0755,0,0,0},
        {"bin",S_IFDIR,0755,1200,1210,1},
        {"bin/lib",S_IFDIR,0710,1200,1210,1},
        {"bin/lib/data",S_IFREG,0644,0,42,1},
        {"bin/target",S_IFLNK,0777,1200,1210,1},
        {"etc",S_IFDIR,0750,1200,1210,0},
        {"etc/special",S_IFDIR,0555,1200,1210,0},
        {"etc/special/data",S_IFREG,0644,0,0,1},
        {"x",S_IFDIR,0755,1200,1210,0},
        {"x/y",S_IFDIR,0755,1200,1210,1},
        {boundary,S_IFREG,0644,0,0,1},
        {"u",S_IFDIR,0755,1200,1210,0},
        {"u/v",S_IFDIR,0755,1200,1210,0},
        {directory,S_IFDIR,0755,1200,1210,1},
        {child,S_IFREG,0644,0,0,1},
        {"link",S_IFLNK,0777,1200,1210,1},
        {"root",S_IFREG,0644,0,0,1},
        {"one",S_IFREG,0644,0,42,1},
        {"two",S_IFREG,0750,0,42,1},
        {"rare",S_IFREG,0644,91,92,1},
        {"private",S_IFREG,0700,0,42,1}
    };
    const unsigned count=sizeof(members)/sizeof(*members);
    char path[PATH_MAX];
    snprintf(path,sizeof(path),"%s/archive",base);
    int fd=open(path,O_CREAT|O_TRUNC|O_RDWR|O_CLOEXEC,0600);
    struct archive *a=archive_write_new();
    assert(fd>=0 && a && archive_write_set_format_pax_restricted(a)==ARCHIVE_OK);
    assert(archive_write_open_fd(a,fd)==ARCHIVE_OK);
    for (unsigned j=0;j<count;j++) {
        unsigned i=reverse ? count-1-j : j;
        struct archive_entry *e=archive_entry_new();
        assert(e);
        archive_entry_set_pathname(e,members[i].path);
        archive_entry_set_mode(e,members[i].kind|members[i].mode);
        archive_entry_set_uid(e,members[i].uid);
        archive_entry_set_gid(e,members[i].gid);
        archive_entry_set_mtime(e,1650000000+i,0);
        if (members[i].kind==S_IFLNK) archive_entry_set_symlink(e,"one");
        archive_entry_set_size(e,0);
        assert(archive_write_header(a,e)==ARCHIVE_OK);
        archive_entry_free(e);
    }
    assert(archive_write_close(a)==ARCHIVE_OK);
    archive_write_free(a);
    snprintf(path,sizeof(path),"%s/owners-%d",base,reverse);
    struct md_inode_store *s;
    assert(!md_inode_store_open(path,1,&s));
    uint64_t bytes=0,entries=0;
    assert(!md_image_backup_tree(s,fd,&bytes,&entries,1) && entries==count);
    close(fd);
    assert(!md_image_layers_finish(s,(struct md_image_owner_policy){1,1}));
    md_inode_store_close(s);
    assert(!md_inode_store_open(path,0,&s));
    for (unsigned i=0;i<count;i++) {
        struct stat st;
        struct mdi_node node;
        assert(!md_inode_stat(s,-1,members[i].path,AT_SYMLINK_NOFOLLOW,&st));
        assert(st.st_mode==(members[i].kind|members[i].mode));
        assert(st.st_uid==members[i].uid && st.st_gid==members[i].gid);
        assert(st.st_mtim.tv_sec==1650000000+i);
        assert(!mdi_begin(s,0) && !mdi_walk_node(s,-1,members[i].path,MDI_ENTRY,&node,NULL));
        if (node.native!=members[i].native)
            fprintf(stderr,"order=%d path=%s native=%d\n",reverse,members[i].path,node.native);
        assert(node.native==members[i].native && !mdi_finish(s,0));
        if (node.kind==S_IFREG) {
            int file=md_inode_open(s,-1,members[i].path,O_RDONLY,0);
            assert(file>=0 && !md_inode_fstat(s,file,&st));
            assert(st.st_uid==members[i].uid && st.st_gid==members[i].gid);
            assert(!fstat(file,&st));
            int explicit_record=!strcmp(members[i].path,"rare") || !strcmp(members[i].path,"private");
            assert(((st.st_mode&07777)==01700)==explicit_record);
            close(file);
        }
    }
    struct md_identity admin=md_identity_new(0,0),user=md_identity_new(1200,1210);
    s->identity=&user;
    assert(!md_inode_mkdir(s,-1,"bin/new",0755));
    int removed=md_inode_open(s,-1,"bin/new",O_PATH|O_DIRECTORY,0);
    assert(removed>=0 && !md_inode_unlink(s,-1,"bin/new",AT_REMOVEDIR));
    struct stat st;
    assert(!md_inode_fstat(s,removed,&st) && !st.st_nlink && st.st_uid==1200 && st.st_gid==1210);
    close(removed);
    s->identity=&admin;
    int held=md_inode_open(s,-1,"one",O_RDWR,0);
    assert(held>=0 && !md_inode_fstat_origin(s,held,&st,1));
    assert(!st.st_uid && st.st_gid==42 && (st.st_mode&07777)==0644);
    assert(!md_inode_link(s,-1,"one",-1,"alias",0));
    assert(!md_inode_fstat_origin(s,held,&st,1) && st.st_gid==42 && st.st_nlink==2);
    close(held);
    assert(!md_inode_store_seal(s));
    struct md_inode_store *copy;
    snprintf(path,sizeof(path),"%s/copy-owners-%d",base,reverse);
    assert(!md_inode_store_open(path,1,&copy) && !md_inode_snapshot(s,copy));
    md_inode_store_close(s);
    assert(!md_inode_stat(copy,-1,"bin",0,&st) && st.st_uid==1200 && st.st_gid==1210);
    assert(!md_inode_stat(copy,-1,"two",0,&st) && !st.st_uid && st.st_gid==42);
    copy->identity=&user;
    assert(!md_inode_mkdir(copy,-1,"bin/new",0755));
    md_inode_store_close(copy);
    assert(!md_inode_store_open(path,0,&copy));
    assert(!md_inode_stat(copy,-1,"bin/new",0,&st) && st.st_uid==1200 && st.st_gid==1210);
    md_inode_store_close(copy);
    md_identity_release(&user);
    md_identity_release(&admin);
}
static void deep_backup(const char *base) {
    char image[PATH_MAX],archive[PATH_MAX],name[256]="work";
    snprintf(image,sizeof(image),"%s/deep-0",base);
    struct md_inode_store *s;
    assert(!md_inode_store_open(image,1,&s));
    struct md_identity ids=md_identity_new(0,0);
    s->identity=&ids;
    assert(!md_inode_mkdir(s,-1,name,0755));
    for (unsigned i=0;i<64;i++) {
        strcat(name,"/d");
        assert(!md_inode_mkdir(s,-1,name,0755));
    }
    int dir=md_inode_open(s,-1,name,O_PATH|O_DIRECTORY,0);
    assert(dir>=0 && !md_inode_symlink(s,"body",dir,"link"));
    int file=md_inode_create(s,dir,"body",0640);
    assert(file>=0 && write(file,"deep",4)==4);
    close(file); close(dir);
    md_inode_store_close(s);
    for (unsigned i=1;i<=2;i++) {
        snprintf(archive,sizeof(archive),"%s/deep-%u.tar",base,i);
        struct md_test_fd_capacity limit=md_test_fd_slots(32);
        int r=md_image_backup(image,archive);
        md_test_fd_restore(limit);
        if (r) fprintf(stderr,"deep backup %u: %d\n",i,r);
        assert(!r);
        snprintf(image,sizeof(image),"%s/deep-%u",base,i);
        assert(!md_image_archive_import(archive,image,MD_ARCHIVE_BACKUP));
        assert(!md_inode_store_open(image,0,&s));
        struct mdi_node node;
        assert(!mdi_begin(s,0) && !mdi_walk_node(s,-1,name,MDI_FOLLOW,&node,NULL));
        assert(node.native && !mdi_finish(s,0));
        dir=md_inode_open(s,-1,name,O_PATH|O_DIRECTORY,0);
        assert(dir>=0);
        file=md_inode_open(s,dir,"link",O_RDONLY,0);
        char data[4];
        assert(file>=0 && read(file,data,4)==4 && !memcmp(data,"deep",4));
        close(file); close(dir);
        md_inode_store_close(s);
    }
    md_identity_release(&ids);
    puts("PASS deep sparse backup/restore uses bounded FDs and preserves symlink and body");
}

static void export_tree(const char *base) {
    char source[PATH_MAX],destination[PATH_MAX];
    assert(snprintf(source,sizeof(source),"%s/export-store",base)<(int)sizeof(source));
    assert(snprintf(destination,sizeof(destination),"%s/export-data",base)<(int)sizeof(destination));
    struct md_inode_store *s=NULL;
    assert(!md_inode_store_open(source,1,&s));
    assert(!md_inode_mkdir(s,MD_INODE_ROOT,"/data",0700));
    assert(!md_inode_mkdir(s,MD_INODE_ROOT,"/data/sub",0700));
    assert(!md_inode_symlink(s,"../namespace.db",MD_INODE_ROOT,"/data/sub/link"));
    int fd=md_inode_open(s,MD_INODE_ROOT,"/data/namespace.db",O_CREAT|O_RDWR,0600);
    assert(fd>=0 && write(fd,"ordinary",8)==8); close(fd);
    fd=md_inode_open(s,MD_INODE_ROOT,"/data/sub/file",O_CREAT|O_RDWR,0600);
    assert(fd>=0 && !ftruncate(fd,131072)); close(fd);
    md_inode_store_close(s);

    /* A failed second block must leave the destination available for a retry. */
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        struct rlimit limit;
        assert(!getrlimit(RLIMIT_FSIZE,&limit));
        limit.rlim_cur=65536;
        assert(!setrlimit(RLIMIT_FSIZE,&limit) && signal(SIGXFSZ,SIG_IGN)!=SIG_ERR);
        _exit(md_image_export_tree(source,"/data",destination)==-EFBIG ? 0 : 1);
    }
    int status;
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    assert(access(destination,F_OK)<0 && errno==ENOENT);
    assert(!md_image_export_tree(source,"/data",destination));
    int dir=open(destination,O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(dir>=0);
    char data[9];
    fd=openat(dir,"namespace.db",O_RDONLY|O_CLOEXEC);
    assert(fd>=0 && read(fd,data,sizeof(data))==8 && !memcmp(data,"ordinary",8)); close(fd);
    struct stat st;
    assert(!fstatat(dir,"sub/file",&st,0) && st.st_size==131072);
    assert(fstatat(dir,"sub/link",&st,AT_SYMLINK_NOFOLLOW)<0 && errno==ENOENT);
    close(dir);
    puts("PASS data export keeps ordinary namespace.db, skips links and retries after a failed write");
}

static void replaced_stage(const char *base) {
    char target[PATH_MAX];
    snprintf(target,sizeof(target),"%s/export-target",base);
    struct md_image_publish p;
    assert(!md_image_publish_begin(target,&p));
    int parent=dup(p.parent); assert(parent>=0);
    assert(!renameat(parent,p.temporary,parent,"moved-stage"));
    assert(!mkdirat(parent,p.temporary,0700));
    md_image_publish_close(&p);
    assert(!unlinkat(parent,p.temporary,AT_REMOVEDIR));
    assert(!unlinkat(parent,"moved-stage",AT_REMOVEDIR));
    close(parent);
    snprintf(target,sizeof(target),"%s/.md-image-%032x",base,1);
    assert(md_image_publish_begin(target,&p)==-EINVAL);
}
static void release_unused_source(const char *base) {
    char image[PATH_MAX],source[PATH_MAX];
    snprintf(image,sizeof(image),"%s/pruned-image",base);
    snprintf(source,sizeof(source),"%s/pruned-source",base);
    struct md_inode_store *s=NULL,*lower=NULL;
    assert(!md_inode_store_open(image,1,&s) && !md_inode_store_open(source,1,&lower));
    int id;
    assert(!mdi_begin(s,1) && !mdi_source_register(s,lower->objects,&id) && id>0);
    assert(!mdi_sources_open(s) && !mdi_commit(s,0));
    md_inode_store_close(lower); lower=NULL;
    assert(md_inode_store_open_exclusive(source,&lower)==-EBUSY);
    assert(!md_image_layers_finish(s,(struct md_image_owner_policy){0}));
    assert(!md_inode_store_open_exclusive(source,&lower));
    md_inode_store_close(lower); md_inode_store_close(s);
}
int main(int argc,char **argv) {
    assert(argc==2 && !mkdir(argv[1],0700));
    pax_names(argv[1]);
    release_unused_source(argv[1]);
    export_tree(argv[1]);
    replaced_stage(argv[1]);
    backup_names(argv[1]);
    backup_xattrs(argv[1]);
    deep_backup(argv[1]);
    owner_layout(argv[1],0);
    owner_layout(argv[1],1);
    unsigned long long small=chain(argv[1],128,0,0),large=chain(argv[1],512,0,0);
    printf("hardlink SQL work: 128=%llu 512=%llu steps\n",small,large); fflush(stdout);
    assert(large<small*6);
    chain(argv[1],4096,0,1); chain(argv[1],4096,1,0);
    dependency_paths(argv[1]);
    literal_tree(argv[1]);
    proot_backup(argv[1]);
    metadata_order(argv[1]);
    library_relocation(argv[1]);
    puts("PASS image hardlinks: linear dependency resolution, deep symlink aliases and cycle rollback");
    return 0;
}
