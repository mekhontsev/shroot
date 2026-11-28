#define _GNU_SOURCE
#include "storage_database.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static sqlite3_vfs anchored;
static pthread_once_t initialized=PTHREAD_ONCE_INIT;
static int status=SQLITE_ERROR;
static void initialize(void);
int md_database_temporary_directory(const char *path) {
    if (path && path[0]!='/') return -EINVAL;
    pthread_once(&initialized,initialize);
    if (status!=SQLITE_OK) return md_database_result(status);
    char *copy=path ? sqlite3_mprintf("%s",path) : NULL;
    if (path && !copy) return -ENOMEM;
    sqlite3_free(sqlite3_temp_directory);
    sqlite3_temp_directory=copy;
    return 0;
}
static int leaf(const char *name) {
    return name && *name && strcmp(name,".") && strcmp(name,"..")
        && !strchr(name,'/') && strlen(name)<=NAME_MAX;
}
/* Connections and their retained directory belong to the calling thread. */
static const char directory_prefix[]="/proc/thread-self/fd/";
static int retained_target(const char *path, const char **name) {
    if (!path || strncmp(path,directory_prefix,sizeof(directory_prefix)-1)) return -1;
    const char *p=path+sizeof(directory_prefix)-1, *first=p;
    unsigned fd=0;
    while (*p>='0' && *p<='9') {
        unsigned digit=(unsigned)(*p++-'0');
        if (fd>((unsigned)INT_MAX-digit)/10) return -1;
        fd=fd*10+digit;
    }
    if (p==first) return -1;
    if (!*p) { *name=NULL; return (int)fd; }
    if (*p++!='/' || !leaf(p)) return -1;
    *name=p; return (int)fd;
}
static int retained_path(const char *path,const char **name) {
    int root=retained_target(path,name);
    return root>=0 && *name ? root : -1;
}

/* The Unix VFS owns locking, WAL, descriptor reuse, and the file methods.
 * Its open/stat callbacks have no VFS argument. Lend the directory only for
 * the duration of a private file operation; default VFS calls retain their
 * previous hooks even if the filename happens to have the same spelling. */
struct directory_scope { int root, exhaustion; };
static _Thread_local struct directory_scope active={.root=-1};
static struct directory_scope enter_directory(int root) {
    struct directory_scope saved=active;
    active=(struct directory_scope){.root=root};
    return saved;
}
static int leave_directory(struct directory_scope saved,int rc) {
    /* The Unix VFS may retry a failed create as read-only. If no file
     * was created, ENOENT from that lookup is not why creation failed. */
    if (active.exhaustion && errno==ENOENT && ((rc&255)==SQLITE_CANTOPEN || (rc&255)==SQLITE_IOERR))
        errno=active.exhaustion;
    active=saved;
    return rc;
}
static sqlite3_vfs *unix_vfs;
static int (*unix_open)(const char *,int,int);
static int (*unix_stat)(const char *,struct stat *);
static int (*unix_unlink)(const char *);
struct directory_file {
    const sqlite3_io_methods *original;
    sqlite3_io_methods methods;
    int root;
};
static size_t directory_offset;
static struct directory_file *directory_file(sqlite3_file *file) {
    return (void *)((char *)file+directory_offset);
}
static int directory_open(const char *path,int flags,int mode) {
    const char *name;
    if (active.root>=0 && retained_target(path,&name)==active.root) {
        int fd=openat(active.root,name ? name : ".",flags,(mode_t)mode);
        if (fd>=0) active.exhaustion=0;
        else if ((flags&O_CREAT) && (errno==EMFILE || errno==ENFILE)) active.exhaustion=errno;
        return fd;
    }
    return unix_open(path,flags,mode);
}
static int directory_stat(const char *path,struct stat *st) {
    const char *name;
    if (active.root>=0 && path && retained_path(path,&name)==active.root)
        return fstatat(active.root,name,st,0);
    return unix_stat(path,st);
}
static int directory_unlink(const char *path) {
    const char *name;
    if (active.root>=0 && retained_path(path,&name)==active.root)
        return unlinkat(active.root,name,0);
    return unix_unlink(path);
}
static int retained_delete(sqlite3_vfs *vfs,const char *path,int sync) {
    const char *name;
    struct directory_scope saved=enter_directory(retained_path(path,&name));
    return leave_directory(saved,unix_vfs->xDelete(vfs,path,sync));
}
static int directory_close(sqlite3_file *file) {
    struct directory_file *f=directory_file(file);
    struct directory_scope saved=enter_directory(f->root);
    file->pMethods=f->original;
    return leave_directory(saved,file->pMethods->xClose(file));
}
static int directory_shm(sqlite3_file *file,int page,int size,int extend,void volatile **out) {
    struct directory_file *f=directory_file(file);
    struct directory_scope saved=enter_directory(f->root);
    return leave_directory(saved,f->original->xShmMap(file,page,size,extend,out));
}
static int directory_shm_unmap(sqlite3_file *file,int remove) {
    struct directory_file *f=directory_file(file);
    struct directory_scope saved=enter_directory(f->root);
    return leave_directory(saved,f->original->xShmUnmap(file,remove));
}
static int directory_sync(sqlite3_file *file,int flags) {
    struct directory_file *f=directory_file(file);
    struct directory_scope saved=enter_directory(f->root);
    return leave_directory(saved,f->original->xSync(file,flags));
}
static int directory_control(sqlite3_file *file,int op,void *arg) {
    struct directory_file *f=directory_file(file);
    if (op!=SQLITE_FCNTL_HAS_MOVED) return f->original->xFileControl(file,op,arg);
    struct directory_scope saved=enter_directory(f->root);
    return leave_directory(saved,f->original->xFileControl(file,op,arg));
}
static int retained_open(sqlite3_vfs *vfs,const char *path,sqlite3_file *file,int flags,int *out) {
    const char *name;
    int root=path ? retained_path(path,&name) : -1;
    struct directory_scope saved=enter_directory(root);
    int rc=leave_directory(saved,unix_vfs->xOpen(vfs,path,file,flags,out));
    const sqlite3_io_methods *io=file->pMethods;
    if (rc==SQLITE_OK && root>=0 && io && io->iVersion>=1 && io->iVersion<=3) {
        struct directory_file *f=directory_file(file);
        size_t n=io->iVersion==1 ? offsetof(sqlite3_io_methods,xShmMap)
                : io->iVersion==2 ? offsetof(sqlite3_io_methods,xFetch) : sizeof(*io);
        f->root=root; f->original=io; memcpy(&f->methods,io,n);
        f->methods.xClose=directory_close;
        f->methods.xSync=directory_sync;
        f->methods.xFileControl=directory_control;
        if (io->iVersion>=2 && io->xShmMap) f->methods.xShmMap=directory_shm;
        if (io->iVersion>=2 && io->xShmUnmap) f->methods.xShmUnmap=directory_shm_unmap;
        file->pMethods=&f->methods;
    }
    return rc;
}
static int setup_directory_io(sqlite3_vfs *base) {
    if (base->iVersion<3 || !base->xGetSystemCall || !base->xSetSystemCall) return SQLITE_OK;
    unix_open=(int(*)(const char*,int,int))base->xGetSystemCall(base,"open");
    unix_stat=(int(*)(const char*,struct stat*))base->xGetSystemCall(base,"stat");
    unix_unlink=(int(*)(const char*))base->xGetSystemCall(base,"unlink");
    if (!unix_open || !unix_stat || !unix_unlink) return SQLITE_OK;
    size_t a=_Alignof(struct directory_file);
    directory_offset=((size_t)base->szOsFile+a-1)/a*a;
    if (directory_offset>INT_MAX-sizeof(struct directory_file)) return SQLITE_TOOBIG;
    int rc=base->xSetSystemCall(base,"open",(sqlite3_syscall_ptr)directory_open);
    if (rc!=SQLITE_OK) return rc;
    rc=base->xSetSystemCall(base,"stat",(sqlite3_syscall_ptr)directory_stat);
    if (rc!=SQLITE_OK) {
        base->xSetSystemCall(base,"open",(sqlite3_syscall_ptr)unix_open);
        return rc;
    }
    rc=base->xSetSystemCall(base,"unlink",(sqlite3_syscall_ptr)directory_unlink);
    if (rc!=SQLITE_OK) {
        base->xSetSystemCall(base,"stat",(sqlite3_syscall_ptr)unix_stat);
        base->xSetSystemCall(base,"open",(sqlite3_syscall_ptr)unix_open);
        return rc;
    }
    unix_vfs=base;
    anchored.szOsFile=(int)(directory_offset+sizeof(struct directory_file));
    anchored.xOpen=retained_open;
    anchored.xDelete=retained_delete;
    return SQLITE_OK;
}
static int access_path(sqlite3_vfs *vfs,const char *path,int flags,int *result) {
    (void)vfs;
    const char *name;
    int root=retained_path(path,&name);
    if (root<0) return SQLITE_IOERR_ACCESS;
    /* Keep Unix VFS existence semantics, including empty regular files.
     * Use the already-retained directory, not a repeated procfs path walk.
     * Never cache journal presence: another writer or recovery can change it. */
    if (flags==SQLITE_ACCESS_EXISTS) {
        struct stat st;
        *result=!fstatat(root,name,&st,0) && (!S_ISREG(st.st_mode) || st.st_size>0);
    } else if (flags==SQLITE_ACCESS_READ || flags==SQLITE_ACCESS_READWRITE) {
        *result=!faccessat(root,name,R_OK|(flags==SQLITE_ACCESS_READWRITE ? W_OK : 0),0);
    } else return SQLITE_IOERR_ACCESS;
    return SQLITE_OK;
}
static int full_path(sqlite3_vfs *vfs, const char *path, int capacity, char *out) {
    (void)vfs;
    /* This private VFS accepts only runtime-constructed database paths. Keep
     * the retained directory FD instead of SQLite's pathname canonicalization.
     * The stock Unix VFS still owns IO, journaling, locks and O_NOFOLLOW opens. */
    const char *name;
    if (retained_path(path,&name)<0) return SQLITE_CANTOPEN;
    size_t n=strlen(path);
    if (capacity<=0 || n>=(size_t)capacity) return SQLITE_CANTOPEN;
    memcpy(out,path,n+1); return SQLITE_OK;
}
static void initialize(void) {
    /* Admission runs once per native owner, before touching a persistent DB.
     * An integrator may supply SQLite, but not silently remove its semantics. */
    const char *requirement=NULL;
    if (sqlite3_libversion_number()<3037000) requirement="version >= 3.37";
    else if (!sqlite3_threadsafe()) requirement="THREADSAFE=1 or 2";
    else if (!sqlite3_compileoption_used("ENABLE_PREUPDATE_HOOK")) requirement="ENABLE_PREUPDATE_HOOK";
    else if (sqlite3_libversion_number()<3038000 && !sqlite3_compileoption_used("ENABLE_JSON1")) requirement="JSON functions";
    const char *omissions[]={"OMIT_FOREIGN_KEY","OMIT_TRIGGER","OMIT_WAL","OMIT_AUTHORIZATION",
        "OMIT_CHECK","OMIT_INTEGRITY_CHECK","OMIT_JSON"};
    for (size_t i=0;!requirement && i<sizeof(omissions)/sizeof(*omissions);++i)
        if (sqlite3_compileoption_used(omissions[i])) requirement=omissions[i];
    if (requirement) {
        fprintf(stderr,"shroot: incompatible SQLite %s: %s\n",sqlite3_libversion(),requirement);
        status=-ENOTSUP; return;
    }
    sqlite3_vfs *base=sqlite3_vfs_find("unix");
    if (!base) {
        fprintf(stderr,"shroot: SQLite Unix VFS is unavailable\n");
        status=-ENOTSUP; return;
    }
    anchored=*base;
    anchored.zName="shroot-retained-directory";
    anchored.pNext=NULL; anchored.xFullPathname=full_path;
    anchored.xAccess=access_path;
    status=setup_directory_io(base);
    if (status==SQLITE_OK) status=sqlite3_vfs_register(&anchored,0);
}
int md_database_result(int rc) {
    if (rc<0) return rc;
    if (rc==SQLITE_CONSTRAINT_PRIMARYKEY || rc==SQLITE_CONSTRAINT_UNIQUE) return -EEXIST;
    switch (rc&255) {
    case SQLITE_OK: case SQLITE_ROW: case SQLITE_DONE: return 0;
    case SQLITE_BUSY: case SQLITE_LOCKED: return -EAGAIN;
    case SQLITE_NOMEM: return -ENOMEM;
    case SQLITE_FULL: return -ENOSPC;
    case SQLITE_READONLY: return -EROFS;
    default: return -EIO;
    }
}
int md_database_error(sqlite3 *db, int rc) {
    if (db && rc>=0 && ((rc&255)==SQLITE_IOERR || (rc&255)==SQLITE_CANTOPEN)) {
        int error=sqlite3_system_errno(db);
        if (error>0) return -error;
    }
    return md_database_result(rc);
}
int md_database_step(sqlite3_stmt *query) {
    int rc=sqlite3_step(query);
    return rc==SQLITE_ROW || rc==SQLITE_DONE ? rc : md_database_error(sqlite3_db_handle(query),rc);
}
static int database_open(int root, const char *name, int flags, sqlite3 **out) {
    if (!out) return -EINVAL;
    *out=NULL;
    if (root<0 || !leaf(name)) return -EINVAL;
    pthread_once(&initialized,initialize);
    if (status!=SQLITE_OK) return md_database_result(status);
    char path[NAME_MAX+64]; snprintf(path,sizeof(path),"%s%d/%s",directory_prefix,root,name);
    int rc=sqlite3_open_v2(path,out,
        flags|SQLITE_OPEN_NOMUTEX|SQLITE_OPEN_NOFOLLOW,anchored.zName);
    int r=md_database_error(*out,rc);
    if (r) { sqlite3_close(*out); *out=NULL; }
    return r;
}
int md_database_open(int root, const char *name, int create, sqlite3 **out) {
    return database_open(root,name,SQLITE_OPEN_READWRITE|(create ? SQLITE_OPEN_CREATE : 0),out);
}
int md_database_open_readonly(int root, const char *name, sqlite3 **out) {
    return database_open(root,name,SQLITE_OPEN_READONLY,out);
}
