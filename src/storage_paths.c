#define _GNU_SOURCE
#include "storage_paths.h"
#include "host_open.h"
#include "storage_database.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int md_storage_directory_path(int directory,char *path,size_t size) {
    char proc[64],resolved[PATH_MAX];
    md_descriptor_path(proc,0,directory);
    if (!realpath(proc,resolved)) return -errno;
    size_t length=strlen(resolved);
    if (length>=size) return -ENAMETOOLONG;
    memcpy(path,resolved,length+1); return 0;
}

static int source_path(const char *directory,const char *source,char *out,size_t size) {
    if (!directory || *directory!='/' || !source || !*source || size<2) return -EINVAL;
    int n=*source=='/' ? snprintf(out,size,"%s",source)
        : snprintf(out,size,"%s/%s",directory,source);
    return n<0 || (size_t)n>=size ? -ENAMETOOLONG : 0;
}

int md_storage_source_parent(const char *directory,const char *source,struct stat *st,
                             char *out,size_t size) {
    char joined[PATH_MAX];
    int r=source_path(directory,source,joined,sizeof(joined));
    if (r) return r;
    /* A trailing directory component makes even the last named component
     * traversable. Match the source lease, not the parent of a symlink. */
    char *last=strrchr(joined,'/');
    if (!last) return -EINVAL;
    if (!last[1] || !strcmp(last+1,".")) {
        int fd=open(joined,O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        if (fd>=0) {
            r=fstatat(fd,"..",st,0) ? -errno : 0;
            close(fd);
            return r==-ENOENT ? -ESTALE : r;
        }
        if (errno!=ENOENT) return -errno;
        /* A missing leaf still has an owner; a dangling link does not
         * tell us which store it referred to. */
        size_t n=strlen(joined);
        while (n>1 && (joined[n-1]=='/' || (joined[n-1]=='.' && joined[n-2]=='/'))) joined[--n]=0;
        if (!lstat(joined,st)) return -ESTALE;
        if (errno!=ENOENT) return -errno;
        last=strrchr(joined,'/');
    }
    /* Resolve the owner independently, leaving ".." to the kernel. */
    if (last==joined) return -EINVAL;
    if (!strcmp(last+1,"..")) {
        size_t n=strlen(joined);
        if (n+sizeof("/..")>sizeof(joined)) return -ENAMETOOLONG;
        memcpy(joined+n,"/..",sizeof("/.."));
    } else *last=0;
    if (!stat(joined,st)) return S_ISDIR(st->st_mode) ? 0 : -ENOTDIR;
    if (errno!=ENOENT) return -errno;
    if (size<2) return -ENAMETOOLONG;
    size_t used=1;
    out[0]='/';
    for (const char *p=joined; *p;) {
        while (*p=='/') ++p;
        const char *start=p;
        while (*p && *p!='/') ++p;
        size_t length=(size_t)(p-start);
        if (!length || (length==1 && *start=='.')) continue;
        if (length==2 && start[0]=='.' && start[1]=='.') {
            while (used>1 && out[--used]!='/') { }
            continue;
        }
        if (used+(used>1)+length>=size) return -ENAMETOOLONG;
        if (used>1) out[used++]='/';
        memcpy(out+used,start,length); used+=length;
    }
    if (used==1) return -EINVAL;
    out[used]=0;
    if (stat(out,st)) return -errno;
    return S_ISDIR(st->st_mode) ? 0 : -ENOTDIR;
}

int md_storage_relative_path(const char *directory,const char *target,char *path,size_t size) {
    if (!directory || !target || *directory!='/' || *target!='/') return -EINVAL;
    size_t common=1;
    for (size_t i=1;directory[i] && target[i] && directory[i]==target[i];++i)
        if (directory[i]=='/') common=i+1;
    size_t length=strlen(directory);
    if (!strncmp(directory,target,length) && (!target[length] || target[length]=='/'))
        common=length+(target[length]=='/');
    size_t at=0;
    for (const char *p=directory+(common>length ? length : common);*p;) {
        while (*p=='/') ++p;
        if (!*p) break;
        if (at+3>=size) return -ENAMETOOLONG;
        memcpy(path+at,"../",3); at+=3;
        while (*p && *p!='/') ++p;
    }
    const char *tail=target+common;
    size_t remaining=strlen(tail);
    if (!remaining && !at) tail=".",remaining=1;
    if (at+remaining>=size) return -ENAMETOOLONG;
    memcpy(path+at,tail,remaining+1); return 0;
}

static int valid_path(const char *text,int bytes) {
    return text && bytes>0 && !memchr(text,0,(size_t)bytes);
}
const char *md_storage_source_column(sqlite3_stmt *q,int column) {
    if (sqlite3_column_type(q,column)!=SQLITE_TEXT) return NULL;
    const char *text=(const char *)sqlite3_column_text(q,column);
    return valid_path(text,sqlite3_column_bytes(q,column)) ? text : NULL;
}

struct source_roots { const char *previous,*destination,*boundary; int error; };
static void rebase(sqlite3_context *context,int argc,sqlite3_value **argv) {
    (void)argc;
    struct source_roots *roots=sqlite3_user_data(context);
    const char *path=sqlite3_value_type(argv[0])==SQLITE_TEXT ? (const char *)sqlite3_value_text(argv[0]) : NULL;
    if (!valid_path(path,sqlite3_value_bytes(argv[0]))) {
        roots->error=-EINVAL;
        sqlite3_result_error(context,"Invalid source path",-1); return;
    }
    char absolute[PATH_MAX],relative[PATH_MAX],joined[PATH_MAX];
    int r=source_path(roots->previous,path,joined,sizeof(joined));
    if (!r && !realpath(joined,absolute)) r=-errno;
    if (!r && roots->boundary) {
        size_t length=strlen(roots->boundary);
        if (strncmp(absolute,roots->boundary,length) ||
                (absolute[length] && absolute[length]!='/')) r=-EXDEV;
    }
    if (!r) r=md_storage_relative_path(roots->destination,absolute,relative,sizeof(relative));
    if (r) { roots->error=r; sqlite3_result_error(context,strerror(-r),-1); }
    else sqlite3_result_text(context,relative,-1,SQLITE_TRANSIENT);
}

int md_storage_sources_rebase(sqlite3 *db,const char *previous,const char *destination,const char *boundary) {
    struct source_roots roots={previous,destination,boundary,0};
    int r=md_database_error(db,sqlite3_create_function_v2(db,"shroot_source_path",1,
        SQLITE_UTF8|SQLITE_DIRECTONLY,&roots,rebase,NULL,NULL,NULL));
    if (!r) r=md_database_error(db,sqlite3_exec(db,"UPDATE sources SET path=shroot_source_path(path)",NULL,NULL,NULL));
    int reset=md_database_error(db,sqlite3_create_function_v2(db,"shroot_source_path",1,
        SQLITE_UTF8,NULL,NULL,NULL,NULL,NULL));
    return roots.error ? roots.error : r ? r : reset;
}
