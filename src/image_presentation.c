#define _GNU_SOURCE
#include "image_presentation.h"
#include "image_io.h"
#include "inode_internal.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int read_text(struct md_inode_store *s,const char *path,size_t limit,char **out) {
    struct stat st;
    int r=md_inode_stat(s,-1,path,0,&st);
    if (r) return r;
    if (!S_ISREG(st.st_mode) || st.st_size<0 || (uint64_t)st.st_size>limit) return -EFBIG;
    int fd=md_inode_open(s,-1,path,O_RDONLY|O_CLOEXEC|O_NONBLOCK,0);
    if (fd<0) return fd;
    r=md_image_read(fd,limit,out); close(fd); return r;
}

static char *release_value(char *v) {
    v+=strspn(v," \t"); size_t n=strlen(v);
    while (n && strchr(" \t\r",v[n-1])) v[--n]=0;
    char quote=*v=='\'' || *v=='"' ? *v++ : 0;
    char *start=v,*out=v;
    for (;*v;++v) {
        if (quote && *v==quote) { if (v[1]) return NULL; *out=0; return start; }
        if (*v=='\\' && quote!='\'' && v[1] && (!quote || strchr("\\\"`$",v[1]))) ++v;
        if ((unsigned char)*v<32) return NULL;
        *out++=*v;
    }
    *out=0; return quote ? NULL : start;
}

int md_image_os_info(const char *path) {
    struct md_inode_store *s=NULL;
    int r=md_inode_store_open_inspect(path,&s);
    if (r) return r;
    char *text=NULL,*pretty="",*version="",*logo="";
    const char *files[]={"/etc/os-release","/usr/lib/os-release"};
    for (unsigned i=0;i<2;++i) {
        if (read_text(s,files[i],16384,&text)!=-ENOENT) break;
    }
    char *cursor=text,*line;
    while (cursor && (line=strsep(&cursor,"\n"))) {
        char *eq=strchr(line,'='); if (!eq) continue;
        *eq++=0;
        char **field=!strcmp(line,"PRETTY_NAME") ? &pretty : !strcmp(line,"VERSION_ID") ? &version
            : !strcmp(line,"LOGO") ? &logo : NULL;
        if (!field) continue;
        char *v=release_value(eq);
        if (v && strlen(v)<=255) *field=v;
    }
    sqlite3_stmt *q=NULL;
    r=mdi_prepare(s,"SELECT json_object('prettyName',?1,'versionId',?2,'logo',?3)",&q);
    if (!r) {
        sqlite3_bind_text(q,1,pretty,-1,SQLITE_STATIC); sqlite3_bind_text(q,2,version,-1,SQLITE_STATIC);
        sqlite3_bind_text(q,3,logo,-1,SQLITE_STATIC);
        r=sqlite3_step(q)==SQLITE_ROW && puts((const char *)sqlite3_column_text(q,0))!=EOF ? 0 : -EIO;
    }
    sqlite3_finalize(q); free(text); md_inode_store_close(s); return r;
}
