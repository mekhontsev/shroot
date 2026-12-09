#define _GNU_SOURCE
#include "inode_internal.h"
#include "image_files.h"
#include "directory_record.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int contents(struct md_inode_store *s,int fd,int list,unsigned char *out,size_t limit) {
    size_t size=0;
    if (!list) {
        struct stat st;
        if (fstat(fd,&st)) return -errno;
        if (!S_ISREG(st.st_mode) || (uint64_t)st.st_size>limit) return -EFBIG;
        while (size<=limit) {
            ssize_t n=read(fd,out+size,limit+1-size);
            if (n<0 && errno==EINTR) continue;
            if (n<0) return -errno;
            if (!n) return (int)size;
            size+=(size_t)n;
        }
        return -EFBIG;
    }
    char buffer[8192];
    for (;;) {
        ssize_t n=md_inode_getdents(s,fd,buffer,sizeof(buffer));
        if (n<=0) return n ? (int)n : (int)size;
        for (size_t at=0;at<(size_t)n;) {
            if ((size_t)n-at<=offsetof(struct md_directory_entry,name)) return -EIO;
            struct md_directory_entry *e=(void *)(buffer+at);
            if (e->size<=offsetof(struct md_directory_entry,name) || e->size>(size_t)n-at) return -EIO;
            size_t space=e->size - offsetof(struct md_directory_entry,name),len=strnlen(e->name,space);
            if (len==space) return -EIO;
            at+=e->size;
            if (!strcmp(e->name,".") || !strcmp(e->name,"..")) continue;
            if (len+1>limit-size) return -EFBIG;
            memcpy(out+size,e->name,len+1); size+=len+1;
        }
    }
}
static int candidate(struct md_inode_store *s,const char *path,int list,unsigned char *out,size_t limit) {
    struct stat st;
    int r=md_inode_stat(s,-1,path,0,&st);
    if (r) return r;
    if (list ? !S_ISDIR(st.st_mode) : !S_ISREG(st.st_mode) || (uint64_t)st.st_size>limit) return -EFBIG;
    int fd=md_inode_open(s,-1,path,O_RDONLY|O_NONBLOCK|O_CLOEXEC|(list ? O_DIRECTORY : 0),0);
    if (fd<0) return fd;
    r=contents(s,fd,list,out,limit); close(fd); return r;
}
int md_image_files(FILE *output,const char *store,const char *kind,const char *bound,int argc,char **argv) {
    char *end;
    unsigned long limit=strtoul(bound,&end,10);
    int list=!strcmp(kind,"list");
    if (!*bound || *end || !limit || limit>131072 || (!list && strcmp(kind,"read")) || !argc || argc>4096) return -EINVAL;
    unsigned groups=1;
    for (int i=0;i<argc;++i) {
        if (!strcmp(argv[i],"--next") && i && i+1<argc && strcmp(argv[i-1],"--next")) ++groups;
        else if (argv[i][0]!='/') return -EINVAL;
    }
    if (groups>64 || groups*limit>4*1024*1024) return -E2BIG;
    struct md_inode_store *s=NULL;
    int r=md_inode_store_open_inspect(store,&s);
    unsigned char *data=malloc(limit+1);
    if (!r && !data) r=-ENOMEM;
    int found=0,start=0;
    for (int i=0;!r && i<=argc;++i) {
        if (i==argc || !strcmp(argv[i],"--next")) {
            if (fputs(found ? "\n" : "-\n",output)==EOF) r=-EIO;
            start=i+1; found=0; continue;
        }
        if (found) continue;
        int n=candidate(s,argv[i],list,data,limit);
        if (n<0) {
            if (n!=-ENOENT && n!=-ENOTDIR && n!=-EACCES && n!=-EFBIG && n!=-ELOOP) r=n;
            continue;
        }
        found=1;
        if (fprintf(output,"%d:",i-start)<0) { r=-EIO; break; }
        static const char hex[]="0123456789abcdef";
        char block[2048];
        for (int pos=0;pos<n;) {
            int count=n-pos>1024 ? 1024 : n-pos;
            for (int j=0;j<count;++j) {
                unsigned b=data[pos+j]; block[j*2]=hex[b>>4]; block[j*2+1]=hex[b&15];
            }
            if (fwrite(block,2,count,output)!=(size_t)count) { r=-EIO; break; }
            pos+=count;
        }
    }
    free(data); md_inode_store_close(s); return r;
}
