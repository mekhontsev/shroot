#define _GNU_SOURCE
#include "native_mounts.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysmacros.h>
#include <unistd.h>

struct native_filesystem { dev_t device; char type[128]; };
struct md_native_mounts {
    int source, valid;
    struct md_native_mount *rows;
    size_t used, allocated;
    struct native_filesystem *filesystems;
    size_t count, capacity;
};

const char *md_native_mounts_type(const struct md_native_mounts *s, dev_t device) {
    if (s) for (size_t i=0;i<s->count;++i)
        if (s->filesystems[i].device==device) return s->filesystems[i].type;
    return NULL;
}
static int filesystem_capture(struct md_native_mounts *s,dev_t device,const char *type) {
    if (md_native_mounts_type(s,device)) return 0;
    if (s->count==s->capacity) {
        size_t capacity=s->capacity ? s->capacity*2 : 32;
        void *next=realloc(s->filesystems,capacity*sizeof(*s->filesystems));
        if (!next) return -ENOMEM;
        s->filesystems=next; s->capacity=capacity;
    }
    struct native_filesystem *f=&s->filesystems[s->count++];
    f->device=device; strcpy(f->type,type); return 0;
}

static void reset(struct md_native_mounts *s) {
    while (s->used) free((void *)s->rows[--s->used].path);
    s->count=0;
    s->valid=0;
}
void md_native_mounts_release(struct md_native_mounts *s) {
    if (!s) return;
    close(s->source);
    reset(s);
    free(s->rows); free(s->filesystems); free(s);
}
static int changed(struct md_native_mounts *s) {
    /* Nonblocking generation observation, not a state wait. Linux mountinfo
     * poll acknowledges namespace changes; reading alone does not. */
    struct pollfd p={.fd=s->source,.events=POLLPRI};
    int r=poll(&p,1,0);
    if (r<0) return -errno;
    if (p.revents&(POLLHUP|POLLNVAL)) return -EIO;
    return !!(p.revents&(POLLPRI|POLLERR));
}
static int below(const char *path,const char *root) {
    size_t n=strlen(root);
    return !strncmp(path,root,n) && (path[n]==' ' || path[n]=='/');
}
static int decode_path(char *out,const char *in,const char *end) {
    while (in<end) {
        unsigned char c=*in++;
        if (c=='\\') {
            if (end-in<3 || in[0]<'0' || in[0]>'3' || in[1]<'0' || in[1]>'7'
                    || in[2]<'0' || in[2]>'7') return -EPROTO;
            c=(unsigned char)((in[0]-'0')*64+(in[1]-'0')*8+in[2]-'0');
            if (!c) return -EPROTO;
            in+=3;
        }
        *out++=(char)c;
    }
    *out=0;
    return 0;
}
static int capture(struct md_native_mounts *s,const char *line,size_t length) {
    unsigned long long id,parent;
    unsigned major,minor;
    int rest=0,root=0;
    /* Escaped fields can be longer than PATH_MAX. Delimit whole fields, never
     * let the tail of a long path become the next field. */
    if (!length || length>INT_MAX || line[length-1]!='\n' ||
            sscanf(line,"%llu %llu %n%u:%u %n",
            &id,&parent,&rest,&major,&minor,&root)!=4 || !root) return -EPROTO;
    const char *root_end=strchr(line+root,' ');
    if (!root_end) return -EPROTO;
    const char *path=root_end+1,*end=strchr(path,' ');
    if (!end || end==path) return -EPROTO;
    const char *options=end+1,*stop=strchr(options,' ');
    if (!stop || stop==options) return -EPROTO;
    const char *separator=strstr(stop," - ");
    if (!separator) return -EPROTO;
    const char *name=separator+3,*type_end=strchr(name,' ');
    char type[128];
    if (!type_end || type_end==name || (size_t)(type_end-name)>=sizeof(type)) return -EPROTO;
    memcpy(type,name,type_end-name); type[type_end-name]=0;
    int r=filesystem_capture(s,makedev(major,minor),type);
    if (r || (!below(path,"/proc") && !below(path,"/dev")) || below(path,"/dev/shm")) return r;
    const char *source=type_end+1,*finish=strchr(source,' ');
    if (!finish || finish==source) return -EPROTO;
    if (s->used==s->allocated) {
        size_t capacity=s->allocated ? s->allocated*2 : 16;
        void *next=realloc(s->rows,capacity*sizeof(*s->rows));
        if (!next) return -ENOMEM;
        s->rows=next; s->allocated=capacity;
    }
    size_t space=length+sizeof(" 0 0\n");
    char *decoded=malloc((size_t)(end-path)+1+length-rest+1+space);
    if (!decoded) return -ENOMEM;
    char *info=decoded+(end-path)+1,*mounts=info+(length-rest)+1;
    r=decode_path(decoded,path,end);
    if (r) { free(decoded); return r; }
    memcpy(info,line+rest,length-rest+1);
    int n=snprintf(mounts,space,"%.*s %.*s %s %.*s 0 0\n",
        (int)(finish-source),source,(int)(end-path),path,type,(int)(stop-options),options);
    if (n<0 || (size_t)n>=space) { free(decoded); return -EPROTO; }
    s->rows[s->used++]=(struct md_native_mount){id,parent,decoded,info,mounts};
    return 0;
}
int md_native_mounts_read(struct md_native_mounts **owner,const struct md_native_mount **data,size_t *size) {
    struct md_native_mounts *s=*owner;
    if (!s) {
        s=calloc(1,sizeof(*s));
        if (!s) return -ENOMEM;
        s->source=open("/proc/self/mountinfo",O_RDONLY|O_CLOEXEC);
        if (s->source<0) { int r=-errno; free(s); return r; }
        *owner=s;
    }
    int r=changed(s);
    if (r<0) { reset(s); return r; }
    if (!s->valid || r) {
        reset(s);
        if (lseek(s->source,0,SEEK_SET)<0) return -errno;
        /* Keep the polled description, but never reuse libc's previous input buffer. */
        int fd=fcntl(s->source,F_DUPFD_CLOEXEC,0);
        if (fd<0) return -errno;
        FILE *input=fdopen(fd,"r");
        if (!input) { int error=-errno; close(fd); return error; }
        char *line=NULL; size_t capacity=0;
        ssize_t length;
        r=0;
        while (!r && (length=getline(&line,&capacity,input))>=0)
            r=capture(s,line,(size_t)length);
        if (ferror(input) || (!r && !feof(input))) r=errno ? -errno : -EIO;
        fclose(input);
        free(line);
        if (!r) {
            int event=changed(s);
            if (event<0) r=event;
            else s->valid=!event;
        }
        if (r) { reset(s); return r; }
        /* A change during reading prevents reuse, without retrying in a loop.
         * Virtual mounts and namespace-relative IDs are never cached here. */
    }
    *data=s->rows; *size=s->used; return 0;
}
