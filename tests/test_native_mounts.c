#define _GNU_SOURCE
#include "native_mounts.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sysmacros.h>
#include <unistd.h>

static int source=-1;
static unsigned opens,seeks,observations,change_at;
static int event,poll_error,seek_error,open_error,mock=1;
static int stream_error,reader=-1;
static const char initial[]=
    "1 1 0:1 / / rw - rootfs root rw\n"
    "2 1 0:2 / /proc rw - proc proc rw\n"
    "3 1 0:3 / /dev rw - tmpfs tmpfs rw\n"
    "4 3 0:4 / /dev/shm rw - tmpfs tmpfs rw\n"
    "5 1 0:5 / /device rw - tmpfs tmpfs rw\n"
    "6 1 253:17 / /data rw - f2fs /dev/block/private rw\n"
    "7 1 253:17 /bind /hidden rw - f2fs /dev/block/private rw\n";
int __real_open(const char *,int,...);
off_t __real_lseek(int,off_t,int);
FILE *__real_fdopen(int,const char *);
int __real_poll(struct pollfd *,nfds_t,int);
FILE *__wrap_fdopen(int fd,const char *mode) {
    if (mock) {
        reader=fd;
        if (stream_error) { errno=stream_error; return NULL; }
    }
    return __real_fdopen(fd,mode);
}
int __wrap_open(const char *path,int flags,...) {
    assert(!(flags&O_CREAT));
    if (!mock || strcmp(path,"/proc/self/mountinfo")) return __real_open(path,flags);
    ++opens;
    if (open_error) { errno=open_error; return -1; }
    source=memfd_create("mount-snapshot-test",MFD_CLOEXEC); assert(source>=0);
    assert(write(source,initial,sizeof(initial)-1)==sizeof(initial)-1);
    return source;
}
off_t __wrap_lseek(int fd,off_t offset,int whence) {
    if (mock && fd==source) {
        ++seeks;
        if (seek_error) { errno=seek_error; return -1; }
    }
    return __real_lseek(fd,offset,whence);
}
int __wrap_poll(struct pollfd *p,nfds_t count,int timeout) {
    if (!mock || source<0 || count!=1 || p->fd!=source) return __real_poll(p,count,timeout);
    assert(timeout==0 && p->events==POLLPRI);
    ++observations;
    if (poll_error) { errno=poll_error; return -1; }
    p->revents=event || observations==change_at ? POLLPRI|POLLERR : 0;
    event=0; return !!p->revents;
}
static void replace(const char *text) {
    size_t size=strlen(text);
    assert(!ftruncate(source,0));
    assert(pwrite(source,text,size,0)==(ssize_t)size);
}
int main(void) {
    struct md_native_mounts *snapshot=NULL;
    const struct md_native_mount *rows=NULL; size_t size=0;
    open_error=EACCES;
    assert(md_native_mounts_read(&snapshot,&rows,&size)==-EACCES && !snapshot);
    open_error=0;
    assert(!md_native_mounts_read(&snapshot,&rows,&size));
    assert(opens==2 && seeks==1 && size==2);
    assert(rows[0].id==2 && rows[0].parent==1 && !strcmp(rows[0].path,"/proc"));
    assert(rows[1].id==3 && !strcmp(rows[1].path,"/dev"));
    assert(!strcmp(rows[0].info,"0:2 / /proc rw - proc proc rw\n"));
    assert(!strcmp(rows[1].mounts,"tmpfs /dev tmpfs rw 0 0\n"));
    assert(!strcmp(md_native_mounts_type(snapshot,makedev(253,17)),"f2fs"));
    assert(!strcmp(md_native_mounts_type(snapshot,makedev(0,1)),"rootfs"));
    assert(!md_native_mounts_type(snapshot,makedev(9,9)));
    const struct md_native_mount *saved=rows;
    for (unsigned i=0;i<50;++i) {
        assert(!md_native_mounts_read(&snapshot,&rows,&size));
        assert(rows==saved && seeks==1 && opens==2);
    }
    replace("8 3 0:8 / /dev/pts rw - devpts devpts rw\n"); event=1;
    assert(!md_native_mounts_read(&snapshot,&rows,&size) && seeks==2);
    assert(size==1 && !strcmp(rows[0].path,"/dev/pts") && rows[0].parent==3);
    assert(!md_native_mounts_type(snapshot,makedev(253,17)));
    assert(!strcmp(md_native_mounts_type(snapshot,makedev(0,8)),"devpts"));
    event=1; change_at=observations+2;
    assert(!md_native_mounts_read(&snapshot,&rows,&size) && seeks==3);
    assert(!md_native_mounts_read(&snapshot,&rows,&size) && seeks==4);
    assert(!md_native_mounts_read(&snapshot,&rows,&size) && seeks==4);
    poll_error=EINTR;
    assert(md_native_mounts_read(&snapshot,&rows,&size)==-EINTR);
    assert(!md_native_mounts_type(snapshot,makedev(0,8)));
    poll_error=0;
    assert(!md_native_mounts_read(&snapshot,&rows,&size) && seeks==5);
    event=1; seek_error=EIO;
    assert(md_native_mounts_read(&snapshot,&rows,&size)==-EIO);
    seek_error=0;
    assert(!md_native_mounts_read(&snapshot,&rows,&size) && seeks==7);
    replace("invalid\n"); event=1;
    assert(md_native_mounts_read(&snapshot,&rows,&size)==-EPROTO);
    replace("9 3 0:9 / /dev/one\\040two rw,nosuid shared:5 - tmpfs a\\040b ro\n");
    assert(!md_native_mounts_read(&snapshot,&rows,&size) && size==1);
    assert(!strcmp(rows[0].path,"/dev/one two"));
    assert(!strcmp(rows[0].info,"0:9 / /dev/one\\040two rw,nosuid shared:5 - tmpfs a\\040b ro\n"));
    assert(!strcmp(rows[0].mounts,"a\\040b /dev/one\\040two tmpfs rw,nosuid 0 0\n"));
    event=1;
    replace("10 3 0:10 / /dev/bad\\00 rw - tmpfs tmpfs rw\n");
    assert(md_native_mounts_read(&snapshot,&rows,&size)==-EPROTO);
    assert(!md_native_mounts_type(snapshot,makedev(0,10)));
    replace("3 1 0:3 / /dev rw - tmpfs tmpfs rw\n"
            "8 3 0:8 / /dev/pts rw - devpts devpts r");
    assert(md_native_mounts_read(&snapshot,&rows,&size)==-EPROTO);
    assert(!md_native_mounts_type(snapshot,makedev(0,3)));
    char long_line[8192]="11 3 0:11 / /dev/";
    size_t prefix=strlen(long_line);
    for (unsigned i=0;i<1200;++i) memcpy(long_line+prefix+i*4,"\\040",4);
    strcpy(long_line+prefix+4800,"end ro - tmpfs tmpfs rw\n");
    replace(long_line);
    assert(!md_native_mounts_read(&snapshot,&rows,&size) && size==1);
    assert(strlen(rows[0].path)==1208 && !strcmp(rows[0].path+1205,"end"));
    assert(strstr(rows[0].mounts,"end tmpfs ro 0 0\n"));
    event=1;
    replace("");
    assert(!md_native_mounts_read(&snapshot,&rows,&size) && !size);
    assert(!md_native_mounts_type(snapshot,makedev(0,8)));
    assert(fcntl(reader,F_GETFD)<0 && errno==EBADF);
    event=1; stream_error=ENOMEM;
    assert(md_native_mounts_read(&snapshot,&rows,&size)==-ENOMEM);
    assert(fcntl(reader,F_GETFD)<0 && errno==EBADF);
    stream_error=0;
    replace(initial);
    assert(!md_native_mounts_read(&snapshot,&rows,&size) && size==2);
    int fd=source;
    md_native_mounts_release(snapshot);
    assert(read(fd,&fd,1)<0 && errno==EBADF);
    mock=0; snapshot=NULL;
    assert(!md_native_mounts_read(&snapshot,&rows,&size));
    size_t i=0;
    while (i<size && strcmp(rows[i].path,"/proc")) ++i;
    assert(i<size);
    assert(!md_native_mounts_read(&snapshot,&rows,&size));
    md_native_mounts_release(snapshot); md_native_mounts_release(NULL);
    puts("PASS native mount snapshots: reuse, event invalidation, mid-read change, error recovery, teardown and kernel source");
}
