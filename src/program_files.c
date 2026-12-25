#define _GNU_SOURCE
#include "command.h"
#include "file_calls.h"
#include "host_open.h"
#include "host_interpreters.h"
#include "open_request.h"
#include "linux_abi.h"
#include "raw.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>

/* A descriptor supplied by execveat is borrowed. Named images already belong
 * to this preparation and must not go through this duplication path. */
static long readable(int fd) {
    struct stat st;
    long r=RAW2(fstat,fd,&st);
    if (r<0) return r;
    r=md_open_image_type(st.st_mode);
    if (r) return r;
    long flags=RAW2(fcntl,fd,F_GETFL);
    if (flags<0) return flags;
    /* Do not reopen readable sealed memfds through proc: Android may deny it. */
    if (!(flags&O_PATH) && (flags&MD_O_ACCMODE)!=O_WRONLY)
        return fd;
    char link[64]; md_descriptor_path(link,0,(unsigned)fd);
    return RAW4(openat,AT_FDCWD,link,O_RDONLY|O_CLOEXEC,0);
}

static long capture(int base, const char *path, struct md_program *program) {
    long r=md_copy(program->identity.path,sizeof(program->identity.path),path);
    if (r<0) return r;
    long pin=RAW3(fcntl,base,F_DUPFD_CLOEXEC,0);
    if (pin<0) return pin;
    r=readable((int)pin);
    if (r!=pin) RAW1(close,pin);
    return r;
}

static long acquire(const struct md_fs *fs, int base, const char *path, int flags,
        struct md_program *program) {
    const char *exe=fs->image && fs->image->executable_path ? fs->image->executable_path : "";
    char host[PATH_MAX];
    long fd=md_file_open_direct(fs,exe,base,path,O_RDONLY|O_CLOEXEC|O_NONBLOCK|flags,0,host);
    if (fd<0) return fd;
    int r=fs->host_files ? md_host_fd_name((int)fd,program->identity.path,sizeof(program->identity.path))
        : md_fs_guest(fs,host,program->identity.path);
    if (r==-EXDEV && md_host_anonymous_file((int)fd,NULL))
        r=md_copy(program->identity.path,sizeof(program->identity.path),host);
    if (r<0) { RAW1(close,fd); return r; }
    return fd;
}

int md_command_direct(const struct md_fs *fs, struct md_command *c, int base,
        const char *path, int flags, int inaccessible) {
    if (fs->endpoint[0]) return -EINVAL;
    struct md_command_recipe recipe={0};
    struct md_command_images images=MD_COMMAND_IMAGES_EMPTY;
    enum md_command_file kind=MD_COMMAND_EXECUTABLE;
    char next[MD_INTERPRETER_MAX];
    const char *mapped=NULL;
    for (;;) {
        struct md_program current={.fd=-1};
        long fd=*path ? acquire(fs,base,path,flags,&current) : capture(base,c->path,&current);
        if (fd<0) { md_command_images_close(&images); return (int)fd; }
        current.fd=(int)fd;
        int r=md_command_images_step(&recipe,&images,&current,kind,inaccessible,next,NULL,NULL);
        if (r<0) return r;
        if (!r) {
            /* The admitted descriptor, not a second pathname lookup, owns
             * the origin used for the loader's relative dependencies. */
            if (mapped) {
                if (current.identity.path[0]!='/') {
                    md_command_images_close(&images);
                    return -EINVAL;
                }
                md_copy(c->mapped_loader,sizeof(c->mapped_loader),current.identity.path);
            }
            break;
        }
        kind=(enum md_command_file)(r-1);
        if (kind==MD_COMMAND_INTERPRETER && fs->interpreters)
            mapped=md_interpreter_find(fs->interpreters,next);
        path=mapped ? mapped : next; base=AT_FDCWD; flags=0;
    }
    c->fd=images.program;
    c->interpreter_fd=images.loader;
    c->execfd=images.execfd;
    return md_command_apply_recipe(c,&recipe);
}
