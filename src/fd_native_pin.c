#define _GNU_SOURCE
#include "host_open.h"
#include "fd_native_pin.h"
#include "descriptor_inode.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <linux/magic.h>
#include <sys/vfs.h>
#include <unistd.h>

struct native_pin { struct md_fd_object object; int descriptor; };
static void destroy(struct md_fd_object *object) {
    struct native_pin *pin=(void *)object;
    close(pin->descriptor);
    free(pin);
}
static const struct md_fd_object_type type={.destroy=destroy,.native_link=1};
static int path_pin(int fd) {
    char path[64];
    md_descriptor_path(path,0,fd);
    return open(path,O_PATH|O_CLOEXEC);
}
struct md_fd_object *md_fd_native_pin_new(int fd) {
    int descriptor=path_pin(fd);
    if (descriptor<0) return NULL;
    struct native_pin *pin=malloc(sizeof(*pin));
    if (!pin) { int error=errno; close(descriptor); errno=error; return NULL; }
    md_fd_object_init(&pin->object,&type);
    pin->descriptor=descriptor;
    return &pin->object;
}
int md_fd_input_capture(int fd,const struct md_identity *id,struct md_fd_input *inputs,unsigned slot) {
    struct stat st;
    if (fstat(fd,&st)) return -errno;
    if (S_ISFIFO(st.st_mode)) {
        for (unsigned i=0;i<slot;++i) {
            if (inputs[i].device==st.st_dev && inputs[i].inode==st.st_ino
                    && md_descriptor_inode_is(inputs[i].pin)) {
                inputs[slot]=inputs[i];
                md_fd_object_retain(inputs[slot].pin);
                return 0;
            }
        }
        struct statfs fs;
        if (fstatfs(fd,&fs)) return -errno;
        if (fs.f_type==PIPEFS_MAGIC) {
            int descriptor=path_pin(fd);
            if (descriptor<0) return -errno;
            struct md_fd_object *pin=md_descriptor_inode_take_pin(id,descriptor,st.st_mode);
            if (!pin) { int error=-errno; close(descriptor); return error; }
            inputs[slot]=(struct md_fd_input){pin,st.st_dev,st.st_ino};
            return 0;
        }
    }
    inputs[slot].pin=md_fd_native_pin_new(fd);
    return inputs[slot].pin ? 0 : -errno;
}
int md_fd_native_pin_descriptor(const struct md_fd_object *object) {
    return object && object->type==&type ? ((const struct native_pin *)object)->descriptor
        : md_descriptor_inode_pin(object);
}
