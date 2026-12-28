#ifndef SHROOT_RENDER_H
#define SHROOT_RENDER_H
#include <stdint.h>
#include <sys/ioctl.h>

/* DRM driver "shroot" 1.1. ALLOC on the render node returns an independent,
 * mappable command queue or a linear DMA-BUF. ATTACH and SUBMIT operate on
 * that queue FD. Each provider record carries one descriptor except SUBMIT. */
struct shroot_render_request {
    uint32_t kind, slot, bytes, reserved;
};
enum { SHROOT_RENDER_COMMANDS=1, SHROOT_RENDER_SURFACE=2, SHROOT_RENDER_SUBMIT=3 };
struct shroot_render_attachment {
    int32_t fd;
    uint32_t slot, bytes;
};
#define SHROOT_RENDER_ALLOC _IOW('d',0x40,struct shroot_render_request)
#define SHROOT_RENDER_SUBMIT_QUEUE _IO('d',0x41)
#define SHROOT_RENDER_ATTACH _IOW('d',0x42,struct shroot_render_attachment)
#endif
