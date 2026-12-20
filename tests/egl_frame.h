#ifndef SHROOT_TEST_EGL_FRAME_H
#define SHROOT_TEST_EGL_FRAME_H

#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GLES2/gl2.h>
#include <GLES2/gl2ext.h>
#include <errno.h>
#include <linux/dma-buf.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define REQUIRE(c) do { if (!(c)) { \
    fprintf(stderr,"FAIL %s errno=%d EGL=%x GL=%x\n",#c,errno,eglGetError(),glGetError()); \
    exit(1); } } while (0)

#include "graphics_extension.h"

static void sync_fd(int fd, uint64_t flags) {
    struct dma_buf_sync sync = {.flags = flags};
    REQUIRE(!ioctl(fd, DMA_BUF_IOCTL_SYNC, &sync));
}

/* The heap fixture also exercises explicit dependency import. Both paths
 * must publish a real GPU fence before checking CPU-visible pixels. */
static void check_frames(EGLDisplay display, int fd, const void *pixels, int import_dependency) {
    PFNEGLCREATESYNCKHRPROC create = (void *)eglGetProcAddress("eglCreateSyncKHR");
    PFNEGLDESTROYSYNCKHRPROC destroy = (void *)eglGetProcAddress("eglDestroySyncKHR");
    PFNEGLDUPNATIVEFENCEFDANDROIDPROC duplicate = (void *)eglGetProcAddress("eglDupNativeFenceFDANDROID");
    REQUIRE(create && destroy && duplicate);
    for (unsigned frame = 0; frame < 64; ++frame) {
        if (import_dependency) {
            struct dma_buf_export_sync_file acquire = {.flags = DMA_BUF_SYNC_RW, .fd = -1};
            REQUIRE(!ioctl(fd, DMA_BUF_IOCTL_EXPORT_SYNC_FILE, &acquire) && acquire.fd >= 0);
            EGLint attrs[] = {EGL_SYNC_NATIVE_FENCE_FD_ANDROID, acquire.fd, EGL_NONE};
            EGLSyncKHR dependency = create(display, EGL_SYNC_NATIVE_FENCE_ANDROID, attrs);
            REQUIRE(dependency != EGL_NO_SYNC_KHR);
            REQUIRE(eglWaitSync(display, dependency, 0));
            REQUIRE(destroy(display, dependency));
        }
        glClearColor(!(frame & 1), frame & 1, 0, 1);
        glClear(GL_COLOR_BUFFER_BIT);
        REQUIRE(glGetError() == GL_NO_ERROR);
        EGLSyncKHR completion = create(display, EGL_SYNC_NATIVE_FENCE_ANDROID, NULL);
        REQUIRE(completion != EGL_NO_SYNC_KHR);
        glFlush();
        int fence = duplicate(display, completion);
        REQUIRE(fence >= 0);
        struct dma_buf_import_sync_file publish = {.flags = DMA_BUF_SYNC_WRITE, .fd = fence};
        REQUIRE(!ioctl(fd, DMA_BUF_IOCTL_IMPORT_SYNC_FILE, &publish));
        REQUIRE(!close(fence) && destroy(display, completion));

        struct dma_buf_export_sync_file read = {.flags = DMA_BUF_SYNC_READ, .fd = -1};
        REQUIRE(!ioctl(fd, DMA_BUF_IOCTL_EXPORT_SYNC_FILE, &read) && read.fd >= 0);
        struct pollfd wait = {.fd = read.fd, .events = POLLIN};
        /* EVENT_WAIT: timeout or a bad fence never permits CPU access. */
        REQUIRE(poll(&wait, 1, 5000) == 1 && wait.revents == POLLIN);
        REQUIRE(!close(read.fd));
        sync_fd(fd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ);
        uint32_t pixel;
        memcpy(&pixel, pixels, sizeof(pixel));
        sync_fd(fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ);
        REQUIRE(pixel == ((frame & 1) ? 0xff00ff00u : 0xffff0000u));
    }
}
#endif
