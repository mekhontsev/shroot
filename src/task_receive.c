#define _GNU_SOURCE
#include "socket_abi.h"
#include "task_receive.h"
#include "socket_control.h"
#include <errno.h>
#include <limits.h>

long md_task_receive_collect(struct md_task_receive_frame *frame) {
    frame->count=0;
    if (!frame->total) {
        frame->descriptors[frame->count++]=frame->input.socket;
        frame->total=1;
    }
    while (frame->cursor<frame->input.count && frame->count<MD_FD_RECEIPT_MAX) {
        struct md_msghdr *m;
        if (frame->input.batch) {
            struct md_mmsghdr *batch=(void *)frame->input.messages;
            if (batch[frame->cursor].msg_len==UINT_MAX) break;
            m=&batch[frame->cursor].msg_hdr;
        } else {
            if (frame->result<0) break;
            m=(void *)frame->input.messages;
        }
        unsigned visited=0;
        for (size_t offset=0; m->msg_control && m->msg_controllen-offset>=sizeof(struct md_cmsghdr);) {
            struct md_cmsghdr *h=(void *)((char *)m->msg_control+offset);
            if (h->cmsg_len<MD_CMSG_LEN(0) || h->cmsg_len>m->msg_controllen-offset) return -EPROTO;
            unsigned n=md_socket_control_fds(h);
            if (n) {
                if (n>MD_SOCKET_RECEIVED_FDS-visited) return -EPROTO;
                int *fds=(void *)MD_CMSG_DATA(h);
                for (unsigned i=0;i<n;++i,++visited) {
                    if (visited<frame->offset) continue;
                    if (frame->count==MD_FD_RECEIPT_MAX) return 1;
                    frame->descriptors[frame->count++]=fds[i];
                    fds[i]=(int)frame->total++;
                    ++frame->offset;
                }
            }
            size_t step=MD_CMSG_ALIGN(h->cmsg_len);
            if (step>m->msg_controllen-offset) break;
            offset+=step;
        }
        ++frame->cursor; frame->offset=0;
    }
    return frame->count ? 1 : 0;
}
