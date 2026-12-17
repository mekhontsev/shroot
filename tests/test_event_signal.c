#define _GNU_SOURCE
#include "test_interrupt_io.h"
#include "event_signal.h"
#include "event_wait.h"
#include "queue_signal.h"
#include <assert.h>
#include <stdio.h>
#include <sys/eventfd.h>

int main(void) {
    int fd=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC); assert(fd>=0);
    assert(!md_event_acknowledge(fd));
    test_interrupt_write=fd;
    assert(!md_event_signal(fd) && test_interrupt_write<0);
    assert(!md_event_signal(fd));
    assert(md_event_wait_fd(fd,POLLIN,INT64_MIN)==-ETIMEDOUT);
    assert(!md_event_wait_fd(fd,POLLIN,INT64_MAX));
    assert(md_event_wait_fd(-1,POLLIN,md_event_now()+1000000)==-EBADF);
    struct pollfd optional[]={{.fd=-1,.events=POLLIN},{.fd=fd,.events=POLLIN}};
    assert(md_event_poll(optional,2)==1 && !optional[0].revents && optional[1].revents==POLLIN);
    assert(!md_event_wait(optional,2,INT64_MAX));
    uint64_t value=0;
    assert(read(fd,&value,sizeof(value))==sizeof(value) && value==2);
    value=UINT64_MAX-1;
    assert(write(fd,&value,sizeof(value))==sizeof(value));
    assert(!md_event_signal(fd));
    test_interrupt_read=fd;
    assert(!md_event_acknowledge(fd) && test_interrupt_read<0);
    assert(read(fd,&value,sizeof(value))==-1 && errno==EAGAIN);
    assert(!md_event_acknowledge(fd));
    close(fd);
    assert(md_event_wait_fd(fd,POLLIN,INT64_MAX)==-EBADF);
    assert(md_event_signal(fd)==-EBADF && md_event_acknowledge(fd)==-EBADF);
    struct md_queue_signal queue;
    assert(!md_queue_signal_open(&queue));
    test_interrupt_write=queue.writer;
    assert(!md_queue_signal_send(&queue) && test_interrupt_write<0);
    test_interrupt_read=queue.reader;
    assert(!md_queue_signal_acknowledge(&queue) && test_interrupt_read<0);
    assert(!md_queue_signal_acknowledge(&queue));
    assert(!close(queue.writer)); queue.writer=-1;
    assert(md_queue_signal_acknowledge(&queue)==-EIO);
    md_queue_signal_close(&queue);
    assert(md_queue_signal_send(&queue)==-EBADF && md_queue_signal_acknowledge(&queue)==-EBADF);
    puts("PASS event signal: coalescing, saturation, interrupted IO, acknowledgement and invalid lifetime");
    return 0;
}
