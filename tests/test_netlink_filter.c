#define _GNU_SOURCE
#include "test_netlink_reply.h"
#include <errno.h>
#include <linux/filter.h>
#include <linux/rtnetlink.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

struct link_request { struct nlmsghdr header; struct ifinfomsg link; };

static void multicast(int fd,const struct link_request *request) {
    struct sockaddr_nl destination={.nl_family=AF_NETLINK,.nl_groups=RTMGRP_LINK};
    assert(sendto(fd,request,sizeof(*request),0,(void *)&destination,sizeof(destination))==sizeof(*request));
    assert(test_netlink_receive_dump(fd,request->header.nlmsg_seq,RTM_NEWLINK,sizeof(struct ifinfomsg)));
}

static void install(int fd,struct sock_filter *code,unsigned count,int error) {
    struct sock_fprog program={.len=count,.filter=code};
    int result=setsockopt(fd,SOL_SOCKET,SO_ATTACH_FILTER,&program,sizeof(program));
    assert(error ? result==-1 && errno==error : result==0);
}

static unsigned filter_size(int fd) {
    struct sock_filter unused;
    socklen_t count=0;
    assert(!getsockopt(fd,SOL_SOCKET,SO_GET_FILTER,&unused,&count));
    return count;
}

int test_netlink_filter_guest(void) {
    const struct link_request request={.header={.nlmsg_len=sizeof(request),.nlmsg_type=RTM_GETLINK,
        .nlmsg_flags=NLM_F_REQUEST|NLM_F_DUMP,.nlmsg_seq=71}};
    /* Offsets and lengths refer to the guest message, never its transport envelope. */
    struct sock_filter code[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_LEN,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,sizeof(request),0,3),
        BPF_STMT(BPF_LD|BPF_B|BPF_ABS,offsetof(struct nlmsghdr,nlmsg_type)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,RTM_GETLINK,0,1),
        BPF_STMT(BPF_RET|BPF_K,7),BPF_STMT(BPF_RET|BPF_K,0)};
    enum { count=sizeof(code)/sizeof(*code) };
    int sender=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC,NETLINK_ROUTE);
    int receiver=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC,NETLINK_ROUTE);
    assert(sender>=0 && receiver>=0);
    struct sockaddr_nl address={.nl_family=AF_NETLINK};
    assert(!bind(sender,(void *)&address,sizeof(address)));
    address.nl_groups=RTMGRP_LINK;
    assert(!bind(receiver,(void *)&address,sizeof(address)));
    socklen_t size=sizeof(address);
    assert(!getsockname(sender,(void *)&address,&size) && size==sizeof(address) && address.nl_pid);
    int alias=dup(receiver); assert(alias>=0);
    install(alias,code,count,0);
    assert(filter_size(receiver)==count);
    struct sock_filter original[count];
    size=count;
    assert(!getsockopt(receiver,SOL_SOCKET,SO_GET_FILTER,original,&size));
    assert(size==count && !memcmp(original,code,sizeof(code)));
    size=count-1;
    assert(getsockopt(alias,SOL_SOCKET,SO_GET_FILTER,original,&size)==-1 && errno==EINVAL);

    struct sock_filter invalid[]={BPF_STMT(BPF_LD|BPF_MEM,0),BPF_STMT(BPF_RET|BPF_A,0)};
    struct link_request payload;
    for (unsigned attempt=0;attempt<2;++attempt) {
        if (attempt) {
            install(alias,invalid,2,EINVAL);
            assert(filter_size(alias)==count);
        }
        multicast(sender,&request);
        int queued;
        assert(!ioctl(receiver,FIONREAD,&queued) && queued==7);
        struct sockaddr_nl source={0};
        size=sizeof(source);
        if (!attempt) {
            assert(recvfrom(receiver,&payload,sizeof(payload),0,(void *)&source,&size)==7);
        } else {
            struct iovec iov={&payload,sizeof(payload)};
            struct msghdr message={.msg_iov=&iov,.msg_iovlen=1,.msg_name=&source,.msg_namelen=size};
            assert(recvmsg(receiver,&message,0)==7 && !message.msg_flags && !message.msg_controllen);
            size=message.msg_namelen;
        }
        assert(!memcmp(&payload,&request,7) && size==sizeof(source) && source.nl_family==AF_NETLINK);
        assert(source.nl_pid==address.nl_pid && source.nl_groups==RTMGRP_LINK);
    }

    pid_t child=fork(); assert(child>=0);
    if (!child) {
        struct sock_filter drop=BPF_STMT(BPF_RET|BPF_K,0);
        install(alias,&drop,1,0);
        _exit(0);
    }
    int status;
    assert(waitpid(child,&status,0)==child && !status);
    multicast(sender,&request);
    assert(recv(receiver,&payload,sizeof(payload),MSG_DONTWAIT)<0 && errno==EAGAIN);
    int value=0;
    assert(!setsockopt(receiver,SOL_SOCKET,SO_DETACH_FILTER,&value,sizeof(value)) && !filter_size(alias));
    multicast(sender,&request);
    assert(recv(receiver,&payload,sizeof(payload),MSG_TRUNC)==sizeof(request));
    assert(!memcmp(&payload,&request,sizeof(request)));
    install(alias,code,count,0);
    value=1;
    assert(!setsockopt(receiver,SOL_SOCKET,SO_LOCK_FILTER,&value,sizeof(value)));
    size=sizeof(value); value=0;
    assert(!getsockopt(alias,SOL_SOCKET,SO_LOCK_FILTER,&value,&size) && size==sizeof(value) && value==1);
    install(alias,code,count,EPERM);
    assert(setsockopt(receiver,SOL_SOCKET,SO_DETACH_FILTER,&value,sizeof(value))==-1 && errno==EPERM);
    close(alias); close(receiver); close(sender);
    puts("PASS netlink BPF: filtering, truncation, original query, dup/fork, detach, replacement and lock");
    return 0;
}
