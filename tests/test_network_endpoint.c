#define _GNU_SOURCE
#include "network_endpoint.h"
#include "network_internal.h"
#include "network_forward.h"
#include "network_stack.h"
#include "network_route_ip.h"
#include "network_conntrack.h"
#include "network_proc.h"
#include "test_epoll_delivery.h"
#include "fd_selector.h"
#include "test_network_fixture.h"
#include "guest_identity.h"
#include <assert.h>
#include "test_netlink_reply.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/if.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static _Atomic int64_t retained_at;
int64_t __real_md_network_lifetime_now(void);
int64_t __wrap_md_network_lifetime_now(void) {
    int64_t t=atomic_load_explicit(&retained_at,memory_order_relaxed);
    return t ? t : __real_md_network_lifetime_now();
}

static int table_has_inode(const char *text,unsigned long long inode) {
    for (const char *row=text;row;row=strchr(row,'\n')) {
        if (*row=='\n') ++row;
        unsigned long long value;
        if (sscanf(row," %*u: %*s %*s %*x %*x:%*x %*x:%*x %*x %*u %*u %llu",&value)==1
            && value==inode) return 1;
    }
    return 0;
}
static void endpoint_option(struct md_fd_object *o,int fd,unsigned level,unsigned option,void *value,socklen_t size) {
    struct md_identity root=md_identity_new(0,0);
    int error=md_network_endpoint_sockopt(o,fd,&root,1,level,option,value,&size);
    md_identity_release(&root);
    if (error) fprintf(stderr,"endpoint option %u/%u: %d\n",level,option,error);
    assert(!error);
}
static void check_reuse(struct md_fd_object *o,int fd,struct md_identity *identity,int option) {
    int value=0; socklen_t size=sizeof(value);
    assert(!md_network_endpoint_sockopt(o,fd,identity,0,SOL_SOCKET,option,&value,&size));
    assert(size==sizeof(value) && value==1);
}
static void connection_rearm(struct md_control_epoll *queues[2],struct md_fd_object *object,int fd,int peer) {
    struct md_control_epoll *queue=queues[0];
    struct md_control_file provider=md_fd_object_readiness(object);
    assert(!md_control_epoll_ctl(queue,EPOLL_CTL_DEL,fd,object,provider,NULL,-1));
    struct epoll_event event={.events=EPOLLOUT|EPOLLONESHOT,.data.u64=43},observed;
    int captured=fcntl(fd,F_DUPFD_CLOEXEC,3);
    assert(captured>=0);
    assert(!md_control_epoll_ctl(queue,EPOLL_CTL_ADD,fd,object,provider,&event,captured));
    close(captured);
    assert(md_test_epoll_collect(queue,&observed,1)==1);
    assert(observed.events==EPOLLOUT && observed.data.u64==43);
    assert(!md_test_epoll_collect(queue,&observed,1));

    /* No capture on MOD. A future read edge and an already readable rearm
     * must both work after the original write-only one-shot fired. */
    event.events=EPOLLIN|EPOLLONESHOT;
    for (unsigned i=0;i<2;++i) {
        ++event.data.u64;
        assert(!md_control_epoll_ctl(queue,EPOLL_CTL_MOD,fd,object,provider,&event,-1));
        if (!i) {
            assert(!md_test_epoll_collect(queue,&observed,1));
            assert(write(peer,"y",1)==1);
        }
        struct pollfd source={.fd=md_control_epoll_descriptor(queue),.events=POLLIN};
        /* EVENT_WAIT: a missed edge or rearm fails on timeout. */
        assert(poll(&source,1,2000)==1 && source.revents==POLLIN);
        assert(md_test_epoll_collect(queue,&observed,1)==1);
        assert(observed.events==EPOLLIN && observed.data.u64==event.data.u64);
        assert(!md_test_epoll_collect(queue,&observed,1));
        assert(!poll(&source,1,0));
        /* Rearming this one-shot must neither consume nor replay the sibling's edge. */
        assert(md_test_epoll_collect(queues[1],&observed,1)==(i ? 0 : 1));
        if (!i) assert(observed.events==EPOLLIN && observed.data.u64==42);
    }
    char byte;
    assert(read(fd,&byte,1)==1 && byte=='y');
}
static void connection_observers(struct md_network_namespace *n,unsigned family,uint32_t policy) {
    struct md_fd_object *object=NULL; int fd=-1;
    assert(!md_network_endpoint_open(n,0,family,SOCK_STREAM,0,&object,&fd));
    struct md_inet_address address={.ip=md_ip_loopback(family)};
    int server=socket(family,SOCK_STREAM|SOCK_CLOEXEC,0);
    assert(server>=0 && !md_inet_bind(server,&address,0));
    assert(!md_inet_name(server,0,&address) && !listen(server,1));
    assert(!md_inet_connect(fd,&address,0));
    int peer=accept4(server,NULL,NULL,SOCK_CLOEXEC);
    assert(peer>=0);
    struct md_control_file provider=md_fd_object_readiness(object);
    struct md_control_epoll *queues[2]={md_control_epoll_new(),md_control_epoll_new()};
    struct epoll_event event={.events=EPOLLIN|EPOLLET|policy,.data.u64=42},observed;
    for (unsigned i=0;i<2;++i) {
        assert(queues[i]);
        if (i) {
            assert(md_control_epoll_ctl(queues[i],EPOLL_CTL_ADD,fd,object,provider,&event,-1)==-EINVAL);
            assert(md_control_epoll_descriptor(queues[i])==-1);
        }
        assert(!md_control_epoll_ctl(queues[i],EPOLL_CTL_ADD,fd,object,provider,&event,fd));
    }
    for (unsigned round=0;round<32;++round) {
        assert(write(peer,"x",1)==1);
        struct pollfd received={.fd=fd,.events=POLLIN};
        /* EVENT_WAIT: TCP delivery, not write completion, makes the socket
         * readable. Both independent observers must then report that edge. */
        assert(poll(&received,1,2000)==1 && received.revents==POLLIN);
        for (unsigned i=0;i<2;++i) {
            assert(md_test_epoll_collect(queues[i],&observed,1)==1);
            assert(observed.events==EPOLLIN && observed.data.u64==42);
        }
        char byte;
        assert(read(fd,&byte,1)==1 && byte=='x');
        for (unsigned i=0;i<2;++i) {
            assert(md_test_epoll_collect(queues[i],&observed,1)==0);
            struct pollfd source={.fd=md_control_epoll_descriptor(queues[i]),.events=POLLIN};
            int count=poll(&source,1,0);
            if (count!=0) {
                int error=count<0 ? errno : 0;
                struct pollfd socket_state={.fd=fd,.events=POLLIN|POLLOUT|POLLRDHUP};
                int ready=poll(&socket_state,1,0);
                if (ready<0) ready=-errno;
                long mask=provider.ops->poll(provider.context);
                /* Distinguish a single stale wake from a self-renewing one. */
                struct epoll_event extra={0};
                int collected=md_test_epoll_collect(queues[i],&extra,1);
                struct pollfd again={.fd=source.fd,.events=POLLIN};
                int pending=poll(&again,1,0);
                if (pending<0) pending=-errno;
                fprintf(stderr,"TCP observer IPv%u policy=%#x round=%u queue=%u fd=%d source=%d "
                    "poll=%d errno=%d revents=%#x socket=%d/%#x provider=%#lx collect=%d/%#x repoll=%d/%#x\n",
                    family==AF_INET ? 4U : 6U,policy,round,i,fd,source.fd,count,error,
                    (unsigned)source.revents,ready,(unsigned)socket_state.revents,(unsigned long)mask,
                    collected,extra.events,pending,(unsigned)again.revents);
            }
            assert(count==0);
        }
    }
    if (!policy) connection_rearm(queues,object,fd,peer);
    close(fd); md_fd_object_release(object);
    struct pollfd end={.fd=peer,.events=POLLIN};
    /* EVENT_WAIT: the peer must see EOF before either observer is released. */
    assert(poll(&end,1,2000)==1 && (end.revents&POLLIN));
    char byte;
    assert(recv(peer,&byte,1,MSG_DONTWAIT)==0);
    for (unsigned i=0;i<2;++i) {
        assert(!md_test_epoll_collect(queues[i],&observed,1));
        md_control_epoll_release(queues[i]);
    }
    close(peer); close(server);
}
static void refused_connect(struct md_network_namespace *n,const struct md_inet_address *target,uint32_t policy) {
    struct md_fd_object *object=NULL; int fd=-1;
    assert(!md_network_endpoint_open(n,0,target->ip.family,SOCK_STREAM|SOCK_NONBLOCK,0,&object,&fd));
    struct md_inet_address client={.ip=md_ip_loopback(target->ip.family)},gateway;
    assert(!md_inet_bind(fd,&client,0) && !md_inet_name(fd,0,&client));
    struct md_network_flow_path path={.original={.source=client.ip,.source_port=client.port,
        .destination=target->ip,.destination_port=target->port,.protocol=IPPROTO_TCP}};
    path.translated=path.original;
    struct md_control_file provider=md_fd_object_readiness(object);
    struct md_control_epoll *queue=md_control_epoll_new();
    struct epoll_event event={.events=EPOLLOUT|EPOLLET|policy,.data.u64=42},observed;
    assert(queue && provider.ops);
    /* Registration before connect must remain valid when mediation starts. */
    assert(!md_control_epoll_ctl(queue,EPOLL_CTL_ADD,fd,object,provider,&event,fd));
    pthread_mutex_lock(&n->fabric->lock);
    assert(!md_network_forward_route(n,object,SOCK_STREAM,&client,target,NULL,&path,&gateway));
    assert(md_inet_connect(fd,&gateway,0)==-1 && errno==EINPROGRESS);
    /* Forwarder cannot process either leg under this lock. Native writability
     * must not leak through the still-pending destination handshake. */
    assert(provider.ops->poll(provider.context)==0);
    assert(md_test_epoll_collect(queue,&observed,1)==0);
    pthread_mutex_unlock(&n->fabric->lock);
    struct timespec start,now;
    assert(!clock_gettime(CLOCK_MONOTONIC,&start));
    for (;;) {
        int count=md_test_epoll_collect(queue,&observed,1);
        assert(count>=0);
        if (count) break;
        assert(!clock_gettime(CLOCK_MONOTONIC,&now));
        long elapsed=(now.tv_sec-start.tv_sec)*1000+(now.tv_nsec-start.tv_nsec)/1000000;
        assert(elapsed<2000);
        struct pollfd ready={.fd=md_control_epoll_descriptor(queue),.events=POLLIN};
        /* EVENT_WAIT: refusal completion; expiry fails the test. */
        assert(poll(&ready,1,(int)(2000-elapsed))==1);
    }
    assert(observed.data.u64==42 && (observed.events&EPOLLERR));
    assert(md_network_endpoint_connect_result(object,NULL)==-ECONNREFUSED);
    for (unsigned i=0;i<2;++i) {
        int value=-1; socklen_t size=sizeof(value);
        assert(!md_network_endpoint_sockopt(object,fd,NULL,0,SOL_SOCKET,SO_ERROR,&value,&size));
        assert(value==(i ? 0 : ECONNREFUSED));
    }
    assert(!(provider.ops->poll(provider.context)&EPOLLERR));
    struct sockaddr_storage peer; socklen_t length=sizeof(peer);
    assert(md_network_endpoint_name(object,fd,1,&peer,&length)==-ENOTCONN);
    close(fd); md_fd_object_release(object); md_control_epoll_release(queue);
}
static void forwarded_connect(unsigned family) {
    struct md_network_namespace *n=md_network_namespace_new(NULL,MD_NETWORK_ROUTED);
    assert(n);
    connection_observers(n,family,0);
    connection_observers(n,family,EPOLLEXCLUSIVE);
    struct md_inet_address bad={.ip=md_ip_any(family),.port=htons(9)};
    if (family==AF_INET) bad.ip.v4=htonl(INADDR_BROADCAST);
    else { bad.ip.bytes[0]=0xfe; bad.ip.bytes[1]=0x80; bad.ip.bytes[15]=1; }
    int fd=socket(family,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    assert(fd>=0 && md_inet_connect(fd,&bad,0)==-1);
    int expected=-errno;
    assert(expected!=-EINPROGRESS);
    close(fd);
    struct md_inet_address client={.ip=md_ip_loopback(family)},gateway;
    struct md_network_flow_path path={.original={.source=client.ip,.protocol=IPPROTO_TCP}};
    pthread_mutex_lock(&n->fabric->lock);
    for (unsigned i=0;i<4;++i)
        assert(md_network_forward_route(n,NULL,SOCK_STREAM,&client,&bad,NULL,&path,&gateway)==expected);
    pthread_mutex_unlock(&n->fabric->lock);

    struct md_inet_address target={.ip=md_ip_loopback(family)};
    int server=socket(family,SOCK_STREAM|SOCK_CLOEXEC,0);
    assert(server>=0 && !md_inet_bind(server,&target,0));
    assert(!md_inet_name(server,0,&target));
    /* A reserved but non-listening port rejects the SYN. Nonblocking connect
     * reports EINPROGRESS first; the queued SO_ERROR must not become success
     * merely because the relay itself can accept a local connection. */
    for (unsigned i=0;i<32;++i) refused_connect(n,&target,i&1 ? EPOLLEXCLUSIVE : 0);
    assert(!listen(server,1));
    fd=socket(family,SOCK_STREAM|SOCK_CLOEXEC,0);
    assert(fd>=0 && !md_inet_bind(fd,&client,0) && !md_inet_name(fd,0,&client));
    path.original=(struct md_filter_packet){.source=client.ip,.source_port=client.port,
        .destination=target.ip,.destination_port=target.port,.protocol=IPPROTO_TCP};
    path.translated=path.original;
    pthread_mutex_lock(&n->fabric->lock);
    assert(!md_network_forward_route(n,NULL,SOCK_STREAM,&client,&target,NULL,&path,&gateway));
    pthread_mutex_unlock(&n->fabric->lock);
    /* EVENT_WAIT: the real upstream is connected before the guest sees its
     * local relay; both directions must retain that exact connection. */
    struct pollfd ready={.fd=server,.events=POLLIN};
    assert(poll(&ready,1,2000)==1 && (ready.revents&POLLIN));
    int peer=accept4(server,NULL,NULL,SOCK_CLOEXEC);
    assert(peer>=0 && !md_inet_connect(fd,&gateway,0));
    for (unsigned i=0;i<2;++i) {
        int from=i ? fd : peer,to=i ? peer : fd;
        assert(write(from,"r",1)==1);
        ready=(struct pollfd){.fd=to,.events=POLLIN};
        assert(poll(&ready,1,2000)==1 && (ready.revents&POLLIN));
        char byte=0;
        assert(read(to,&byte,1)==1 && byte=='r');
    }
    close(fd); close(peer); close(server);
    md_network_namespace_release(n);
    printf("PASS IPv%u relay: immediate connect errors and retained upstream socket\n",family==AF_INET ? 4 : 6);
}
static void tcp_reuse(unsigned family) {
    struct md_network_namespace *root=md_network_namespace_new(NULL,MD_NETWORK_ROUTED);
    struct md_network_namespace *n=md_network_namespace_copy(root,NULL);
    assert(n);
    struct md_identity identity=md_identity_new(0,0);
    unsigned index;
    assert(!md_network_interface_add(n,MD_LINK_BRIDGE,"tcp-reuse",&index));
    struct md_network_interface *link=md_network_interface_find(n,index,NULL);
    link->info.flags|=IFF_UP; test_network_v4(link,htonl(0x0a590001),24);
    md_network_interface_up(link);
    struct md_inet_address local={.ip=family==AF_INET ? md_ip_v4(htonl(0x0a590001))
        : md_network_interface_source(link,md_ip_loopback(AF_INET6)),.port=htons(18765)};
    struct sockaddr_storage wire; socklen_t length;
    assert(!md_inet_encode(&local,0,&wire,&length));
    struct md_fd_object *objects[2]; int fds[2],one=1;
    for (unsigned i=0;i<2;++i) {
        assert(!md_network_endpoint_open(n,0,family,SOCK_STREAM,0,&objects[i],&fds[i]));
        endpoint_option(objects[i],fds[i],SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one));
        assert(!md_network_endpoint_device_set(objects[i],&identity,"tcp-reuse"));
        assert(!md_network_endpoint_bind(objects[i],fds[i],&identity,(void *)&wire,length));
    }
    struct md_network_flow_path path={.destination=n->inode,
        .translated={.destination=local.ip,.destination_port=local.port,.input=index}};
    struct md_inet_address native; const void *selected=NULL;
    assert(md_network_endpoint_resolve(n->fabric,&path,SOCK_STREAM,&native,&selected)==-ECONNREFUSED);
    assert(!md_network_endpoint_listen(objects[0],fds[0],1));
    assert(!md_network_endpoint_resolve(n->fabric,&path,SOCK_STREAM,&native,&selected) && selected==objects[0]);
    assert(md_network_endpoint_listen(objects[1],fds[1],1)==-EADDRINUSE);
    close(fds[0]); md_fd_object_release(objects[0]);
    assert(!md_network_endpoint_listen(objects[1],fds[1],1));
    assert(!md_network_endpoint_resolve(n->fabric,&path,SOCK_STREAM,&native,&selected) && selected==objects[1]);
    close(fds[1]); md_fd_object_release(objects[1]);
    md_identity_release(&identity); md_network_namespace_release(n); md_network_namespace_release(root);
    printf("PASS IPv%u TCP reuse: bind-only sockets, listen conflicts and listener selection\n",family==AF_INET ? 4 : 6);
}
static void datagram_handoff(unsigned family) {
    struct md_network_namespace *root=md_network_namespace_new(NULL,MD_NETWORK_ROUTED);
    struct md_network_namespace *n=md_network_namespace_copy(root,NULL);
    struct md_identity identity=md_identity_new(0,0);
    unsigned index;
    assert(n && !md_network_interface_add(n,MD_LINK_BRIDGE,"udp-handoff",&index));
    md_network_interface_find(n,0,"lo")->info.flags|=IFF_UP;
    struct md_network_interface *link=md_network_interface_find(n,index,NULL);
    link->info.flags|=IFF_UP; test_network_v4(link,htonl(0x0a590001),24); md_network_interface_up(link);
    struct md_inet_address local={.ip=family==AF_INET ? md_ip_v4(htonl(0x0a590001))
        : md_network_interface_source(link,md_ip_loopback(AF_INET6)),.port=htons(18766)};
    if (family==AF_INET6) {
        local.ip=md_ip_any(AF_INET6); local.ip.bytes[0]=0xfd; local.ip.bytes[15]=1;
        assert(!md_network_interface_address(link,(struct md_network_ip_assignment){
            .address=local.ip,.prefix=64,.flags=IFA_F_PERMANENT},0,0));
    }
    struct sockaddr_storage wire,native,peer; socklen_t length,native_size,peer_size;
    assert(!md_inet_encode(&local,0,&wire,&length));
    struct md_fd_object *objects[3]; int fds[3],one=1;
    for (unsigned i=0;i<3;++i) {
        assert(!md_network_endpoint_open(n,0,family,SOCK_DGRAM,0,&objects[i],&fds[i]));
        endpoint_option(objects[i],fds[i],SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one));
    }
    assert(!md_network_endpoint_bind(objects[0],fds[0],&identity,(void *)&wire,length));
    assert(!md_network_endpoint_prepare(objects[1],fds[1],(void *)&wire,length,NULL,&native,&native_size));
    assert(!connect(fds[1],(void *)&native,native_size));
    assert(!md_network_endpoint_connected(objects[1],fds[1],(void *)&wire,length));
    for (unsigned round=0;round<3;++round) {
        unsigned receiver=round==1 ? 2 : 0;
        assert(write(fds[1],"u",1)==1);
        struct pollfd ready={.fd=fds[receiver],.events=POLLIN};
        int count=poll(&ready,1,2000);
        if (count!=1) fprintf(stderr,"UDP handoff family=%u round=%u receiver=%u readiness=%d\n",family,round,receiver,count);
        assert(count==1 && (ready.revents&POLLIN));
        char byte;
        peer_size=sizeof(peer);
        assert(recvfrom(fds[receiver],&byte,1,0,(void *)&peer,&peer_size)==1 && byte=='u');
        assert(!md_network_endpoint_source(objects[receiver],&peer,&peer_size));
        if (!round) {
            assert(!md_network_endpoint_bind(objects[2],fds[2],&identity,(void *)&wire,length));
            assert(!md_network_endpoint_prepare(objects[2],fds[2],(void *)&peer,peer_size,NULL,&native,&native_size));
            assert(!connect(fds[2],(void *)&native,native_size));
            assert(!md_network_endpoint_connected(objects[2],fds[2],(void *)&peer,peer_size));
        }
        unsigned sender=round<2 ? 2 : 0;
        assert(!md_network_endpoint_prepare(objects[sender],fds[sender],(void *)&peer,peer_size,NULL,&native,&native_size));
        assert(sendto(fds[sender],"r",1,0,(void *)&native,native_size)==1);
        if (round==1) { close(fds[2]); md_fd_object_release(objects[2]); }
        ready=(struct pollfd){.fd=fds[1],.events=POLLIN};
        assert(poll(&ready,1,2000)==1 && (ready.revents&POLLIN));
        assert(read(fds[1],&byte,1)==1 && byte=='r');
        if (round==1) {
            ready=(struct pollfd){.fd=fds[0],.events=POLLIN};
            assert(!poll(&ready,1,0));
        }
    }
    for (unsigned i=0;i<2;++i) { close(fds[i]); md_fd_object_release(objects[i]); }
    md_identity_release(&identity); md_network_namespace_release(n); md_network_namespace_release(root);
    printf("PASS IPv%u UDP listener handoff: connected peer, reverse tuple and listener fallback\n",family==AF_INET ? 4 : 6);
}
static int count_connection(void *context,const struct md_connection *entry) {
    (void)entry;
    ++*(size_t *)context; return 0;
}
static size_t connection_count(struct md_network_namespace *n) {
    size_t count=0;
    pthread_mutex_lock(&n->fabric->lock);
    assert(!md_network_forward_connections(n,count_connection,&count));
    pthread_mutex_unlock(&n->fabric->lock); return count;
}
static int reject_connection_reply(void *context,const void *data,size_t size) {
    (void)context; (void)data; (void)size; return -EAGAIN;
}
static void forget_connections(struct md_network_namespace *n,const struct md_identity *identity,unsigned family) {
    struct { struct nlmsghdr header; struct nfgenmsg family; } request={
        .header={.nlmsg_len=NLMSG_LENGTH(sizeof(struct nfgenmsg)),
            .nlmsg_type=(NFNL_SUBSYS_CTNETLINK<<8)|IPCTNL_MSG_CT_DELETE,
            .nlmsg_flags=NLM_F_REQUEST|NLM_F_ACK,.nlmsg_seq=1},
        .family={.nfgen_family=family,.version=NFNETLINK_V0}};
    unsigned char reply[256];
    size_t count=connection_count(n); assert(count);
    struct md_network_publication failure={.publish=reject_connection_reply};
    assert(md_network_conntrack(n,identity,&request,sizeof(request),0,0,reply,sizeof(reply),&failure)==-EAGAIN);
    assert(connection_count(n)==count);
    long size=md_network_conntrack(n,identity,&request,sizeof(request),0,0,reply,sizeof(reply),NULL);
    struct nlmsghdr *header=(void *)reply;
    assert(!test_netlink_ack(header,size)->error);
    assert(!connection_count(n));
}
static int handoff_received(int fd,struct md_fd_object *endpoint,const struct md_inet_address *source,
        const char *expected) {
    struct pollfd ready={.fd=fd,.events=POLLIN};
    /* EVENT_WAIT: one loopback datagram, never retry a lost request or reply. */
    int count=poll(&ready,1,2000);
    if (!count) {
        fprintf(stderr,"UDP IPv%u handoff: missing '%s' from port %u\n",
            source->ip.family==AF_INET ? 4 : 6,expected,ntohs(source->port));
        return 0;
    }
    assert(count==1 && (ready.revents&POLLIN));
    struct sockaddr_storage peer;
    socklen_t size=sizeof(peer);
    char data[32];
    size_t length=strlen(expected);
    assert(length<=sizeof(data));
    assert(recvfrom(fd,data,sizeof(data),MSG_DONTWAIT|MSG_TRUNC,(void *)&peer,&size)==(ssize_t)length);
    assert(!memcmp(data,expected,length));
    if (endpoint) assert(!md_network_endpoint_source(endpoint,&peer,&size));
    struct md_inet_address observed;
    assert(!md_inet_decode((void *)&peer,size,&observed) && md_inet_equal(&observed,source));
    return 1;
}
static struct md_inet_address datagram_local(struct md_fd_object *endpoint,int fd) {
    struct md_inet_address local;
    if (endpoint) {
        struct sockaddr_storage wire; socklen_t size=sizeof(wire);
        assert(!md_network_endpoint_name(endpoint,fd,0,&wire,&size));
        assert(!md_inet_decode((void *)&wire,size,&local));
    } else assert(!md_inet_name(fd,0,&local));
    return local;
}
static uint16_t bind_datagram_port(struct md_fd_object *endpoint,int fd,const struct md_identity *identity,
        const struct md_inet_address *binding) {
    if (endpoint) {
        struct sockaddr_storage wire; socklen_t size;
        assert(!md_inet_encode(binding,0,&wire,&size));
        assert(!md_network_endpoint_bind(endpoint,fd,identity,(void *)&wire,size));
    } else assert(!md_inet_bind(fd,binding,0));
    struct md_inet_address bound=datagram_local(endpoint,fd);
    assert(md_ip_equal(bound.ip,binding->ip) && bound.port && (!binding->port || bound.port==binding->port));
    return bound.port;
}
static void datagram_marks(unsigned family) {
    struct md_network_namespace *n=md_network_namespace_new(NULL,MD_NETWORK_ROUTED);
    struct md_identity root=md_identity_new(0,0);
    struct md_network_filter_table table={.handle=1,.family=NFPROTO_INET};
    struct md_filter_chain chain={.table=1,.handle=2,.hook=NF_INET_LOCAL_OUT,.policy=NF_ACCEPT};
    struct md_filter_rule rule={.chain=2,.count=3,.expressions={
        {.code=MD_FILTER_META,.key=NFT_META_MARK,.size=4},
        {.code=MD_FILTER_COMPARE,.operation=NFT_CMP_EQ,.size=4,.value={42}},
        {.code=MD_FILTER_COUNTER}}};
    struct md_network_filter filter={.tables=&table,.count=1,.chains=&chain,.chain_count=1,.rules=&rule,.rule_count=1};
    assert(!md_filter_compile(&filter));
    n->filter=&filter;
    struct md_fd_object *object[2];
    int fd[2];
    struct md_inet_address address[2];
    for (unsigned i=0;i<2;++i) {
        assert(!md_network_endpoint_open(n,0,family,SOCK_DGRAM,0,&object[i],&fd[i]));
        address[i]=(struct md_inet_address){.ip=md_ip_loopback(family)};
        address[i].port=bind_datagram_port(object[i],fd[i],&root,&address[i]);
    }
    /* Change the two socket marks independently after caching both decisions. */
    unsigned matched=0;
    for (unsigned round=0;round<4;++round) {
        for (unsigned i=0;i<2;++i) {
            unsigned mark=(round>>i)&1 ? 42 : 0;
            matched+=mark!=0;
            endpoint_option(object[i],fd[i],SOL_SOCKET,SO_MARK,&mark,sizeof(mark));
            struct sockaddr_storage wire,native; socklen_t length,size;
            assert(!md_inet_encode(&address[1-i],0,&wire,&length));
            assert(!md_network_endpoint_prepare(object[i],fd[i],(void *)&wire,length,NULL,&native,&size));
            assert(sendto(fd[i],"u",1,0,(void *)&native,size)==1);
            assert(handoff_received(fd[1-i],object[1-i],&address[i],"u"));
        }
        pthread_mutex_lock(&n->fabric->lock);
        assert(rule.expressions[2].counter.packets==matched);
        pthread_mutex_unlock(&n->fabric->lock);
    }
    for (unsigned i=0;i<2;++i) { close(fd[i]); md_fd_object_release(object[i]); }
    pthread_mutex_lock(&n->fabric->lock);
    n->filter=NULL; md_network_forward_changed(n->fabric);
    pthread_mutex_unlock(&n->fabric->lock);
    md_identity_release(&root); md_network_namespace_release(n);
}
static void published_datagram_disconnect(unsigned family,int wildcard,int fixed) {
    struct md_network_namespace *n=test_network_published();
    struct md_identity identity=md_identity_new(0,0);
    struct md_fd_object *endpoint=NULL;
    struct md_inet_address local={.ip=md_ip_loopback(family)},peers[2]={local,local};
    struct md_inet_address binding={.ip=wildcard ? md_ip_any(family) : local.ip};
    int clients[2],held=-1;
    assert(n);
    if (fixed) {
        held=socket(family,SOCK_DGRAM|SOCK_CLOEXEC,0);
        assert(held>=0 && !md_inet_bind(held,&binding,0) && !md_inet_name(held,0,&binding) && binding.port);
    }
    for (unsigned i=0;i<2;++i) {
        clients[i]=socket(family,SOCK_DGRAM|SOCK_CLOEXEC,0);
        assert(clients[i]>=0 && !md_inet_bind(clients[i],&peers[i],0) && !md_inet_name(clients[i],0,&peers[i]));
    }
    /* Hand a fixed port from the reservation to native and then to Shroot.
     * For bind(0), each side must allocate its own port. */
    for (unsigned managed=0;managed<2;++managed) {
        struct sockaddr_storage wire,native;
        socklen_t size,native_size;
        int fd,one=1,zero=0;
        if (managed) assert(!md_network_endpoint_open(n,0,family,SOCK_DGRAM,0,&endpoint,&fd));
        else { fd=socket(family,SOCK_DGRAM|SOCK_CLOEXEC,0); assert(fd>=0); }
        if (fixed) {
            assert(!setsockopt(held,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one)));
            if (managed) endpoint_option(endpoint,fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one));
            else assert(!setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one)));
        }
        local.port=bind_datagram_port(endpoint,fd,&identity,&binding);
        if (held>=0) close(held);
        held=fd;
        if (fixed) {
            if (managed) endpoint_option(endpoint,fd,SOL_SOCKET,SO_REUSEADDR,&zero,sizeof(zero));
            else assert(!setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&zero,sizeof(zero)));
        }

        assert(md_inet_sendto(clients[0],"before",6,0,&local,0)==6);
        assert(handoff_received(fd,endpoint,&peers[0],"before"));
        if (managed) {
            assert(!md_inet_encode(&peers[0],0,&wire,&size));
            assert(!md_network_endpoint_prepare(endpoint,fd,(void *)&wire,size,NULL,&native,&native_size));
            assert(!md_network_endpoint_datagram_connect(endpoint,fd,(void *)&wire,size,(void *)&native,native_size));
        } else assert(!md_inet_connect(fd,&peers[0],0));
        struct md_inet_address observed=datagram_local(endpoint,fd);
        assert(md_inet_equal(&observed,&local));
        assert(send(fd,"connected",9,MSG_DONTWAIT)==9);
        assert(handoff_received(clients[0],NULL,&local,"connected"));

        struct sockaddr disconnect={.sa_family=AF_UNSPEC};
        if (managed) {
            assert(!md_network_endpoint_datagram_connect(endpoint,fd,&disconnect,sizeof(disconnect),
                &disconnect,sizeof(disconnect)));
            assert(md_network_endpoint_name(endpoint,fd,1,&wire,&size)==-ENOTCONN);
        } else {
            assert(!connect(fd,&disconnect,sizeof(disconnect)));
            assert(md_inet_name(fd,1,&observed)==-1 && errno==ENOTCONN);
        }
        observed=datagram_local(endpoint,fd);
        if (!md_inet_equal(&observed,&binding))
            fprintf(stderr,"UDP IPv%u %s %s disconnect: expected port %u, got %u, address match=%d\n",
                family==AF_INET ? 4 : 6,managed ? "Shroot" : "native",wildcard ? "wildcard" : "loopback",
                ntohs(binding.port),ntohs(observed.port),md_ip_equal(observed.ip,binding.ip));
        assert(md_inet_equal(&observed,&binding));
        /* Only bind(0) needs a fresh bind. A fixed port must serve both a
         * new peer and the former peer's existing flow without rebinding. */
        if (!fixed) local.port=bind_datagram_port(endpoint,fd,&identity,&binding);
        assert(md_inet_sendto(clients[1],"new-peer",8,0,&local,0)==8);
        assert(handoff_received(fd,endpoint,&peers[1],"new-peer"));
        assert(md_inet_sendto(clients[0],"old-peer",8,0,&local,0)==8);
        assert(handoff_received(fd,endpoint,&peers[0],"old-peer"));
    }
    close(held); md_fd_object_release(endpoint);
    close(clients[0]); close(clients[1]);
    md_identity_release(&identity); md_network_namespace_release(n);
    printf("PASS IPv%u UDP disconnect: %s %s and ingress from new and former peers match native\n",
        family==AF_INET ? 4 : 6,wildcard ? "wildcard" : "loopback",fixed ? "fixed port" : "bind(0)");
}
static int published_datagram_handoff(unsigned family,int early_close) {
    struct md_network_namespace *n=test_network_published();
    struct md_identity identity=md_identity_new(0,0);
    struct md_fd_object *listener,*worker;
    int server,reply,one=1;
    struct md_inet_address local={.ip=md_ip_loopback(family)},client=local;
    struct sockaddr_storage wire,peer,native;
    socklen_t size,peer_size,native_size;
    int fd=socket(family,SOCK_DGRAM|SOCK_CLOEXEC,0);
    assert(n && fd>=0 && !md_inet_bind(fd,&client,0) && !md_inet_name(fd,0,&client));
    assert(!md_network_endpoint_open(n,0,family,SOCK_DGRAM,0,&listener,&server));
    endpoint_option(listener,server,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one));
    if (early_close) {
        /* Service endpoints bind on creation and can retire under the fabric
         * lock. Scope the listener to lo so it wins the initial lookup without
         * relying on bind order between equally specific sockets. */
        pthread_mutex_lock(&n->fabric->lock);
        assert(!md_network_endpoint_service_open(n,local,0,&worker,&reply));
        pthread_mutex_unlock(&n->fabric->lock);
        endpoint_option(worker,reply,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one));
        assert(!md_network_endpoint_name(worker,reply,0,&wire,&size));
        assert(!md_network_endpoint_device_set(listener,&identity,"lo"));
    } else assert(!md_inet_encode(&local,0,&wire,&size));
    assert(!md_network_endpoint_bind(listener,server,&identity,(void *)&wire,size));
    assert(!md_network_endpoint_name(listener,server,0,&wire,&size));
    assert(!md_inet_decode((void *)&wire,size,&local));
    assert(local.port && md_ip_equal(local.ip,md_ip_loopback(family)));
    assert(md_inet_sendto(fd,"open",4,0,&local,0)==4);
    assert(handoff_received(server,listener,&client,"open"));
    if (!early_close) {
        assert(!md_network_endpoint_open(n,0,family,SOCK_DGRAM,0,&worker,&reply));
        endpoint_option(worker,reply,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one));
        assert(!md_network_endpoint_bind(worker,reply,&identity,(void *)&wire,size));
    }
    assert(!md_inet_encode(&client,0,&peer,&peer_size));
    assert(!md_network_endpoint_prepare(worker,reply,(void *)&peer,peer_size,NULL,&native,&native_size));
    assert(!connect(reply,(void *)&native,native_size));
    assert(!md_network_endpoint_connected(worker,reply,(void *)&peer,peer_size));
    int delivered;
    if (early_close) {
        /* The relay cannot drain the first reply until the worker is gone. */
        pthread_mutex_lock(&n->fabric->lock);
        assert(send(reply,"closing",7,MSG_DONTWAIT)==7);
        assert(!close(reply));
        md_network_endpoint_service_close(worker);
        pthread_mutex_unlock(&n->fabric->lock);
        delivered=handoff_received(fd,NULL,&local,"closing");
    } else {
        assert(send(reply,"first",5,0)==5);
        assert(handoff_received(fd,NULL,&local,"first"));
        assert(connection_count(n)==1);
        forget_connections(n,&identity,family);
        /* Send from the connected worker first: no new request can refresh
         * receiver selection or accidentally reacquire the old relay port. */
        assert(send(reply,"after-delete",12,0)==12);
        delivered=handoff_received(fd,NULL,&local,"after-delete");
        if (delivered) {
            assert(connection_count(n)==1);
            assert(md_inet_sendto(fd,"next",4,0,&local,0)==4);
            delivered=handoff_received(reply,worker,&client,"next");
        }
        close(reply); md_fd_object_release(worker);
    }
    close(fd); close(server); md_fd_object_release(listener);
    md_identity_release(&identity); md_network_namespace_release(n);
    return delivered;
}
static void datagram_namespace_retirement(unsigned family,int bound) {
    struct md_network_namespace *root=md_network_namespace_new(NULL,MD_NETWORK_ROUTED);
    struct md_identity identity=md_identity_new(0,0);
    struct md_fd_object *client;
    int fd;
    assert(root && !md_network_endpoint_open(root,0,family,SOCK_DGRAM,0,&client,&fd));
    for (unsigned round=0;round<2;++round) {
        struct md_network_namespace *child=md_network_namespace_copy(root,NULL);
        unsigned indices[2];
        assert(child);
        pthread_mutex_lock(&root->fabric->lock);
        assert(!md_network_interface_add(root,MD_LINK_VETH,"retire-out",&indices[0]));
        assert(!md_network_interface_add(child,MD_LINK_VETH,"retire-in",&indices[1]));
        struct md_network_interface *links[2]={md_network_interface_find(root,indices[0],NULL),
            md_network_interface_find(child,indices[1],NULL)};
        struct md_ip_address addresses[2];
        for (unsigned i=0;i<2;++i) {
            links[i]->peer=indices[1-i]; links[i]->info.flags|=IFF_UP;
            addresses[i]=family==AF_INET ? md_ip_v4(htonl(0x0a5a0001+i)) : md_ip_any(AF_INET6);
            if (family==AF_INET6) { addresses[i].bytes[0]=0xfd; addresses[i].bytes[15]=1+i; }
            assert(!md_network_interface_address(links[i],(struct md_network_ip_assignment){
                .address=addresses[i],.prefix=family==AF_INET ? 24 : 64,.flags=IFA_F_PERMANENT},0,0));
            md_network_interface_up(links[i]);
        }
        pthread_mutex_unlock(&root->fabric->lock);
        struct md_fd_object *server;
        int peer;
        assert(!md_network_endpoint_open(child,0,family,SOCK_DGRAM,0,&server,&peer));
        struct md_inet_address address={.ip=addresses[1],.port=htons(18768)};
        struct sockaddr_storage wire,native,source; socklen_t length,size,source_size=sizeof(source);
        assert(!md_inet_encode(&address,0,&wire,&length));
        assert(!md_network_endpoint_bind(server,peer,&identity,(void *)&wire,length));
        if (!round) {
            if (bound) endpoint_option(client,fd,SOL_SOCKET,SO_BINDTOIFINDEX,&indices[0],sizeof(indices[0]));
            assert(!md_network_endpoint_prepare(client,fd,(void *)&wire,length,NULL,&native,&size));
            assert(!connect(fd,(void *)&native,size));
            assert(!md_network_endpoint_connected(client,fd,(void *)&wire,length));
        }
        assert(write(fd,"q",1)==1);
        struct pollfd ready={.fd=peer,.events=POLLIN};
        if (round && bound) {
            /* EVENT_WAIT: replacement must not receive traffic bound to the deleted link. */
            assert(!poll(&ready,1,200));
            assert(md_network_endpoint_prepare(client,fd,(void *)&wire,length,NULL,&native,&size)==-ENODEV);
            close(peer); md_fd_object_release(server); md_network_namespace_release(child);
            break;
        }
        /* EVENT_WAIT: one native write must reach the new namespace; no reconnect or retry. */
        int count=poll(&ready,1,2000);
        if (count!=1) fprintf(stderr,"UDP namespace retirement family=%u round=%u readiness=%d\n",family,round,count);
        assert(count==1 && (ready.revents&POLLIN));
        char byte;
        assert(recvfrom(peer,&byte,1,0,(void *)&source,&source_size)==1 && byte=='q');
        assert(!md_network_endpoint_source(server,&source,&source_size));
        assert(!md_network_endpoint_prepare(server,peer,(void *)&source,source_size,NULL,&native,&size));
        assert(sendto(peer,"a",1,0,(void *)&native,size)==1);
        ready=(struct pollfd){.fd=fd,.events=POLLIN};
        assert(poll(&ready,1,2000)==1 && (ready.revents&POLLIN));
        assert(read(fd,&byte,1)==1 && byte=='a');
        close(peer); md_fd_object_release(server);
        md_network_namespace_release(child);
        assert(!md_network_interface_find(root,indices[0],NULL));
        assert(!connection_count(root));
    }
    close(fd); md_fd_object_release(client);
    assert(!root->fabric->endpoints);
    md_identity_release(&identity); md_network_namespace_release(root);
    printf("PASS IPv%u UDP: peer namespace replacement preserves connected client and explicit binding=%d\n",
        family==AF_INET ? 4 : 6,bound);
}
static void datagram_idle(void) {
    struct md_network_namespace *root=md_network_namespace_new(NULL,MD_NETWORK_ROUTED);
    struct md_identity identity=md_identity_new(0,0);
    struct {
        struct md_network_namespace *space;
        struct md_fd_object *objects[2];
        int fds[2];
        unsigned family;
        int flush, connected, external, group;
    } pairs[14]={0};
    assert(root);
    for (unsigned i=0;i<14;++i) {
        unsigned variant=i%7;
        pairs[i].family=i<7 ? AF_INET : AF_INET6;
        pairs[i].flush=variant<6 && (variant&1);
        pairs[i].connected=variant>=2 && variant<6;
        pairs[i].external=variant==4 || variant==5;
        pairs[i].group=variant==6;
        struct md_network_namespace *n=pairs[i].space=pairs[i].external
            ? test_network_published() : md_network_namespace_copy(root,NULL);
        assert(n);
        struct md_network_interface *loop=md_network_interface_find(n,0,"lo");
        loop->info.flags|=IFF_UP; md_network_interface_up(loop);
        struct md_inet_address local={.ip=md_ip_loopback(pairs[i].family),.port=pairs[i].external ? 0 : htons(18767)};
        if (pairs[i].group) local.ip=md_ip_any(pairs[i].family);
        struct sockaddr_storage wire,native; socklen_t length,native_size;
        assert(!md_inet_encode(&local,0,&wire,&length));
        for (unsigned j=0;j<2;++j) {
            if (j && pairs[i].external) {
                pairs[i].fds[j]=socket(pairs[i].family,SOCK_DGRAM|SOCK_CLOEXEC,0);
                assert(pairs[i].fds[j]>=0);
            } else assert(!md_network_endpoint_open(n,0,pairs[i].family,SOCK_DGRAM,0,&pairs[i].objects[j],&pairs[i].fds[j]));
        }
        assert(!md_network_endpoint_bind(pairs[i].objects[0],pairs[i].fds[0],&identity,(void *)&wire,length));
        if (pairs[i].external) {
            assert(!md_network_endpoint_name(pairs[i].objects[0],pairs[i].fds[0],0,&wire,&length));
            assert(!connect(pairs[i].fds[1],(void *)&wire,length));
            continue;
        }
        if (pairs[i].group) {
            unsigned index;
            assert(!md_network_interface_add(n,MD_LINK_BRIDGE,"idle-group",&index));
            struct md_network_interface *link=md_network_interface_find(n,index,NULL);
            link->info.flags|=IFF_UP; test_network_v4(link,htonl(0x0a580001),24); md_network_interface_up(link);
            if (pairs[i].family==AF_INET) {
                local.ip=md_ip_v4(htonl(0xef580001));
                struct ip_mreqn request={.imr_multiaddr.s_addr=local.ip.v4,.imr_ifindex=(int)index};
                endpoint_option(pairs[i].objects[0],pairs[i].fds[0],IPPROTO_IP,IP_ADD_MEMBERSHIP,&request,sizeof(request));
                endpoint_option(pairs[i].objects[1],pairs[i].fds[1],IPPROTO_IP,IP_MULTICAST_IF,&request,sizeof(request));
            } else {
                local.ip=md_ip_any(AF_INET6); local.ip.bytes[0]=0xff; local.ip.bytes[1]=2; local.ip.bytes[15]=1;
                struct ipv6_mreq request={.ipv6mr_multiaddr=local.ip.v6,.ipv6mr_interface=index};
                endpoint_option(pairs[i].objects[0],pairs[i].fds[0],IPPROTO_IPV6,IPV6_JOIN_GROUP,&request,sizeof(request));
                endpoint_option(pairs[i].objects[1],pairs[i].fds[1],IPPROTO_IPV6,IPV6_MULTICAST_IF,&index,sizeof(index));
            }
            assert(!md_inet_encode(&local,0,&wire,&length));
        }
        assert(!md_network_endpoint_prepare(pairs[i].objects[1],pairs[i].fds[1],(void *)&wire,length,NULL,&native,&native_size));
        assert(!connect(pairs[i].fds[1],(void *)&native,native_size));
        assert(!md_network_endpoint_connected(pairs[i].objects[1],pairs[i].fds[1],(void *)&wire,length));
    }
    for (unsigned round=0;round<2;++round) {
        for (unsigned i=0;i<14;++i) {
            if (round) assert(!connection_count(pairs[i].space));
            if (round && pairs[i].connected) {
                assert(write(pairs[i].fds[0],"b",1)==1);
                struct pollfd ready={.fd=pairs[i].fds[1],.events=POLLIN};
                assert(poll(&ready,1,2000)==1 && (ready.revents&POLLIN));
                char byte;
                assert(read(pairs[i].fds[1],&byte,1)==1 && byte=='b');
            }
            /* Only native connected IO after initial admission: the application
             * does not know that its route/conntrack mapping has expired. */
            assert(write(pairs[i].fds[1],"u",1)==1);
            struct pollfd ready={.fd=pairs[i].fds[0],.events=POLLIN};
            /* EVENT_WAIT: both directions must deliver, without retrying a lost packet. */
            int count=poll(&ready,1,2000);
            if (count!=1) fprintf(stderr,"UDP idle family=%u variant=%u round=%u readiness=%d\n",pairs[i].family,i%7,round,count);
            assert(count==1 && (ready.revents&POLLIN));
            struct sockaddr_storage peer,native; socklen_t peer_size=sizeof(peer),native_size;
            char byte;
            assert(recvfrom(pairs[i].fds[0],&byte,1,0,(void *)&peer,&peer_size)==1 && byte=='u');
            if (pairs[i].group) { assert(!connection_count(pairs[i].space)); continue; }
            if (!round || !pairs[i].connected) {
                assert(!md_network_endpoint_source(pairs[i].objects[0],&peer,&peer_size));
                assert(!md_network_endpoint_prepare(pairs[i].objects[0],pairs[i].fds[0],(void *)&peer,peer_size,NULL,&native,&native_size));
                if (pairs[i].connected) {
                    assert(!connect(pairs[i].fds[0],(void *)&native,native_size));
                    assert(!md_network_endpoint_connected(pairs[i].objects[0],pairs[i].fds[0],(void *)&peer,peer_size));
                }
            }
            if (pairs[i].connected) assert(write(pairs[i].fds[0],"r",1)==1);
            else assert(sendto(pairs[i].fds[0],"r",1,0,(void *)&native,native_size)==1);
            ready=(struct pollfd){.fd=pairs[i].fds[1],.events=POLLIN};
            assert(poll(&ready,1,2000)==1 && (ready.revents&POLLIN));
            assert(read(pairs[i].fds[1],&byte,1)==1 && byte=='r');
            assert(connection_count(pairs[i].space)==1);
            if (!round && pairs[i].flush) forget_connections(pairs[i].space,&identity,pairs[i].family);
        }
        /* Protocol delay: cross the actual 30-second UDP idle lifetime once
         * for both families and explicit deletion, without a test-only clock. */
        if (!round) assert(!poll(NULL,0,31000));
    }
    for (unsigned i=0;i<14;++i) {
        for (unsigned j=0;j<2;++j) { close(pairs[i].fds[j]); md_fd_object_release(pairs[i].objects[j]); }
        md_network_namespace_release(pairs[i].space);
    }
    md_identity_release(&identity); md_network_namespace_release(root);
    puts("PASS IPv4/IPv6 UDP: private, published and multicast carriers survive idle expiry and conntrack deletion");
}
static void host_datagram_reuse(unsigned family,const struct sockaddr_storage *address,socklen_t size,int permitted) {
    int fd=socket(family,SOCK_DGRAM|SOCK_CLOEXEC,0),one=1;
    assert(fd>=0 && !setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one)));
    int result=bind(fd,(const void *)address,size);
    assert(permitted ? !result : result==-1 && errno==EADDRINUSE);
    close(fd);
}
/* Model a host with a reserved port independently of the device's actual list. */
static _Thread_local struct { uint16_t reserved, selected, candidate; int denial, deny_all; unsigned attempts; } port_policy;
int __real_md_inet_bind(int,const struct md_inet_address *,unsigned);
int __wrap_md_inet_bind(int fd,const struct md_inet_address *address,unsigned family) {
    /* Exercise an allocator that tries an occupied ephemeral port first.
     * The kernel must still decide whether the two sockets may share it. */
    if (family && !address->port && port_policy.candidate) {
        struct md_inet_address first=*address;
        first.port=port_policy.candidate;
        if (!__real_md_inet_bind(fd,&first,family)) return 0;
        if (errno!=EADDRINUSE) return -1;
    }
    if (!family && port_policy.denial) {
        ++port_policy.attempts;
        if (address->port==port_policy.reserved || port_policy.deny_all) { errno=port_policy.denial; return -1; }
        if (!address->port) {
            struct md_inet_address automatic=*address;
            automatic.port=port_policy.selected;
            return __real_md_inet_bind(fd,&automatic,family);
        }
    }
    return __real_md_inet_bind(fd,address,family);
}
static void private_routed_port(unsigned family,int type,int implicit) {
    struct md_network_namespace *n=md_network_namespace_new(NULL,MD_NETWORK_ROUTED);
    struct md_identity root=md_identity_new(0,0);
    struct md_fd_object *o;
    int fd;
    assert(n && !md_network_endpoint_open(n,0,family,type,0,&o,&fd));
    struct md_inet_address address={.ip=md_ip_any(family),.port=htons(53)};
    struct sockaddr_storage wire; socklen_t size;
    assert(!md_inet_encode(&address,0,&wire,&size));
    port_policy.deny_all=1; port_policy.denial=EACCES; port_policy.attempts=0;
    if (!implicit) assert(!md_network_endpoint_bind(o,fd,&root,(void *)&wire,size));
    if (type==SOCK_STREAM) assert(!md_network_endpoint_listen(o,fd,1));
    assert(!port_policy.attempts);
    port_policy.denial=port_policy.deny_all=0;
    assert(!md_network_endpoint_name(o,fd,0,&wire,&size));
    assert(!md_inet_decode((void *)&wire,size,&address) && address.port);
    if (!implicit) assert(address.port==htons(53));
    close(fd); md_fd_object_release(o);
    md_identity_release(&root); md_network_namespace_release(n);
}
static void published_automatic_port(unsigned family,int type,int implicit) {
    struct md_network_namespace *n=test_network_published();
    struct md_identity identity=md_identity_new(0,0);
    struct md_inet_address address={.ip=implicit ? md_ip_any(family) : md_ip_loopback(family)};
    int sample=socket(family,type|SOCK_CLOEXEC,0);
    assert(n && sample>=0 && !md_inet_bind(sample,&address,0) && !md_inet_name(sample,0,&address));
    close(sample);
    unsigned allowed=ntohs(address.port),blocked=allowed-1;
    port_policy.selected=address.port; port_policy.reserved=htons(blocked);
    for (unsigned i=0;i<4;++i) {
        struct md_fd_object *o; int fd;
        assert(!md_network_endpoint_open(n,0,family,type,0,&o,&fd));
        n->local_ports[0]=n->next_port=blocked; n->local_ports[1]=i==1 ? blocked : allowed;
        port_policy.deny_all=i==0; port_policy.denial=i%2 ? EACCES : EPERM;
        struct sockaddr_storage wire; socklen_t size;
        address.port=htons(blocked);
        assert(!md_inet_encode(&address,0,&wire,&size));
        assert(md_network_endpoint_bind(o,fd,&identity,(void *)&wire,size)==-port_policy.denial);
        address.port=0; port_policy.attempts=0;
        assert(!md_inet_encode(&address,0,&wire,&size));
        int error=implicit ? md_network_endpoint_listen(o,fd,1)
            : md_network_endpoint_bind(o,fd,&identity,(void *)&wire,size);
        if (i<2) {
            assert(error==(i ? -EADDRINUSE : -port_policy.denial));
            struct md_inet_address local;
            assert(!md_inet_name(fd,0,&local) && !local.port);
            assert(!md_network_endpoint_name(o,fd,0,&wire,&size));
            assert(!md_inet_decode((void *)&wire,size,&local) && !local.port);
        } else {
            assert(!error && !md_network_endpoint_name(o,fd,0,&wire,&size));
            assert(!md_inet_decode((void *)&wire,size,&address) && ntohs(address.port)==allowed);
        }
        /* A successful public listen binds a separate native acceptor. */
        assert(port_policy.attempts==(implicit && !error ? 3U : 2U));
        port_policy.denial=0;
        close(fd); md_fd_object_release(o);
    }
    md_identity_release(&identity); md_network_namespace_release(n);
}
static void published_datagram_options(unsigned family) {
    struct md_network_namespace *n=test_network_published();
    struct md_identity identity=md_identity_new(0,0);
    struct md_fd_object *objects[3]; int fds[3],one=1,zero=0;
    assert(n);
    for (unsigned i=0;i<3;++i) {
        assert(!md_network_endpoint_open(n,0,family,SOCK_DGRAM,0,&objects[i],&fds[i]));
        endpoint_option(objects[i],fds[i],SOL_SOCKET,SO_REUSEPORT,&one,sizeof(one));
    }
    endpoint_option(objects[0],fds[0],SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one));
    struct md_inet_address local={.ip=md_ip_loopback(family)};
    struct sockaddr_storage wire; socklen_t size;
    assert(!md_inet_encode(&local,0,&wire,&size));
    assert(!md_network_endpoint_bind(objects[0],fds[0],&identity,(void *)&wire,size));
    /* Make the final bind fail after joining an existing publication. */
    assert(!bind(fds[2],(void *)&wire,size));
    assert(!md_network_endpoint_name(objects[0],fds[0],0,&wire,&size));
    host_datagram_reuse(family,&wire,size,1);
    assert(md_network_endpoint_bind(objects[2],fds[2],&identity,(void *)&wire,size)==-EINVAL);
    host_datagram_reuse(family,&wire,size,1);
    assert(!md_network_endpoint_bind(objects[1],fds[1],&identity,(void *)&wire,size));
    host_datagram_reuse(family,&wire,size,0);
    endpoint_option(objects[1],fds[1],SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one));
    host_datagram_reuse(family,&wire,size,1);
    endpoint_option(objects[0],fds[0],SOL_SOCKET,SO_REUSEADDR,&zero,sizeof(zero));
    host_datagram_reuse(family,&wire,size,0);
    close(fds[0]); md_fd_object_release(objects[0]);
    host_datagram_reuse(family,&wire,size,1);
    for (unsigned i=1;i<3;++i) { close(fds[i]); md_fd_object_release(objects[i]); }
    md_identity_release(&identity); md_network_namespace_release(n);
    printf("PASS IPv%u published UDP options: native reuse, all owners, dynamic updates, bind rollback and retirement\n",family==AF_INET ? 4 : 6);
}
static int only_tcp(void *context,const struct md_connection *entry) {
    uint64_t *id=context;
    assert(!*id && entry->original.protocol==IPPROTO_TCP && entry->id);
    *id=entry->id; return 0;
}
static uint64_t stream_id(struct md_network_namespace *n) {
    uint64_t id=0;
    pthread_mutex_lock(&n->fabric->lock);
    assert(!md_network_forward_connections(n,only_tcp,&id));
    pthread_mutex_unlock(&n->fabric->lock);
    assert(id); return id;
}
static void stream_byte(int from,int to,char byte) {
    assert(send(from,&byte,1,MSG_NOSIGNAL)==1);
    struct pollfd ready={.fd=to,.events=POLLIN};
    /* EVENT_WAIT: payload delivery, not merely a successful local write. */
    assert(poll(&ready,1,2000)==1 && (ready.revents&POLLIN));
    char value; assert(read(to,&value,1)==1 && value==byte);
}
static void published_stream(struct md_network_namespace *n,const struct md_identity *identity,
        unsigned family,size_t retained_udp) {
    struct md_fd_object *stream=NULL; int listener=-1;
    assert(!md_network_endpoint_open(n,0,family,SOCK_STREAM,0,&stream,&listener));
    struct md_inet_address stream_address={.ip=md_ip_loopback(family)};
    struct sockaddr_storage stream_wire; socklen_t stream_size;
    assert(!md_inet_encode(&stream_address,0,&stream_wire,&stream_size));
    assert(!md_network_endpoint_bind(stream,listener,identity,(void *)&stream_wire,stream_size));
    assert(!md_network_endpoint_name(stream,listener,0,&stream_wire,&stream_size));
    assert(!md_network_endpoint_listen(stream,listener,1));
    int stream_client=socket(family,SOCK_STREAM|SOCK_CLOEXEC,0); assert(stream_client>=0);
    assert(!connect(stream_client,(void *)&stream_wire,stream_size));
    struct pollfd ready={.fd=listener,.events=POLLIN};
    /* EVENT_WAIT: TCP admission still works with all UDP tuples retained. */
    assert(poll(&ready,1,2000)==1 && (ready.revents&POLLIN));
    int accepted=accept4(listener,NULL,NULL,SOCK_CLOEXEC); assert(accepted>=0);
    struct md_fd_object *connection;
    assert(!md_network_endpoint_accept(stream,accepted,&connection));
    close(listener); md_fd_object_release(stream);
    stream_byte(stream_client,accepted,'q');
    stream_byte(accepted,stream_client,'t');
    /* Keep both ends live across the failed ACK and its retry. Otherwise TCP
     * EOF can independently retire the stream between the two snapshots. */
    assert(connection_count(n)>=retained_udp+1);
    forget_connections(n,identity,family);
    stream_byte(accepted,stream_client,'s');
    uint64_t id=stream_id(n);
    /* Both a new timeout on a live stream and the transition to CLOSE_WAIT
     * can advance the next expiry. The stream survives but its ID must not. */
    assert(!md_network_parameter_write(n,MD_NET_CT_TCP_ESTABLISHED,0,(uint32_t[]){4,0}));
    atomic_fetch_add_explicit(&retained_at,5000,memory_order_relaxed);
    stream_byte(accepted,stream_client,'e');
    uint64_t next=stream_id(n);
    assert(next!=id);
    assert(!md_network_parameter_write(n,MD_NET_CT_TCP_CLOSE_WAIT,0,(uint32_t[]){1,0}));
    assert(!shutdown(stream_client,SHUT_WR));
    ready=(struct pollfd){.fd=accepted,.events=POLLIN};
    /* EVENT_WAIT: the forwarded FIN proves the half-close was processed. */
    assert(poll(&ready,1,2000)==1 && (ready.revents&POLLIN));
    char byte; assert(read(accepted,&byte,1)==0);
    atomic_fetch_add_explicit(&retained_at,2000,memory_order_relaxed);
    stream_byte(accepted,stream_client,'h');
    assert(stream_id(n)!=next);
    close(accepted); md_fd_object_release(connection); close(stream_client);
}
static void published_exchange(int client,int server,const struct sockaddr_storage *wire,socklen_t length,unsigned index) {
    assert(sendto(client,"b",1,0,(const void *)wire,length)==1);
    struct pollfd ready={.fd=server,.events=POLLIN};
    /* EVENT_WAIT: this exact datagram and its reply, not a capacity retry. */
    int count=poll(&ready,1,2000);
    if (count!=1) fprintf(stderr,"UDP publication burst family=%u index=%u\n",wire->ss_family,index);
    assert(count==1 && (ready.revents&POLLIN));
    struct sockaddr_storage peer; socklen_t size=sizeof(peer);
    char byte;
    assert(recvfrom(server,&byte,1,0,(void *)&peer,&size)==1 && byte=='b');
    assert(sendto(server,"r",1,0,(void *)&peer,size)==1);
    ready=(struct pollfd){.fd=client,.events=POLLIN};
    assert(poll(&ready,1,2000)==1 && (ready.revents&POLLIN));
    assert(read(client,&byte,1)==1 && byte=='r');
}
static void published_datagram_reuse(unsigned family) {
    struct md_network_namespace *n=test_network_published();
    struct md_identity identity=md_identity_new(0,0);
    struct md_fd_object *objects[3]; int fds[3],one=1;
    assert(n);
    for (unsigned i=0;i<3;++i) {
        assert(!md_network_endpoint_open(n,0,family,SOCK_DGRAM,0,&objects[i],&fds[i]));
        if (i<2) endpoint_option(objects[i],fds[i],SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one));
    }
    struct md_inet_address local={.ip=md_ip_any(family)};
    struct sockaddr_storage wire,peer; socklen_t length,peer_size;
    assert(!md_inet_encode(&local,0,&wire,&length));
    assert(!md_network_endpoint_bind(objects[0],fds[0],&identity,(void *)&wire,length));
    assert(!md_network_endpoint_name(objects[0],fds[0],0,&wire,&length));
    assert(!md_inet_decode((void *)&wire,length,&local));
    local.ip=md_ip_loopback(family);
    assert(!md_inet_encode(&local,0,&wire,&length));
    assert(md_network_endpoint_bind(objects[2],fds[2],&identity,(void *)&wire,length)==-EADDRINUSE);
    assert(!md_network_endpoint_bind(objects[1],fds[1],&identity,(void *)&wire,length));
    host_datagram_reuse(family,&wire,length,1);
    int client=socket(family,SOCK_DGRAM|SOCK_CLOEXEC,0);
    assert(client>=0);
    for (unsigned round=0;round<3;++round) {
        assert(sendto(client,"u",1,0,(void *)&wire,length)==1);
        struct pollfd ready={.fd=fds[1],.events=POLLIN};
        /* EVENT_WAIT: host publication reaches the surviving exact-address
         * endpoint; expiry fails rather than extending network timeouts. */
        assert(poll(&ready,1,2000)==1 && (ready.revents&POLLIN));
        char byte; peer_size=sizeof(peer);
        assert(recvfrom(fds[1],&byte,1,0,(void *)&peer,&peer_size)==1 && byte=='u');
        assert(sendto(fds[1],"r",1,0,(void *)&peer,peer_size)==1);
        ready=(struct pollfd){.fd=client,.events=POLLIN};
        assert(poll(&ready,1,2000)==1 && (ready.revents&POLLIN));
        assert(read(client,&byte,1)==1 && byte=='r');
        if (!round) {
            close(fds[0]); md_fd_object_release(objects[0]);
            if (family==AF_INET) {
                struct md_inet_address absent=local;
                absent.ip=md_ip_v4(htonl(0x7f000002));
                struct sockaddr_storage absent_wire; socklen_t absent_length;
                assert(!md_inet_encode(&absent,0,&absent_wire,&absent_length));
                assert(sendto(client,"x",1,0,(void *)&absent_wire,absent_length)==1);
                ready=(struct pollfd){.fd=fds[1],.events=POLLIN};
                /* EVENT_WAIT: an unmatched destination must not deliver to the
                 * remaining exact-address endpoint during the rejection bound. */
                assert(poll(&ready,1,100)==0);
            }
        }
    }
    close(client);
    /* Keep distinct native clients alive: port reuse must not reduce this
     * burst to fewer retained UDP tuples. TCP shares the same forwarder. */
    int clients[1152];
    /* This checks simultaneous capacity, not the speed needed to generate a
     * burst within the UDP idle lifetime. Socket IO still uses real time. */
    atomic_store_explicit(&retained_at,__real_md_network_lifetime_now(),memory_order_relaxed);
    for (unsigned i=0;i<sizeof(clients)/sizeof(*clients);++i) {
        clients[i]=socket(family,SOCK_DGRAM|SOCK_CLOEXEC,0); assert(clients[i]>=0);
        published_exchange(clients[i],fds[1],&wire,length,i);
    }
    published_stream(n,&identity,family,sizeof(clients)/sizeof(*clients));
    /* A flushed tuple reconnects through the retained UDP carrier. */
    published_exchange(clients[0],fds[1],&wire,length,0);
    for (unsigned i=0;i<sizeof(clients)/sizeof(*clients);++i) close(clients[i]);
    for (unsigned i=1;i<3;++i) { close(fds[i]); md_fd_object_release(objects[i]); }
    client=socket(family,SOCK_DGRAM|SOCK_CLOEXEC,0);
    assert(client>=0 && !bind(client,(void *)&wire,length)); close(client);
    md_identity_release(&identity); md_network_namespace_release(n);
    printf("PASS IPv%u published UDP reuse: wildcard/exact selection, conflict checks, surviving owner, retained burst and atomic flush\n",family==AF_INET ? 4 : 6);
    atomic_store_explicit(&retained_at,0,memory_order_relaxed);
}
static void multicast(unsigned family,int collision_option,int packet_mode) {
    struct md_network_namespace *root=md_network_namespace_new(NULL,MD_NETWORK_ROUTED);
    struct md_network_namespace *n=md_network_namespace_copy(root,NULL),*other=md_network_namespace_copy(root,NULL);
    assert(n && other);
    struct md_identity identity=md_identity_new(0,0);
    unsigned index,isolated;
    assert(!md_network_interface_add(n,MD_LINK_BRIDGE,"multicast",&index));
    assert(!md_network_interface_add(other,MD_LINK_BRIDGE,"isolated",&isolated));
    struct md_network_interface *link=md_network_interface_find(n,index,NULL);
    struct md_network_interface *away=md_network_interface_find(other,isolated,NULL);
    link->info.flags|=IFF_UP; away->info.flags|=IFF_UP;
    test_network_v4(link,htonl(0x0a580001),24); test_network_v4(away,htonl(0x0a580001),24);
    md_network_interface_up(link); md_network_interface_up(away);
    struct md_network_filter_table table={.handle=1,.family=NFPROTO_INET};
    struct md_filter_chain chains[]={
        {.table=1,.handle=2,.hook=NF_INET_LOCAL_OUT,.policy=NF_ACCEPT},
        {.table=1,.handle=3,.hook=NF_INET_LOCAL_IN,.policy=NF_ACCEPT}};
    struct md_filter_rule rules[2]={0};
    struct md_network_filter filter={.tables=&table,.count=1,.chains=chains,.chain_count=2,
        .rules=rules,.rule_count=2,.packet_mode=1};
    if (packet_mode) {
        /* Link-local control packets run independently of multicast data. */
        for (unsigned k=0;k<2;++k) {
            rules[k].chain=chains[k].handle;
            rules[k].count=2;
            rules[k].expressions[0]=(struct md_filter_expression){.code=MD_FILTER_TRANSPORT,
                .transport={.protocol=IPPROTO_UDP,.source={0,65535},.destination={5353,5353}}};
            rules[k].expressions[1].code=MD_FILTER_COUNTER;
        }
        pthread_mutex_lock(&n->fabric->lock);
        n->fabric->packet_mode=1;
        assert(!md_network_stack_start(n));
        assert(!md_filter_compile(&filter));
        n->filter=&filter;
        pthread_mutex_unlock(&n->fabric->lock);
    }
    struct md_inet_address group={.ip=md_ip_v4(htonl(0xe00000fb)),.port=htons(5353)};
    if (family==AF_INET6) { group.ip=md_ip_any(AF_INET6); group.ip.bytes[0]=0xff; group.ip.bytes[1]=2; group.ip.bytes[15]=0xfb; }
    struct md_inet_address any={.ip=md_ip_any(family),.port=group.port};
    struct sockaddr_storage wire; socklen_t length;
    struct md_fd_object *objects[5]; int fds[5];
    int one=1,zero=0;
    for (unsigned i=0;i<5;++i) {
        assert(!md_network_endpoint_open(i==3 ? other : n,0,family,SOCK_DGRAM,0,&objects[i],&fds[i]));
        if (i==4) continue;
        int reuse=collision_option ? collision_option : SO_REUSEADDR;
        endpoint_option(objects[i],fds[i],SOL_SOCKET,reuse,&one,sizeof(one));
        check_reuse(objects[i],fds[i],&identity,reuse);
        endpoint_option(objects[i],fds[i],family==AF_INET ? IPPROTO_IP : IPPROTO_IPV6,
            family==AF_INET ? IP_MULTICAST_ALL : IPV6_MULTICAST_ALL,&zero,sizeof(zero));
        assert(!md_inet_encode(&any,0,&wire,&length));
        assert(!md_network_endpoint_bind(objects[i],fds[i],&identity,(void *)&wire,length));
        if (collision_option && !i) {
            struct md_inet_address carrier;
            assert(!md_inet_name(fds[i],0,&carrier) && carrier.port);
            port_policy.candidate=carrier.port;
        }
        if (i==1) port_policy.candidate=0;
        if (i==2) continue;
        unsigned selected=i==3 ? isolated : index;
        if (family==AF_INET) {
            struct ip_mreqn request={.imr_multiaddr.s_addr=group.ip.v4,.imr_ifindex=(int)selected};
            endpoint_option(objects[i],fds[i],IPPROTO_IP,IP_ADD_MEMBERSHIP,&request,sizeof(request));
        } else {
            struct ipv6_mreq request={.ipv6mr_multiaddr=group.ip.v6,.ipv6mr_interface=selected};
            endpoint_option(objects[i],fds[i],IPPROTO_IPV6,IPV6_ADD_MEMBERSHIP,&request,sizeof(request));
        }
    }
    if (family==AF_INET) {
        struct ip_mreqn request={.imr_ifindex=(int)index};
        endpoint_option(objects[4],fds[4],IPPROTO_IP,IP_MULTICAST_IF,&request,sizeof(request));
    } else endpoint_option(objects[4],fds[4],IPPROTO_IPV6,IPV6_MULTICAST_IF,&index,sizeof(index));
    assert(!md_inet_encode(&group,0,&wire,&length));
    struct sockaddr_storage target; socklen_t target_size;
    assert(!md_network_endpoint_prepare(objects[4],fds[4],(void *)&wire,length,NULL,&target,&target_size));
    assert(!connect(fds[4],(void *)&target,target_size));
    assert(!md_network_endpoint_connected(objects[4],fds[4],(void *)&wire,length));
    for (unsigned round=0;round<2;++round) {
        assert(write(fds[4],"m",1)==1);
        for (unsigned i=round;i<2;++i) {
            struct pollfd ready={.fd=fds[i],.events=POLLIN};
            int count=poll(&ready,1,2000);
            if (count!=1 || !(ready.revents&POLLIN)) {
                fprintf(stderr,"IPv%u multicast round=%u receiver=%u poll=%d revents=%x errno=%d\n",
                    family==AF_INET ? 4 : 6,round,i,count,ready.revents,count<0 ? errno : 0);
                for (unsigned j=0;j<5;++j) {
                    struct md_inet_address carrier;
                    struct pollfd current={.fd=fds[j],.events=POLLIN};
                    if (!md_inet_name(fds[j],0,&carrier) && poll(&current,1,0)>=0)
                        fprintf(stderr,"socket %u port=%u revents=%x\n",j,ntohs(carrier.port),current.revents);
                }
            }
            assert(count==1 && (ready.revents&POLLIN));
            char byte=0; struct sockaddr_storage source; socklen_t source_size=sizeof(source);
            assert(recvfrom(fds[i],&byte,1,0,(void *)&source,&source_size)==1 && byte=='m');
            struct md_network_packet_info info;
            assert(!md_network_endpoint_source_info(objects[i],&source,&source_size,&info));
            assert(info.interface==index && md_ip_equal(info.destination,group.ip) && info.hops_set && info.hops==1);
        }
        struct pollfd quiet[]={{.fd=fds[2],.events=POLLIN},{.fd=fds[3],.events=POLLIN},{.fd=fds[0],.events=POLLIN}};
        assert(!poll(quiet,round ? 3 : 2,30));
        if (packet_mode) {
            pthread_mutex_lock(&n->fabric->lock);
            for (unsigned k=0;k<2;++k) {
                struct md_filter_counter counter=rules[k].expressions[1].counter;
                assert(counter.packets==round+1);
                assert(counter.bytes==(round+1)*(family==AF_INET ? 29U : 49U));
            }
            pthread_mutex_unlock(&n->fabric->lock);
        }
        if (!round) {
            if (family==AF_INET) {
                struct ip_mreqn request={.imr_multiaddr.s_addr=group.ip.v4,.imr_ifindex=(int)index};
                endpoint_option(objects[0],fds[0],IPPROTO_IP,IP_DROP_MEMBERSHIP,&request,sizeof(request));
            } else {
                struct ipv6_mreq request={.ipv6mr_multiaddr=group.ip.v6,.ipv6mr_interface=index};
                endpoint_option(objects[0],fds[0],IPPROTO_IPV6,IPV6_DROP_MEMBERSHIP,&request,sizeof(request));
            }
        }
    }
    endpoint_option(objects[4],fds[4],family==AF_INET ? IPPROTO_IP : IPPROTO_IPV6,
        family==AF_INET ? IP_MULTICAST_LOOP : IPV6_MULTICAST_LOOP,&zero,sizeof(zero));
    assert(write(fds[4],"n",1)==1);
    struct pollfd quiet={.fd=fds[1],.events=POLLIN};
    assert(!poll(&quiet,1,50));
    if (packet_mode) {
        pthread_mutex_lock(&n->fabric->lock);
        assert(rules[0].expressions[1].counter.packets==3 && rules[1].expressions[1].counter.packets==2);
        n->filter=NULL;
        pthread_mutex_unlock(&n->fabric->lock);
    }
    for (unsigned i=0;i<5;++i) { close(fds[i]); md_fd_object_release(objects[i]); }
    md_identity_release(&identity); md_network_namespace_release(other); md_network_namespace_release(n); md_network_namespace_release(root);
    printf("PASS IPv%u UDP multicast: reuse, fanout, leave, loop policy, source metadata and namespace isolation\n",family==AF_INET ? 4 : 6);
}

static void multicast_retirement(int family) {
    struct md_network_namespace *n=md_network_namespace_new(NULL,MD_NETWORK_ROUTED);
    struct md_identity root=md_identity_new(0,0);
    struct md_fd_object *socket; int fd;
    assert(!md_network_endpoint_open(n,0,family,SOCK_DGRAM,0,&socket,&fd));
    unsigned first,second;
    assert(!md_network_interface_add(n,MD_LINK_BRIDGE,"first",&first));
    assert(!md_network_interface_add(n,MD_LINK_BRIDGE,"second",&second));
    unsigned level=family==AF_INET ? IPPROTO_IP : IPPROTO_IPV6;
    struct group_req req={.gr_interface=first};
    struct md_inet_address address={.ip=md_ip_v4(htonl(0xeffa00eb))};
    if (family==AF_INET6) {
        address.ip=md_ip_any(AF_INET6);
        address.ip.bytes[0]=0xff; address.ip.bytes[1]=2; address.ip.bytes[15]=42;
    }
    socklen_t size;
    assert(!md_inet_encode(&address,family,&req.gr_group,&size));
    endpoint_option(socket,fd,level,MCAST_JOIN_GROUP,&req,sizeof(req));
    req.gr_interface=second;
    endpoint_option(socket,fd,level,MCAST_JOIN_GROUP,&req,sizeof(req));
    pthread_mutex_lock(&n->fabric->lock);
    md_network_interface_retire(n,first);
    assert(md_network_multicast_subscribed(n,md_network_interface_find(n,second,NULL),address.ip));
    pthread_mutex_unlock(&n->fabric->lock);
    endpoint_option(socket,fd,level,MCAST_LEAVE_GROUP,&req,sizeof(req));
    /* No stale subscription should still be removable by a wildcard leave. */
    req.gr_interface=0; size=sizeof(req);
    assert(md_network_endpoint_sockopt(socket,fd,&root,1,level,MCAST_LEAVE_GROUP,&req,&size)==-EADDRNOTAVAIL);
    req.gr_interface=second;
    endpoint_option(socket,fd,level,MCAST_JOIN_GROUP,&req,sizeof(req));
    close(fd); md_fd_object_release(socket);
    assert(!md_network_multicast_subscribed(n,md_network_interface_find(n,second,NULL),address.ip));
    md_identity_release(&root); md_network_namespace_release(n);
}
void test_network_multicast(void) {
    multicast_retirement(AF_INET);
    multicast_retirement(AF_INET6);
    for (int packet_mode=0;packet_mode<2;++packet_mode) {
        multicast(AF_INET6,SO_REUSEADDR,packet_mode);
        multicast(AF_INET,SO_REUSEADDR,packet_mode);
        multicast(AF_INET6,SO_REUSEPORT,packet_mode);
        multicast(AF_INET,SO_REUSEPORT,packet_mode);
    }
}
static void device_binding(void) {
    struct md_network_namespace *n=test_network_published();
    struct md_identity root=md_identity_new(0,0),user=md_identity_new(1000,1000);
    unsigned first,second;
    assert(!md_network_interface_add(n,MD_LINK_BRIDGE,"device-a",&first));
    assert(!md_network_interface_add(n,MD_LINK_BRIDGE,"device-b",&second));
    struct md_network_interface *a=md_network_interface_find(n,first,NULL);
    struct md_network_interface *b=md_network_interface_find(n,second,NULL);
    a->info.flags|=IFF_UP; test_network_v4(a,htonl(0x0a010001),24);
    b->info.flags|=IFF_UP; test_network_v4(b,htonl(0x0a020001),24);
    struct md_fd_object *late; int late_fd;
    assert(!md_network_endpoint_open(n,0,AF_INET,SOCK_DGRAM,0,&late,&late_fd));
    struct sockaddr_in wildcard={.sin_family=AF_INET};
    assert(!md_network_endpoint_bind(late,late_fd,&root,(void *)&wildcard,sizeof(wildcard)));
    struct sockaddr_storage public_address; socklen_t size;
    assert(!md_network_endpoint_name(late,late_fd,0,&public_address,&size));
    assert(!md_network_endpoint_device_set(late,&root,"device-a"));
    int native_fd=socket(AF_INET,SOCK_DGRAM,0);
    assert(native_fd>=0 && !bind(native_fd,(void *)&public_address,size));
    assert(md_network_endpoint_device_set(late,&root,"")==-EADDRINUSE);
    char retained[IFNAMSIZ]; size=sizeof(retained);
    assert(!md_network_endpoint_device_get(late,retained,&size) && !strcmp(retained,"device-a"));
    close(native_fd);
    assert(!md_network_endpoint_device_set(late,&root,""));
    close(late_fd); md_fd_object_release(late);
    struct md_fd_object *one,*two; int f,s;
    assert(!md_network_endpoint_open(n,0,AF_INET,SOCK_DGRAM,0,&one,&f));
    assert(!md_network_endpoint_open(n,0,AF_INET,SOCK_DGRAM,0,&two,&s));
    char name[IFNAMSIZ]; socklen_t length=0;
    assert(!md_network_endpoint_device_get(one,name,&length) && !length);
    assert(md_network_endpoint_device_set(one,&root,"missing")==-ENODEV);
    assert(!md_network_endpoint_device_set(one,&user,"device-a"));
    assert(md_network_endpoint_device_set(one,&user,"")==-EPERM);
    assert(md_network_endpoint_device_get(one,name,&length)==-EINVAL);
    length=sizeof(name);
    assert(!md_network_endpoint_device_get(one,name,&length) && length==9 && !strcmp(name,"device-a"));
    assert(!md_network_endpoint_device_set(one,&root,""));
    assert(!md_network_endpoint_device_set(one,&root,"device-a"));
    int index=-1; size=sizeof(index);
    assert(md_network_endpoint_sockopt(two,s,&root,1,SOL_SOCKET,SO_BINDTOIFINDEX,&index,&size)==-EINVAL);
    index=INT_MAX;
    assert(!md_network_endpoint_sockopt(two,s,&user,1,SOL_SOCKET,SO_BINDTOIFINDEX,&index,&size));
    index=0;
    assert(md_network_endpoint_sockopt(two,s,&user,1,SOL_SOCKET,SO_BINDTOIFINDEX,&index,&size)==-EPERM);
    assert(!md_network_endpoint_sockopt(two,s,&root,0,SOL_SOCKET,SO_BINDTOIFINDEX,&index,&size) && index==INT_MAX);
    index=(int)second; size=sizeof(index)-1;
    assert(md_network_endpoint_sockopt(two,s,&root,1,SOL_SOCKET,SO_BINDTOIFINDEX,&index,&size)==-EINVAL);
    size=sizeof(index);
    assert(!md_network_endpoint_sockopt(two,s,&root,1,SOL_SOCKET,SO_BINDTOIFINDEX,&index,&size));
    index=0;
    assert(!md_network_endpoint_sockopt(two,s,&root,0,SOL_SOCKET,SO_BINDTOIFINDEX,&index,&size) && index==(int)second);
    assert(!getsockopt(s,SOL_SOCKET,SO_BINDTOIFINDEX,&index,&size) && !index);
    length=sizeof(name);
    assert(!md_network_endpoint_device_get(two,name,&length) && !strcmp(name,"device-b"));
    struct sockaddr_in any={.sin_family=AF_INET,.sin_port=htons(18670)};
    assert(!md_network_endpoint_bind(one,f,&root,(void *)&any,sizeof(any)));
    assert(!md_network_endpoint_bind(two,s,&root,(void *)&any,sizeof(any)));
    struct md_network_flow_path path={.destination=n->inode,
        .translated={.destination=md_ip_v4(htonl(0x0a010001)),.destination_port=any.sin_port,.input=first}};
    struct md_inet_address native; const void *selected=NULL;
    assert(!md_network_endpoint_resolve(n->fabric,&path,SOCK_DGRAM,&native,&selected));
    assert(selected==one && path.mediated);
    path.translated.input=second;
    assert(!md_network_endpoint_resolve(n->fabric,&path,SOCK_DGRAM,&native,&selected) && selected==two);
    path.translated.input=1;
    assert(md_network_endpoint_resolve(n->fabric,&path,SOCK_DGRAM,&native,&selected)==-ECONNREFUSED);
    struct sockaddr_storage destination;
    any.sin_addr.s_addr=htonl(0x0a020001);
    assert(md_network_endpoint_prepare(one,f,(void *)&any,sizeof(any),NULL,&destination,&length)==-ENETUNREACH);
    assert(!md_network_interface_move(n,first,n,"renamed"));
    length=sizeof(name);
    assert(!md_network_endpoint_device_get(one,name,&length) && !strcmp(name,"renamed"));
    assert(!md_network_interface_remove(n,first));
    assert(!md_network_interface_add(n,MD_LINK_BRIDGE,"renamed",&first));
    length=sizeof(name);
    assert(md_network_endpoint_device_get(one,name,&length)==-ENODEV);
    assert(md_network_endpoint_prepare(one,f,(void *)&any,sizeof(any),NULL,&destination,&length)==-ENODEV);
    close(f); close(s); md_fd_object_release(one); md_fd_object_release(two);
    md_identity_release(&root); md_identity_release(&user); md_network_namespace_release(n);
    puts("PASS socket device binding: shared endpoint identity, permissions, routing, ingress, rename and removal");
}

static void socket_options(unsigned family) {
    struct md_network_namespace *n=md_network_namespace_new(NULL,MD_NETWORK_ROUTED);
    struct md_identity root=md_identity_new(0,0),user=md_identity_new(1000,1000);
    struct md_fd_object *parent; int fd;
    assert(!md_network_endpoint_open(n,0,family,SOCK_STREAM,0,&parent,&fd));
    int value=-1; socklen_t size=sizeof(value);
    assert(!md_network_endpoint_sockopt(parent,fd,&user,0,SOL_SOCKET,SO_PRIORITY,&value,&size) && !value);
    value=6;
    assert(!md_network_endpoint_sockopt(parent,fd,&user,1,SOL_SOCKET,SO_PRIORITY,&value,&size));
    value=7;
    assert(md_network_endpoint_sockopt(parent,fd,&user,1,SOL_SOCKET,SO_PRIORITY,&value,&size)==-EPERM);
    assert(!md_network_endpoint_sockopt(parent,fd,&user,0,SOL_SOCKET,SO_PRIORITY,&value,&size) && value==6);
    value=-1;
    assert(md_network_endpoint_sockopt(parent,fd,&user,1,SOL_SOCKET,SO_PRIORITY,&value,&size)==-EPERM);
    assert(!md_network_endpoint_sockopt(parent,fd,&root,1,SOL_SOCKET,SO_PRIORITY,&value,&size));
    value=7; size=sizeof(value)-1;
    assert(md_network_endpoint_sockopt(parent,fd,&root,1,SOL_SOCKET,SO_PRIORITY,&value,&size)==-EINVAL);
    size=sizeof(value);
    assert(!md_network_endpoint_sockopt(parent,fd,&root,1,SOL_SOCKET,SO_PRIORITY,&value,&size));
    value=0; size=1;
    assert(!md_network_endpoint_sockopt(parent,fd,&user,0,SOL_SOCKET,SO_PRIORITY,&value,&size) && size==1 && value==7);
    size=sizeof(value);
    assert(!getsockopt(fd,SOL_SOCKET,SO_PRIORITY,&value,&size) && !value);
    int one=1;
    endpoint_option(parent,fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one));
    endpoint_option(parent,fd,SOL_SOCKET,SO_REUSEPORT,&one,sizeof(one));

    struct md_inet_address address={.ip=md_ip_loopback(family)};
    struct sockaddr_storage logical; socklen_t length;
    assert(!md_inet_encode(&address,family,&logical,&length));
    assert(!md_network_endpoint_bind(parent,fd,&root,(void *)&logical,length));
    assert(!md_network_endpoint_listen(parent,fd,1));
    assert(!md_inet_name(fd,0,&address));
    int client=socket(family,SOCK_STREAM|SOCK_CLOEXEC,0);
    assert(client>=0 && !md_inet_connect(client,&address,0));
    int accepted=accept4(fd,NULL,NULL,SOCK_CLOEXEC);
    struct md_fd_object *child;
    assert(accepted>=0 && !md_network_endpoint_accept(parent,accepted,&child));
    assert(!md_network_endpoint_sockopt(child,accepted,&user,0,SOL_SOCKET,SO_PRIORITY,&value,&size) && value==7);
    check_reuse(child,accepted,&user,SO_REUSEADDR);
    check_reuse(child,accepted,&user,SO_REUSEPORT);
    close(accepted); close(client); close(fd);
    md_fd_object_release(child); md_fd_object_release(parent);
    md_identity_release(&root); md_identity_release(&user); md_network_namespace_release(n);
    puts("PASS socket options: priority permissions, unchanged host priority and accepted priority/reuse flags");
}

static void tcp_defaults(void) {
    struct md_network_namespace *n=md_network_namespace_new(NULL,MD_NETWORK_ROUTED);
    assert(n);
    const int options[]={TCP_KEEPIDLE,TCP_KEEPINTVL,TCP_KEEPCNT};
    const uint32_t defaults[]={7200,75,9},selected[]={1800,30,4};
    uint32_t values[2]={0};
    for (unsigned i=0;i<3;++i) {
        enum md_network_parameter kind=MD_NET_TCP_KEEPIDLE+i;
        assert(!md_network_parameter_read(n,kind,0,values) && values[0]==defaults[i]);
        values[0]=0;
        assert(md_network_parameter_write(n,kind,0,values)==-EOPNOTSUPP);
        values[0]=i==2 ? 256 : UINT32_MAX;
        assert(md_network_parameter_write(n,kind,0,values)==-EINVAL);
        values[0]=i==2 ? 128 : 32768;
        assert(md_network_parameter_write(n,kind,0,values)==-EOPNOTSUPP);
        values[0]=selected[i];
        assert(!md_network_parameter_write(n,kind,0,values));
    }
    struct md_network_namespace *child=md_network_namespace_copy(n,NULL);
    assert(child);
    assert(!md_network_parameter_read(child,MD_NET_TCP_KEEPIDLE,0,values) && values[0]==7200);
    struct md_fd_object *tcp,*udp; int fd,datagram;
    assert(!md_network_endpoint_open(n,0,AF_INET,SOCK_DGRAM,0,&udp,&datagram));
    assert(md_fd_object_selectors(udp)==(1U<<MD_FD_SELECTOR_IOCTL));
    values[0]=1801;
    assert(!md_network_parameter_write(n,MD_NET_TCP_KEEPIDLE,0,values));
    values[0]=1800;
    assert(!md_network_parameter_write(n,MD_NET_TCP_KEEPIDLE,0,values));
    assert(!md_network_endpoint_open(n,0,AF_INET,SOCK_STREAM,0,&tcp,&fd));
    assert(md_fd_object_selectors(tcp)==((1U<<MD_FD_SELECTOR_IOCTL)
        |(1U<<MD_FD_SELECTOR_EPOLL_TARGET)|(1U<<MD_FD_SELECTOR_POLL)));
    for (unsigned i=0;i<3;++i) {
        int value=-1; socklen_t length=sizeof(value);
        assert(!getsockopt(fd,IPPROTO_TCP,options[i],&value,&length) && value==(int)selected[i]);
        values[0]=selected[i];
        assert(!md_network_parameter_write(n,MD_NET_TCP_KEEPIDLE+i,0,values));
        ++values[0];
        assert(md_network_parameter_write(n,MD_NET_TCP_KEEPIDLE+i,0,values)==-EBUSY);
        assert(!md_network_parameter_read(n,MD_NET_TCP_KEEPIDLE+i,0,values) && values[0]==selected[i]);
    }
    values[0]=3600;
    assert(!md_network_parameter_write(child,MD_NET_TCP_KEEPIDLE,0,values));
    close(fd); md_fd_object_release(tcp);
    assert(!md_network_parameter_write(n,MD_NET_TCP_KEEPIDLE,0,values));
    close(datagram); md_fd_object_release(udp);
    md_network_namespace_release(child); md_network_namespace_release(n);
    puts("PASS TCP namespace defaults: native options, independent namespaces, atomic admission and close");
}

static void unspecified_destination(unsigned family,int type) {
    struct md_network_namespace *spaces[2]={md_network_namespace_new(NULL,MD_NETWORK_ROUTED)};
    spaces[1]=md_network_namespace_copy(spaces[0],NULL);
    struct md_identity identity=md_identity_new(0,0);
    struct md_fd_object *servers[2]; int fds[2];
    struct md_inet_address target={.ip=md_ip_any(family)};
    struct sockaddr_storage wire,native; socklen_t length,size;
    for (unsigned i=0;i<2;++i) {
        assert(spaces[i]);
        struct md_network_interface *loop=md_network_interface_find(spaces[i],0,"lo");
        loop->info.flags|=IFF_UP; md_network_interface_up(loop);
        assert(!md_network_endpoint_open(spaces[i],0,family,type,0,&servers[i],&fds[i]));
        assert(!md_inet_encode(&target,family,&wire,&length));
        assert(!md_network_endpoint_bind(servers[i],fds[i],&identity,(void *)&wire,length));
        if (type==SOCK_STREAM) assert(!md_network_endpoint_listen(servers[i],fds[i],1));
        assert(!md_network_endpoint_name(servers[i],fds[i],0,&wire,&length));
        assert(!md_inet_decode((void *)&wire,length,&target));
    }
    for (unsigned i=0;i<2;++i) {
        struct md_fd_object *client; int fd;
        assert(!md_network_endpoint_open(spaces[i],0,family,type,0,&client,&fd));
        assert(!md_inet_encode(&target,family,&wire,&length));
        int error=md_network_endpoint_prepare(client,fd,(void *)&wire,length,NULL,&native,&size);
        if (error) fprintf(stderr,"unspecified destination family=%u type=%d namespace=%u: %d\n",family,type,i,error);
        assert(!error);
        assert(!connect(fd,(void *)&native,size));
        assert(!md_network_endpoint_connected(client,fd,(void *)&wire,length));
        assert(!md_network_endpoint_name(client,fd,1,&native,&size));
        struct md_inet_address actual;
        assert(!md_inet_decode((void *)&native,size,&actual) && md_ip_is_loopback(actual.ip));
        assert(write(fd,"x",1)==1);
        struct pollfd ready[2]={{.fd=fds[0],.events=POLLIN},{.fd=fds[1],.events=POLLIN}};
        /* EVENT_WAIT: only this namespace's listener must receive the request. */
        assert(poll(ready,2,2000)==1 && ready[i].revents==POLLIN && !ready[1-i].revents);
        int peer=type==SOCK_STREAM ? accept4(fds[i],NULL,NULL,SOCK_CLOEXEC) : fds[i];
        char byte;
        assert(peer>=0 && read(peer,&byte,1)==1 && byte=='x');
        if (type==SOCK_STREAM) close(peer);
        close(fd); md_fd_object_release(client);
    }
    for (unsigned i=0;i<2;++i) { close(fds[i]); md_fd_object_release(servers[i]); }
    md_identity_release(&identity);
    md_network_namespace_release(spaces[1]); md_network_namespace_release(spaces[0]);
    printf("PASS unspecified IPv%u destination: type=%d, namespace isolation and peer identity\n",family==AF_INET ? 4 : 6,type);
}

void test_network_endpoint(void) {
    for (unsigned v6=0;v6<2;++v6) {
        unsigned family=v6 ? AF_INET6 : AF_INET;
        for (int implicit=0;implicit<2;++implicit) {
            private_routed_port(family,SOCK_STREAM,implicit);
            published_automatic_port(family,SOCK_STREAM,implicit);
        }
        private_routed_port(family,SOCK_DGRAM,0);
        published_automatic_port(family,SOCK_DGRAM,0);
    }
    unspecified_destination(AF_INET,SOCK_STREAM); unspecified_destination(AF_INET6,SOCK_STREAM);
    unspecified_destination(AF_INET,SOCK_DGRAM); unspecified_destination(AF_INET6,SOCK_DGRAM);
    forwarded_connect(AF_INET);
    forwarded_connect(AF_INET6);
    multicast(AF_INET,0,0);
    multicast(AF_INET6,0,0);
    tcp_defaults();
    tcp_reuse(AF_INET); tcp_reuse(AF_INET6);
    datagram_handoff(AF_INET); datagram_handoff(AF_INET6);
    datagram_marks(AF_INET); datagram_marks(AF_INET6);
    for (int wildcard=0;wildcard<2;++wildcard) for (int fixed=0;fixed<2;++fixed) {
        published_datagram_disconnect(AF_INET,wildcard,fixed);
        published_datagram_disconnect(AF_INET6,wildcard,fixed);
    }
    int delivered=1;
    for (unsigned family=0;family<2;++family) {
        delivered&=published_datagram_handoff(family ? AF_INET6 : AF_INET,1);
        delivered&=published_datagram_handoff(family ? AF_INET6 : AF_INET,0);
    }
    assert(delivered);
    puts("PASS IPv4/IPv6 published UDP handoff: queued first reply after close and connected owner across conntrack deletion");
    for (unsigned bound=0;bound<2;++bound) {
        datagram_namespace_retirement(AF_INET,bound); datagram_namespace_retirement(AF_INET6,bound);
    }
    datagram_idle();
    published_datagram_options(AF_INET); published_datagram_options(AF_INET6);
    published_datagram_reuse(AF_INET); published_datagram_reuse(AF_INET6);
    device_binding();
    socket_options(AF_INET);
    socket_options(AF_INET6);
    struct md_network_namespace *root=md_network_namespace_new(NULL,MD_NETWORK_ROUTED);
    struct md_network_namespace *a=md_network_namespace_copy(root,NULL), *b=md_network_namespace_copy(root,NULL);
    struct md_network_namespace *offline=md_network_namespace_new(NULL,MD_NETWORK_PRIVATE);
    assert(root && a && b && offline);
    struct md_identity identity=md_identity_new(0,0),user=md_identity_new(1000,1000);
    struct md_fd_object *first=NULL,*second=NULL,*conflict=NULL;
    int f=-1,s=-1,c=-1;
    assert(md_network_endpoint_open(offline,0,AF_INET,SOCK_STREAM,0,&first,&f)==-EOPNOTSUPP);
    assert(!md_network_endpoint_open(a,0,AF_INET6,SOCK_STREAM,0,&first,&f));
    close(f); md_fd_object_release(first);
    assert(!md_network_endpoint_open(a,1000,AF_INET,SOCK_STREAM,0,&first,&f));
    assert(!md_network_endpoint_open(b,0,AF_INET,SOCK_STREAM,0,&second,&s));
    assert(!md_network_endpoint_open(a,0,AF_INET,SOCK_STREAM,0,&conflict,&c));
    struct sockaddr_in local={.sin_family=AF_INET,.sin_port=htons(80)};
    assert(md_network_endpoint_bind(first,f,&user,(void *)&local,sizeof(local))==-EACCES);
    assert(!md_network_endpoint_bind(first,f,&identity,(void *)&local,sizeof(local)));
    assert(!md_network_endpoint_bind(second,s,&identity,(void *)&local,sizeof(local)));
    assert(md_network_endpoint_bind(conflict,c,&identity,(void *)&local,sizeof(local))==-EADDRINUSE);
    struct sockaddr_in real_a,real_b; socklen_t length=sizeof(real_a);
    assert(!getsockname(f,(void *)&real_a,&length)); length=sizeof(real_b);
    assert(!getsockname(s,(void *)&real_b,&length) && real_a.sin_port!=real_b.sin_port);
    assert(!md_network_endpoint_listen(first,f,1));
    assert(!md_network_endpoint_listen(second,s,1));
    struct md_network_endpoint_table snapshot;
    assert(!md_network_endpoint_snapshot(a,AF_INET,IPPROTO_TCP,&snapshot));
    struct md_network_endpoint_info *entries=snapshot.items;
    struct stat st,other;
    assert(!fstat(f,&st) && !fstat(s,&other));
    assert(snapshot.count==1 && snapshot.native_count==1 && entries[0].inode==st.st_ino && entries[0].uid==1000
        && entries[0].local.port==htons(80) && entries[0].state==TCP_LISTEN);
    free(entries);
    struct md_control_file table=md_network_proc_new(a,MD_PROC_NET_TCP);
    assert(table.ops);
    struct md_control_actor actor={.identity=&identity};
    char text[4096]={0};
    long bytes=table.ops->read(table.context,&actor,text,sizeof(text)-1,0);
    assert(bytes>0 && strstr(text,"00000000:0050"));
    assert(table_has_inode(text,st.st_ino));
    assert(!table_has_inode(text,other.st_ino));
    assert(strstr(text," 0A "));
    assert(table.ops->read(table.context,&actor,text,sizeof(text),bytes)==0);
    assert(table.ops->access(table.context,&identity,W_OK)==-EACCES);
    void *reopened=table.ops->open(table.context,&(struct md_control_opener){.identity=&identity},O_RDONLY);
    assert(reopened && reopened!=table.context);
    table.ops->release(reopened); md_control_file_release(table);
    table=md_network_proc_new(a,MD_PROC_NET_TCP6);
    assert(table.ops);
    bytes=table.ops->read(table.context,&actor,text,sizeof(text)-1,0);
    assert(bytes>0); text[bytes]=0;
    assert(strchr(text,'\n')==text+bytes-1);
    md_control_file_release(table);
    table=md_network_proc_new(offline,MD_PROC_NET_TCP6);
    assert(table.ops);
    bytes=table.ops->read(table.context,&actor,text,sizeof(text)-1,0);
    assert(bytes>0); text[bytes]=0;
    assert(strchr(text,'\n')==text+bytes-1);
    md_control_file_release(table);
    struct sockaddr_storage logical;
    assert(!md_network_endpoint_name(first,f,0,&logical,&length));
    assert(((struct sockaddr_in *)&logical)->sin_port==htons(80));
    struct sockaddr_in internet=real_b;
    internet.sin_addr.s_addr=htonl(0xcb007109);
    memcpy(&logical,&internet,sizeof(internet)); length=sizeof(internet);
    assert(!md_network_endpoint_source(first,&logical,&length));
    assert(!memcmp(&logical,&internet,sizeof(internet)));
    struct sockaddr_in remote={.sin_family=AF_INET,.sin_port=htons(443),.sin_addr.s_addr=htonl(0x01010101)};
    assert(md_network_endpoint_prepare(first,f,(void *)&remote,sizeof(remote),NULL,&logical,&length)==-ENETUNREACH);
    unsigned bridge,inside,outside;
    assert(!md_network_interface_add(root,MD_LINK_BRIDGE,"forward-bridge",&bridge));
    assert(!md_network_interface_add(root,MD_LINK_VETH,"forward-out",&outside));
    assert(!md_network_interface_add(a,MD_LINK_VETH,"forward-in",&inside));
    struct md_network_interface *in=md_network_interface_find(a,inside,NULL);
    struct md_network_interface *out=md_network_interface_find(root,outside,NULL);
    in->info.flags|=IFF_UP; out->info.flags|=IFF_UP;
    test_network_v4(in,htonl(0x0a580002),16);
    in->peer=outside; out->peer=inside; out->master=bridge;
    md_network_interface_find(root,bridge,NULL)->info.flags|=IFF_UP;
    a->routes[a->route_count++]=(struct md_network_route_entry){.destination=md_ip_any(AF_INET),
        .gateway=md_ip_any(AF_INET),.interface=inside};
    assert(!md_network_endpoint_prepare(first,f,(void *)&remote,sizeof(remote),NULL,&logical,&length));
    uint32_t filter[2]={1};
    uint64_t scope;
    assert(!md_network_parameter_scope(root,MD_NET_RP_FILTER,"forward-bridge",&scope));
    assert(!md_network_parameter_write(root,MD_NET_RP_FILTER,scope,filter));
    assert(md_network_endpoint_prepare(first,f,(void *)&remote,sizeof(remote),NULL,&logical,&length)==-ENETUNREACH);
    filter[0]=2;
    assert(!md_network_parameter_write(root,MD_NET_RP_FILTER,scope,filter));
    assert(!md_network_endpoint_prepare(first,f,(void *)&remote,sizeof(remote),NULL,&logical,&length));
    struct md_network_interface *gateway=md_network_interface_find(root,bridge,NULL);
    test_network_v4(gateway,htonl(0x0a580001),16);
    filter[0]=1;
    assert(!md_network_parameter_write(root,MD_NET_RP_FILTER,scope,filter));
    assert(!md_network_endpoint_prepare(first,f,(void *)&remote,sizeof(remote),NULL,&logical,&length));
    assert(md_network_ingress(root,gateway,md_ip_v4(htonl(INADDR_LOOPBACK)),md_ip_v4(remote.sin_addr.s_addr),0)==-ENETUNREACH);
    filter[0]=2;
    assert(!md_network_parameter_write(root,MD_NET_RP_FILTER,scope,filter));
    uint32_t localnet[2]={1};
    assert(!md_network_parameter_write(root,MD_NET_ROUTE_LOCALNET,scope,localnet));
    assert(!md_network_ingress(root,gateway,md_ip_v4(htonl(INADDR_LOOPBACK)),md_ip_v4(remote.sin_addr.s_addr),0));
    uint32_t forward[2]={0};
    assert(!md_network_parameter_write(root,MD_NET_IPV4_FORWARD,0,forward));
    assert(md_network_endpoint_prepare(first,f,(void *)&remote,sizeof(remote),NULL,&logical,&length)==-ENETUNREACH);
    struct md_fd_object *host=NULL; int hostfd=-1;
    assert(!md_network_endpoint_open(root,0,AF_INET,SOCK_STREAM,0,&host,&hostfd));
    assert(!md_network_endpoint_prepare(host,hostfd,(void *)&remote,sizeof(remote),NULL,&logical,&length));
    close(hostfd); md_fd_object_release(host);
    forward[0]=1;
    assert(!md_network_parameter_write(root,MD_NET_IPV4_FORWARD,0,forward));
    assert(!md_network_endpoint_prepare(first,f,(void *)&remote,sizeof(remote),NULL,&logical,&length));
    /* Retaining provenance does not retain the application's OFD. */
    close(f); close(s); close(c);
    assert(fcntl(f,F_GETFD)==-1 && errno==EBADF);
    md_fd_object_release(first); md_fd_object_release(second); md_fd_object_release(conflict);
    assert(!root->fabric->endpoints);
    md_network_namespace_release(a);
    a=md_network_namespace_copy(root,NULL);
    assert(a);
    uint32_t ports[2]={49100,49101};
    assert(!md_network_parameter_write(a,MD_NET_LOCAL_PORTS,0,ports));
    assert(!md_network_endpoint_open(a,0,AF_INET,SOCK_STREAM,0,&first,&f));
    assert(!md_network_endpoint_open(a,0,AF_INET,SOCK_STREAM,0,&second,&s));
    assert(!md_network_endpoint_open(a,0,AF_INET,SOCK_STREAM,0,&conflict,&c));
    local.sin_port=0;
    assert(!md_network_endpoint_bind(first,f,&identity,(void *)&local,sizeof(local)));
    assert(!md_network_endpoint_bind(second,s,&identity,(void *)&local,sizeof(local)));
    assert(md_network_endpoint_bind(conflict,c,&identity,(void *)&local,sizeof(local))==-EADDRINUSE);
    assert(!md_network_endpoint_name(first,f,0,&logical,&length));
    unsigned first_port=ntohs(((struct sockaddr_in *)&logical)->sin_port);
    assert(first_port==ports[0]+a->inode%2);
    assert(!md_network_endpoint_name(second,s,0,&logical,&length));
    assert(ntohs(((struct sockaddr_in *)&logical)->sin_port)==ports[0]+ports[1]-first_port);
    close(f); md_fd_object_release(first);
    assert(!md_network_endpoint_bind(conflict,c,&identity,(void *)&local,sizeof(local)));
    assert(!md_network_endpoint_name(conflict,c,0,&logical,&length));
    assert(ntohs(((struct sockaddr_in *)&logical)->sin_port)==first_port);
    close(s); close(c); md_fd_object_release(second); md_fd_object_release(conflict);
    md_network_namespace_release(a); md_network_namespace_release(b);
    md_network_namespace_release(root); md_network_namespace_release(offline);
    md_identity_release(&identity); md_identity_release(&user);
    puts("PASS network endpoints: namespace port reuse, conflicts, credentials, offline routing and OFD custody");
}
