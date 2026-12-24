#define _GNU_SOURCE
#include "socket_abi.h"
#include "iovec_abi.h"
#include "network_packet.h"
#include "network_error.h"
#include "socket_calls.h"
#include "guest_execution.h"
#include "adapter_buffer.h"
#include "fs_buffer.h"
#include "raw.h"
#include <errno.h>
#include <limits.h>
#include <linux/netlink.h>
#include <netinet/in.h>
#include <sys/time.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/uio.h>

static long receive_state(void) {
    long memory=md_adapter_buffer_take();
    if (memory<0) return memory;
    long result=md_guest_buffer_control(MD_BUFFER_NETWORK_CALL,0,0);
    long released=md_adapter_buffer_release(); return result<0 ? result : released ? released : result;
}
static long receive_credentials(struct md_network_packet *packet) {
    long memory=md_adapter_buffer_take();
    if (memory<0) return memory;
    memcpy((void *)memory,packet,sizeof(*packet));
    long result=md_guest_buffer_control(MD_BUFFER_NETWORK_CREDENTIALS,0,0);
    if (!result) memcpy(packet,(void *)memory,sizeof(*packet));
    long released=md_adapter_buffer_release();
    return result ? result : released;
}
static long address(const struct md_msghdr *m,void *length,int header,const struct md_network_packet *packet,int options) {
    struct sockaddr_nl source={.nl_family=AF_NETLINK,.nl_pid=packet->port,
        .nl_groups=packet->group ? 1U<<(packet->group-1) : 0};
    struct sockaddr_in6 ipv6={.sin6_family=AF_INET6};
    struct sockaddr_in ipv4={.sin_family=AF_INET};
    memcpy(&ipv4.sin_addr,packet->ip.source,4);
    memcpy(&ipv6.sin6_addr,packet->ip.source,16);
    if (IN6_IS_ADDR_LINKLOCAL(&ipv6.sin6_addr)) ipv6.sin6_scope_id=packet->ip.interface;
    const void *value=options&MD_NETWORK_PACKET_IPV4 ? (const void *)&ipv4 : options&MD_NETWORK_PACKET_IPV6 ? (const void *)&ipv6
        : options&MD_NETWORK_PACKET_ETHERNET ? (const void *)&packet->ethernet : (const void *)&source;
    socklen_t size=options&MD_NETWORK_PACKET_IPV4 ? sizeof(ipv4) : options&MD_NETWORK_PACKET_IPV6 ? sizeof(ipv6)
        : options&MD_NETWORK_PACKET_ETHERNET ? sizeof(packet->ethernet) : sizeof(source);
    return header ? md_socket_address_result(m->msg_name,m->msg_namelen,length,value,size)
        : md_socket_address_output(m->msg_name,length,value,size);
}
static long control_item(struct md_msghdr *message,size_t *used,int level,int type,const void *data,size_t length) {
    union { struct md_cmsghdr alignment; unsigned char bytes[MD_CMSG_SPACE(sizeof(struct md_error_message))]; } packet={0};
    if (length>sizeof(struct md_error_message)) return -EOVERFLOW;
    struct md_cmsghdr *h=&packet.alignment;
    size_t capacity=message->msg_control ? message->msg_controllen-*used : 0;
    size_t size=MD_CMSG_LEN(length),space=MD_CMSG_SPACE(length);
    if (capacity<size) message->msg_flags|=MSG_CTRUNC;
    if (capacity<sizeof(*h)) return 0;
    h->cmsg_level=level; h->cmsg_type=type;
    h->cmsg_len=capacity<size ? capacity : size;
    memcpy(MD_CMSG_DATA(h),data,length);
    long error=md_write_memory((char *)message->msg_control+*used,packet.bytes,h->cmsg_len);
    *used+=capacity<space ? capacity : space;
    return error;
}
static long message_result(void *address,const struct md_msghdr *message) {
    long error=md_write_memory((char *)address+offsetof(struct md_msghdr,msg_controllen),
        &message->msg_controllen,sizeof(message->msg_controllen));
    if (!error) error=md_write_memory((char *)address+offsetof(struct md_msghdr,msg_flags),
        &message->msg_flags,sizeof(message->msg_flags));
    return error;
}

/* Error records belong to the open description, not to the carrier's data
 * queue. Never issue a native receive that could consume an unrelated packet. */
static long receive_error(long nr,const unsigned long *a,struct md_msghdr *m,const struct iovec *iov) {
    long memory=md_adapter_buffer_take();
    if (memory<0) return memory;
    long result=md_guest_buffer_control(MD_BUFFER_NETWORK_CALL,0,0);
    const struct md_network_request *request=(void *)memory;
    struct md_error_record record;
    size_t copied=0;
    if (result>=0 && ((size_t)result<sizeof(record) || (size_t)result>sizeof(request->data))) result=-EPROTO;
    if (result>=0) {
        memcpy(&record,request->data,sizeof(record));
        size_t available=(size_t)result-sizeof(record);
        if (available>record.size) result=-EPROTO;
        for (size_t i=0;result>=0 && i<m->msg_iovlen && copied<available;++i) {
            size_t size=iov[i].iov_len;
            if (size>available-copied) size=available-copied;
            if (size) result=md_write_memory(iov[i].iov_base,request->data+sizeof(record)+copied,size);
            copied+=size;
        }
    }
    long released=md_adapter_buffer_release();
    if (result<0 || released) return result<0 ? result : released;
    int v6=record.destination.v6.sin6_family==AF_INET6;
    socklen_t length=v6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
    if (m->msg_name) {
        long error=nr==SYS_recvmsg ? md_socket_address_result(m->msg_name,m->msg_namelen,
            (char *)a[1]+offsetof(struct md_msghdr,msg_namelen),&record.destination,length)
            : md_socket_address_output(m->msg_name,(void *)a[5],&record.destination,length);
        if (error) return error;
    }
    if (nr==SYS_recvmsg) {
        m->msg_flags=MSG_ERRQUEUE | (copied<record.size ? MSG_TRUNC : 0);
        size_t used=0;
        long error=control_item(m,&used,v6 ? IPPROTO_IPV6 : IPPROTO_IP,v6 ? IPV6_RECVERR : IP_RECVERR,
            &record.message,offsetof(struct md_error_message,offender)+length);
        if (error) return error;
        m->msg_controllen=used;
        error=message_result((void *)a[1],m);
        if (error) return error;
    }
    return (long)copied;
}
long md_network_packet_receive(long nr,const unsigned long *a,enum md_packet_prefix prefix) {
    if (nr==SYS_recvmmsg) return -EOPNOTSUPP;
    struct md_msghdr original={0};
    struct iovec scalar={(void *)a[1],a[2]},local[9];
    long error=0;
    int flags=0;
    if (nr==SYS_recvmsg) {
        error=md_read_memory(&original,(void *)a[1],sizeof(original)); flags=(int)a[2];
        if (!error && md_socket_invalid_name(&original)) return -EINVAL;
    } else if (nr==SYS_readv) {
        int count=md_iov_syscall_count(a[2]);
        if (count<=0) return count;
        original.msg_iov=(void *)a[1]; original.msg_iovlen=(unsigned)count;
    } else {
        original.msg_iov=&scalar; original.msg_iovlen=1;
        if (nr==SYS_recvfrom) {
            flags=(int)a[3]; original.msg_name=(void *)a[4];
        }
    }
    if (error) return error;
    if (original.msg_iovlen>MD_UIO_MAXIOV) return -EMSGSIZE;
    size_t bytes=(original.msg_iovlen+1)*sizeof(struct iovec);
    struct iovec *vectors=local;
    if (bytes>sizeof(local)) {
        long memory=RAW6(mmap,0,bytes,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
        if (memory<0) return memory;
        vectors=(void *)memory;
    }
    struct md_network_packet packet={0};
    vectors[0]=(struct iovec){&packet,prefix};
    if (nr==SYS_recvmsg || nr==SYS_readv)
        error=md_read_memory(vectors+1,original.msg_iov,original.msg_iovlen*sizeof(struct iovec));
    else vectors[1]=scalar;
    ssize_t total=error ? error : md_iov_size(vectors+1,(unsigned)original.msg_iovlen);
    if (total<0) error=total;
    if (flags&MSG_ERRQUEUE) {
        long result=error ? error : prefix==MD_PACKET_FULL ? receive_error(nr,a,&original,vectors+1) : -EAGAIN;
        if (vectors!=local) RAW2(munmap,vectors,bytes);
        return result;
    }
    /* read/readv return before consulting an empty buffer's socket. recv*
     * still consumes a datagram (or reports its size with MSG_TRUNC). */
    if (!error && !total && (nr==SYS_read || nr==SYS_readv)) {
        if (vectors!=local) RAW2(munmap,vectors,bytes);
        return 0;
    }
    void *head=NULL;
    struct iovec first={0};
    size_t head_size=0,count=original.msg_iovlen+1;
    if (!error && original.msg_iovlen==MD_UIO_MAXIOV) {
        /* Keep the native 1024-vector ABI. Only its first fragment needs a
         * bounded staging area when the private prefix exhausts that limit. */
        first=vectors[1];
        /* Multicast forwards the original control datagram, which may be
         * larger than the individual reply packets on the same socket. */
        head_size=prefix+(first.iov_len<MD_NETWORK_CONTROL_MAX ? first.iov_len : MD_NETWORK_CONTROL_MAX);
        long memory=RAW6(mmap,0,head_size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
        if (memory<0) error=memory;
        else {
            head=(void *)memory; vectors[0]=(struct iovec){head,head_size};
            memmove(vectors+1,vectors+2,(MD_UIO_MAXIOV-1)*sizeof(*vectors)); --count;
        }
    }
    long options=error ? error : receive_state();
    struct md_msghdr native={.msg_iov=vectors,.msg_iovlen=count};
    /* The native result retains post-BPF length for PACKET_AUXDATA even when
     * the application buffer truncates it. Its requested return mode is below. */
    long result=options<0 ? options : flags&MSG_DONTWAIT
        ? RAW3(recvmsg,a[0],&native,flags|MSG_TRUNC)
        : md_guest_native_call(SYS_recvmsg,(unsigned long[6]){a[0],(uintptr_t)&native,flags|MSG_TRUNC});
    if (head) {
        if (result>=prefix) {
            memcpy(&packet,head,prefix);
            size_t copied=(size_t)result<head_size ? (size_t)result : head_size;
            error=md_write_memory(first.iov_base,(char *)head+prefix,copied-prefix);
        }
        RAW2(munmap,head,head_size);
    }
    if (vectors!=local) RAW2(munmap,vectors,bytes);
    if (error) return error;
    if (result<0) return result;
    if (result<prefix || packet.group>32) return -EPROTO;
    result-=prefix;
    if (original.msg_name) {
        void *length=nr==SYS_recvmsg ? (char *)a[1]+offsetof(struct md_msghdr,msg_namelen) : (void *)a[5];
        error=address(&original,length,nr==SYS_recvmsg,&packet,(int)options);
    }
    if (!error && nr==SYS_recvmsg) {
        original.msg_flags=native.msg_flags;
        size_t used=0;
        if (options&MD_NETWORK_PACKET_TIMESTAMPNS)
            error=control_item(&original,&used,SOL_SOCKET,SO_TIMESTAMPNS,&packet.arrival,sizeof(packet.arrival));
        else if (options&MD_NETWORK_PACKET_TIMESTAMP) {
            struct timeval timestamp={.tv_sec=packet.arrival.tv_sec,.tv_usec=packet.arrival.tv_nsec/1000};
            error=control_item(&original,&used,SOL_SOCKET,SO_TIMESTAMP,&timestamp,sizeof(timestamp));
        }
        if (!error && (options&MD_NETWORK_PACKET_AUXDATA)) {
            packet.auxiliary.tp_snaplen=(uint32_t)result;
            error=control_item(&original,&used,SOL_PACKET,PACKET_AUXDATA,&packet.auxiliary,sizeof(packet.auxiliary));
        }
        if (!error && (options&MD_NETWORK_PACKET_IPV4_INFO)) {
            struct in_pktinfo info={.ipi_ifindex=(int)packet.ip.interface};
            memcpy(&info.ipi_addr,packet.ip.destination,4);
            info.ipi_spec_dst.s_addr=packet.ip.local4;
            error=control_item(&original,&used,IPPROTO_IP,IP_PKTINFO,&info,sizeof(info));
        }
        if (!error && (options&MD_NETWORK_PACKET_IPV4_TTL))
            error=control_item(&original,&used,IPPROTO_IP,IP_TTL,&packet.ip.hops,sizeof(packet.ip.hops));
        if (!error && (options&MD_NETWORK_PACKET_IPV6_INFO)) {
            struct in6_pktinfo info={.ipi6_ifindex=packet.ip.interface};
            memcpy(&info.ipi6_addr,packet.ip.destination,16);
            error=control_item(&original,&used,IPPROTO_IPV6,IPV6_PKTINFO,&info,sizeof(info));
        }
        if (!error && (options&MD_NETWORK_PACKET_IPV6_HOPS))
            error=control_item(&original,&used,IPPROTO_IPV6,IPV6_HOPLIMIT,&packet.ip.hops,sizeof(packet.ip.hops));
        if (!error && (options&MD_NETWORK_PACKET_INFO)) {
            struct nl_pktinfo info={.group=packet.group};
            error=control_item(&original,&used,SOL_NETLINK,NETLINK_PKTINFO,&info,sizeof(info));
        }
        if (!error && (options&MD_NETWORK_PACKET_CREDENTIALS)) {
            /* Events always come from the guest kernel. Other senders need
             * namespace translation only if the caller can see their IDs. */
            if (prefix==MD_PACKET_FULL && original.msg_control && original.msg_controllen-used>MD_CMSG_LEN(0))
                error=receive_credentials(&packet);
            if (!error) {
                const struct ucred sender={packet.pid,packet.uid,packet.gid};
                error=control_item(&original,&used,SOL_SOCKET,SCM_CREDENTIALS,&sender,sizeof(sender));
            }
        }
        original.msg_controllen=used;
        if (!error) error=message_result((void *)a[1],&original);
    }
    if (!(flags&MSG_TRUNC) && result>total) result=total;
    return error ? error : result;
}
