#define _GNU_SOURCE
#include "socket_abi.h"
#include "network_calls.h"
#include "network_endpoint.h"
#include "network_packet.h"
#include "network_ioctl.h"
#include "adapter_buffer.h"
#include "fs_buffer.h"
#include "fd_filter.h"
#include "interception.h"
#include "socket_ancillary.h"
#include "socket_calls.h"
#include "socket_payload.h"
#include "task_receive.h"
#include "raw.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <linux/netfilter/ipset/ip_set.h>
#include "classic_filter.h"
#include <linux/sockios.h>
#include <linux/if.h>
#include <stddef.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/uio.h>

_Static_assert(sizeof(((struct md_network_send *)0)->value)==sizeof(struct sockaddr_storage),"socket address transport");

long md_network_open(const unsigned long *a) {
    long memory=md_adapter_buffer_take(); if (memory<0) return memory;
    struct md_fs_buffer_frame *frame=(void *)memory;
    long result=md_guest_buffer_control(MD_BUFFER_NETWORK_OPEN,0,0);
    if (!result) result=md_adapter_receive_fd(frame,a[1]&SOCK_CLOEXEC,MD_FS_BUFFER_RIGHTS_BEGIN);
    unsigned selectors=result>=0 ? frame->reply.result.selectors : 0;
    long released=md_adapter_buffer_release();
    if (result>=0) {
        long armed=released ? released : md_fd_filter_arm_mask(selectors,(int)result);
        if (armed<0) { RAW1(close,result); return armed; }
    }
    return result;
}
static long copy_output(void *target,void *length_address,const void *data,unsigned bytes,unsigned reported) {
    long error=bytes ? md_write_memory(target,data,bytes) : 0;
    return error ? error : md_write_memory(length_address,&reported,sizeof(reported));
}
static unsigned device_name_size(unsigned size) {
    return size<IFNAMSIZ ? size : IFNAMSIZ-1;
}
static int queue_option(unsigned long level,unsigned long option) {
    if (level!=SOL_SOCKET) return 0;
    switch (option) {
    case SO_SNDTIMEO: case SO_RCVTIMEO: case SO_SNDBUF: case SO_RCVBUF:
    case SO_SNDBUFFORCE: case SO_RCVBUFFORCE:
    /* Netlink port IDs remain exclusive; this generic socket flag only
     * needs the kernel-owned value, shared by dup and fork. */
    case SO_REUSEADDR:
        return 1;
    default: return 0;
    }
}
static long data_message(long nr,const unsigned long *a,const struct md_msghdr *supplied,size_t *requested) {
    int sending=nr==SYS_sendto || nr==SYS_sendmsg;
    int header=nr==SYS_sendmsg || nr==SYS_recvmsg;
    struct iovec vector={(void *)a[1],a[2]};
    struct md_msghdr message={.msg_iov=&vector,.msg_iovlen=1,.msg_name=(void *)a[4]};
    struct md_socket_vectors vectors;
    long result=0;
    if (header) {
        if (supplied) message=*supplied;
        else result=md_read_memory(&message,(void *)a[1],sizeof(message));
        if (result) return result;
        if (md_socket_invalid_name(&message)) return -EINVAL;
        if (!supplied && message.msg_controllen>MD_IPC_IO_CONTROL) return -EMSGSIZE;
        result=md_socket_vectors_open(&vectors,&message);
        if (result) return result;
    } else if (sending && a[4]) message.msg_namelen=a[5];
    socklen_t name_capacity=message.msg_namelen;
    if (!sending && message.msg_name) message.msg_namelen=sizeof(struct sockaddr_storage);
    long address=md_adapter_buffer_take();
    if (address>=0) {
        struct md_task_receive_frame *frame=(void *)address;
        frame->input=(struct md_task_receive){.socket=(int)a[0]};
        frame->io.batch_count=0;
        result=md_socket_capture_inputs(md_guest_buffer_control(MD_BUFFER_NETWORK_DATA,0,0),
            &frame->capture,&frame->input.socket,1);
        if (result==MD_IPC_TASK_IO) result=md_socket_payload_prepare(&frame->io,&message,sending,requested);
        if (!result && sending) {
            if (header) md_socket_vectors_close(&vectors);
            return md_guest_buffer_control(MD_FS_BUFFER_SEND_COMMIT,0,0);
        }
        if (!result) result=md_guest_buffer_control(MD_FS_BUFFER_IPC_RECEIVE,0,0);
        if (result>=0) {
            void *name=message.msg_name;
            message.msg_name=NULL;
            result=md_socket_payload_scatter(&frame->io,&message,result);
            long error=0;
            if (result>=0 && name)
                error=header ? md_socket_address_result(name,name_capacity,(char *)a[1]+offsetof(struct md_msghdr,msg_namelen),
                    &frame->io.address,message.msg_namelen)
                    : md_socket_address_output(name,(void *)a[5],&frame->io.address,message.msg_namelen);
            if (result>=0 && header && !error) {
                error=md_write_memory((char *)a[1]+offsetof(struct md_msghdr,msg_controllen),
                    &message.msg_controllen,sizeof(message.msg_controllen));
                if (!error) error=md_write_memory((char *)a[1]+offsetof(struct md_msghdr,msg_flags),
                    &message.msg_flags,sizeof(message.msg_flags));
            }
            if (error) result=error;
        }
        long dropped=md_guest_buffer_control(MD_FS_BUFFER_RECEIVED_DROP,0,0);
        long released=md_adapter_buffer_release();
        if (result>=0 && (dropped || released)) result=dropped ? dropped : released;
    } else result=address;
    if (header) md_socket_vectors_close(&vectors);
    return result;
}
long md_network_send_message(const unsigned long *a,const struct md_msghdr *message,size_t *requested) {
    return data_message(SYS_sendmsg,a,message,requested);
}
long md_network_data_call(long nr,const unsigned long *a,int local_option) {
    int device=(nr==SYS_setsockopt || nr==SYS_getsockopt) && a[1]==SOL_SOCKET && a[2]==SO_BINDTODEVICE;
    int transport=(nr==SYS_setsockopt || nr==SYS_getsockopt) && md_network_endpoint_option(a[1],a[2]);
    if (local_option && !device && !transport && !(a[1]==SOL_SOCKET && (queue_option(a[1],a[2])
            || a[2]==SO_TYPE || a[2]==SO_KEEPALIVE || a[2]==SO_LINGER || a[2]==SO_RCVLOWAT))) transport=1;
    int option=device || transport;
    if (nr==SYS_read || nr==SYS_write || nr==SYS_readv || nr==SYS_writev
            || md_socket_payload_native(nr,a[4])
            || (nr==SYS_getsockopt && !option) || (nr==SYS_ioctl && (a[1]==FIONBIO || a[1]==FIONREAD || a[1]==TIOCOUTQ)))
        return md_raw(nr,a[0],a[1],a[2],a[3],a[4],a[5]);
    if (nr==SYS_setsockopt && !option) {
        return md_raw(nr,a[0],a[1],a[2],a[3],a[4],a[5]);
    }
    if (nr==SYS_sendto || nr==SYS_recvfrom || nr==SYS_sendmsg || nr==SYS_recvmsg)
        return data_message(nr,a,NULL,NULL);
    if (nr!=SYS_bind && nr!=SYS_connect && nr!=SYS_accept && nr!=SYS_accept4 && nr!=SYS_listen
            && nr!=SYS_getsockname && nr!=SYS_getpeername && !option) return -EOPNOTSUPP;
    long address=md_adapter_buffer_take(); if (address<0) return address;
    struct md_task_receive_frame *frame=(void *)address;
    frame->input=(struct md_task_receive){.socket=(int)a[0]};
    frame->io.address_size=frame->io.control_size=frame->io.flags=frame->io.batch_count=0;
    frame->io.size=0;
    long result=0;
    if (device && nr==SYS_setsockopt) {
        unsigned length=(unsigned)a[4];
        if ((int)length<0) result=-EINVAL;
        else {
            length=device_name_size(length);
            frame->io.address_size=length;
            result=md_read_memory(&frame->io.address,(void *)a[3],length);
            ((char *)&frame->io.address)[length]=0;
        }
    } else if (transport && nr==SYS_setsockopt) {
        if ((int)a[4]<0 || a[4]>sizeof(frame->io.control)) result=-EINVAL;
        else {
            frame->io.address_size=a[4];
            result=md_read_memory(frame->io.control,(void *)a[3],a[4]);
        }
    } else if (option) result=md_read_memory(&frame->io.address_size,(void *)a[4],sizeof(socklen_t));
    if (nr==SYS_bind || nr==SYS_connect) {
        if (a[2]>sizeof(frame->io.address)) result=-EINVAL;
        else {
            frame->io.address_size=a[2];
            result=md_read_memory(&frame->io.address,(void *)a[1],a[2]);
        }
    }
    if (!result) result=md_socket_capture_inputs(md_guest_buffer_control(MD_BUFFER_NETWORK_DATA,0,0),
        &frame->capture,&frame->input.socket,1);
    if (result==MD_IPC_TASK_IO) result=md_guest_buffer_control(MD_FS_BUFFER_IPC_RECEIVE,0,0);
    if (!result && option && nr==SYS_getsockopt)
        result=copy_output((void *)a[3],(void *)a[4],device ? (void *)&frame->io.address : frame->io.control,
            frame->io.address_size,frame->io.address_size);
    if (!result && (nr==SYS_getsockname || nr==SYS_getpeername || ((nr==SYS_accept || nr==SYS_accept4) && a[1])))
        result=md_socket_address_output((void *)a[1],(void *)a[2],&frame->io.address,frame->io.address_size);
    long dropped=md_guest_buffer_control(MD_FS_BUFFER_RECEIVED_DROP,0,0);
    if (!result && dropped) result=dropped;
    unsigned selectors=0;
    if (!result && (nr==SYS_accept || nr==SYS_accept4)) {
        struct md_fs_buffer_frame *delivery=(void *)address;
        delivery->transfer=MD_FS_BUFFER_RIGHTS;
        result=md_adapter_receive_fd(delivery,nr==SYS_accept4 ? a[3]&SOCK_CLOEXEC : 0,MD_FS_BUFFER_RIGHTS_BEGIN);
        if (result>=0) selectors=delivery->reply.result.selectors;
    }
    long released=md_adapter_buffer_release();
    if (result>=0 && (nr==SYS_accept || nr==SYS_accept4)) {
        long armed=released ? released : md_fd_filter_arm_mask(selectors,(int)result);
        if (armed<0) { RAW1(close,result); return armed; }
    }
    return result ? result : released;
}
static long control_call(long nr,const unsigned long *a,enum md_packet_prefix prefix) {
    /* These options describe the real message queue, not a host interface or
     * peer identity. Let the kernel own validation, dup sharing and timeouts. */
    if ((nr==SYS_setsockopt || nr==SYS_getsockopt) && queue_option(a[1],a[2]))
        return md_raw(nr,a[0],a[1],a[2],a[3],a[4],a[5]);
    if (nr==SYS_ioctl && a[1]==FIONREAD) {
        int bytes=0;
        long error=RAW3(ioctl,a[0],a[1],&bytes);
        if (error) return error;
        if (bytes>=(int)prefix) bytes-=(int)prefix;
        return md_write_memory((void *)a[2],&bytes,sizeof(bytes));
    }
    if (nr==SYS_ioctl && (a[1]==FIONBIO || a[1]==TIOCOUTQ))
        return RAW3(ioctl,a[0],a[1],a[2]);
    if (nr==SYS_read || nr==SYS_readv || nr==SYS_recvfrom || nr==SYS_recvmsg || nr==SYS_recvmmsg)
        return md_network_packet_receive(nr,a,prefix);
    size_t size=0; const void *input=NULL;
    socklen_t option_capacity=0;
    if (nr==SYS_getsockopt) {
        long error=md_read_memory(&option_capacity,(void *)a[4],sizeof(option_capacity));
        if (error || (int)option_capacity<0) return error ? error : -EINVAL;
    }
    struct ifconf interfaces={0};
    struct ifreq bridge={0};
    unsigned long bridge_args[4]={0};
    struct md_network_send destination={0};
    struct md_msghdr message={0};
    int gathered=nr==SYS_sendmsg || nr==SYS_writev;
    struct md_socket_vectors vectors;
    if (nr==SYS_sendmsg) {
        long error=md_read_memory(&message,(void *)a[1],sizeof(message)); if (error) return error;
        if (a[2]&~(MSG_DONTWAIT|MSG_NOSIGNAL)) return -EOPNOTSUPP;
        if (message.msg_controllen>sizeof(destination.control)) return -EMSGSIZE;
        destination.control_size=message.msg_controllen;
        if (destination.control_size) {
            error=md_read_memory(destination.control,message.msg_control,destination.control_size);
            if (error) return error;
        }
        if (message.msg_name) {
            if (message.msg_namelen<sizeof(sa_family_t) || message.msg_namelen>sizeof(destination.value)) return -EINVAL;
            destination.size=message.msg_namelen;
            error=md_read_memory(&destination.value,message.msg_name,destination.size); if (error) return error;
        }
    } else if (nr==SYS_writev) {
        message.msg_iov=(void *)a[1]; message.msg_iovlen=a[2];
    }
    else if (nr==SYS_ioctl) {
        input=(void *)a[2];
        if (a[1]==SIOCGIFCONF) {
            long error=md_read_memory(&interfaces,input,sizeof(interfaces)); if (error) return error;
            size=sizeof(struct md_network_ifconf);
        } else if (a[1]==SIOCDEVPRIVATE) {
            long error=md_read_memory(&bridge,input,sizeof(bridge)); if (error) return error;
            error=md_read_memory(bridge_args,bridge.ifr_data,sizeof(bridge_args)); if (error) return error;
            size=sizeof(struct md_network_bridge_ioctl);
        } else size=md_network_route_ioctl(a[1]) ? sizeof(struct md_network_route_ioctl)
            : md_network_arp_ioctl(a[1]) ? sizeof(struct arpreq) : sizeof(struct ifreq);
    }
    else if (nr==SYS_bind || nr==SYS_connect) { size=a[2]; input=(void *)a[1]; }
    else if (nr==SYS_write || nr==SYS_sendto) {
        size=a[2]; input=(void *)a[1];
        if (nr==SYS_sendto) {
            if (a[3]&~(MSG_DONTWAIT|MSG_NOSIGNAL)) return -EOPNOTSUPP;
            if (a[4]) {
                if (a[5]<sizeof(sa_family_t) || a[5]>sizeof(destination.value)) return -EINVAL;
                destination.size=a[5];
                long error=md_read_memory(&destination.value,(void *)a[4],destination.size); if (error) return error;
            }
        }
    } else if (nr==SYS_setsockopt) {
        size=a[4]; input=(void *)a[3];
        if (a[1]==SOL_SOCKET && a[2]==SO_BINDTODEVICE) {
            if ((int)size<0) return -EINVAL;
            size=device_name_size((unsigned)size);
        }
        if (a[1]==SOL_SOCKET && a[2]==SO_ATTACH_FILTER) {
            if (size!=sizeof(struct sock_fprog)) return -EINVAL;
            struct sock_fprog program;
            long error=md_read_memory(&program,input,sizeof(program)); if (error) return error;
            if (!md_classic_filter_has_code(&program)) return -EINVAL;
            size=program.len*sizeof(*program.filter); input=program.filter;
        }
    }
    else if (prefix==MD_PACKET_FULL && nr==SYS_getsockopt && a[1]==IPPROTO_IP && a[2]==SO_IP_SET) {
        if (option_capacity>sizeof(struct ip_set_req_get_set_family)) return -EINVAL;
        size=option_capacity; input=(void *)a[3];
    }
    else if (nr!=SYS_getsockname && nr!=SYS_getpeername && nr!=SYS_getsockopt) return -EOPNOTSUPP;
    int sending=gathered || nr==SYS_write || nr==SYS_sendto;
    size_t limit=sending ? MD_NETWORK_CONTROL_MAX : MD_NETWORK_BUFFER_SIZE;
    if (size>limit) return -EMSGSIZE;
    if (gathered) {
        long error=md_socket_vectors_open(&vectors,&message);
        if (error) return error;
        for (size_t i=0;i<message.msg_iovlen;++i) {
            if (message.msg_iov[i].iov_len>limit-size) {
                md_socket_vectors_close(&vectors); return -EMSGSIZE;
            }
            size+=message.msg_iov[i].iov_len;
        }
    }
    long memory=size>MD_NETWORK_BUFFER_SIZE
        ? md_guest_buffer_control(MD_BUFFER_TAKE,offsetof(struct md_network_request,data)+size,0)
        : md_adapter_buffer_take();
    if (memory<0) {
        if (gathered) md_socket_vectors_close(&vectors);
        return memory;
    }
    struct md_network_request *request=(void *)memory;
    request->destination=destination;
    void *data=(unsigned char *)request+offsetof(struct md_network_request,data);
    long result=0;
    if (nr==SYS_ioctl && md_network_family_ioctl(a[1])) {
        long bytes=md_guest_buffer_control(MD_BUFFER_NETWORK_CALL,0,0);
        if (bytes<=0 || bytes>MD_NETWORK_BUFFER_SIZE) {
            md_adapter_buffer_release(); return bytes<0 ? bytes : -EOVERFLOW;
        }
        size=(size_t)bytes;
    }
    if (gathered) {
        size_t offset=0;
        for (size_t i=0;!result && i<message.msg_iovlen;++i) {
            result=md_read_memory((char *)data+offset,message.msg_iov[i].iov_base,message.msg_iov[i].iov_len);
            offset+=message.msg_iov[i].iov_len;
        }
        md_socket_vectors_close(&vectors);
    } else if (nr==SYS_ioctl && a[1]==SIOCGIFCONF) {
        struct md_network_ifconf *list=data;
        unsigned maximum=MD_NETWORK_BUFFER_SIZE-size;
        list->capacity=!interfaces.ifc_buf ? -1 : interfaces.ifc_len<0 ? 0
            : (unsigned)interfaces.ifc_len<maximum ? interfaces.ifc_len : (int)maximum;
        list->length=0;
    } else if (nr==SYS_ioctl && a[1]==SIOCDEVPRIVATE) {
        struct md_network_bridge_ioctl *r=data; memset(r,0,sizeof(*r));
        memcpy(r->name,bridge.ifr_name,IFNAMSIZ); memcpy(r->args,bridge_args,sizeof(r->args));
        if (r->args[0]==BRCTL_GET_BRIDGE_INFO) r->args[1]=0;
    } else if (nr==SYS_ioctl && md_network_route_ioctl(a[1]) && size==sizeof(struct md_network_route_ioctl)) {
        struct md_network_route_ioctl *r=data; memset(r,0,sizeof(*r));
        result=md_read_memory(&r->route,input,sizeof(r->route));
        if(!result && r->route.rt_dev) {
            result=md_read_string(r->device,sizeof(r->device),r->route.rt_dev);
            if(result>=0) result=0;
        }
        r->route.rt_dev=NULL;
    } else if (size) {
        result=md_read_memory(data,input,size);
        if (result==-EFAULT && nr==SYS_setsockopt && a[1]==SOL_SOCKET && a[2]==SO_ATTACH_FILTER) {
            /* Socket filter copy faults have different errno on older kernels.
             * Never retry a mutable guest pointer or install an untranslated filter. */
            struct sock_fprog invalid={.len=1,.filter=(void *)UINTPTR_MAX};
            result=RAW5(setsockopt,a[0],SOL_SOCKET,SO_ATTACH_FILTER,&invalid,sizeof(invalid));
        }
    }
    if (!result) result=md_guest_buffer_control(MD_BUFFER_NETWORK_CALL,size,0);
    if (!result && nr==SYS_ioctl && a[1]==SIOCGIFCONF) {
        struct md_network_ifconf *list=data;
        if (interfaces.ifc_buf && list->length) result=md_write_memory(interfaces.ifc_buf,list->entries,list->length);
        interfaces.ifc_len=list->length;
        if (!result) result=md_write_memory((void *)a[2],&interfaces,sizeof(interfaces));
    } else if (!result && nr==SYS_ioctl && a[1]==SIOCDEVPRIVATE) {
        if (bridge_args[0]==BRCTL_GET_BRIDGE_INFO)
            result=md_write_memory((void *)bridge_args[1],&((struct md_network_bridge_ioctl *)data)->info,sizeof(struct __bridge_info));
    } else if (!result && nr==SYS_ioctl && !md_network_family_ioctl(a[1]) && a[1]!=SIOCSIFHWADDR && a[1]!=SIOCBRADDIF
            && a[1]!=SIOCSARP && a[1]!=SIOCDARP)
        result=md_write_memory((void *)a[2],data,size);
    else if (result>=0 && nr==SYS_getsockopt && a[1]==SOL_SOCKET && a[2]==SO_GET_FILTER) {
        unsigned count=(unsigned)result/sizeof(struct sock_filter);
        if (option_capacity && option_capacity<count) result=-EINVAL;
        else {
            result=option_capacity ? md_write_memory((void *)a[3],data,(size_t)result) : 0;
            if (!result) result=md_write_memory((void *)a[4],&count,sizeof(count));
        }
    }
    else if (result>=0 && nr==SYS_getsockopt) {
        unsigned size=(unsigned)result,bytes=option_capacity<size ? option_capacity : size;
        if (a[1]==SOL_NETLINK && a[2]==NETLINK_LIST_MEMBERSHIPS)
            result=copy_output((void *)a[3],(void *)a[4],data,bytes/sizeof(uint32_t)*sizeof(uint32_t),size);
        else if (a[1]==SOL_NETLINK && bytes<size) result=-EINVAL;
        else if (a[1]==SOL_SOCKET && a[2]==SO_BINDTODEVICE && size && option_capacity<IFNAMSIZ) result=-EINVAL;
        else result=copy_output((void *)a[3],(void *)a[4],data,bytes,bytes);
    } else if (result>=0 && (nr==SYS_getsockname || nr==SYS_getpeername))
        result=md_socket_address_output((void *)a[1],(void *)a[2],data,(unsigned)result);
    long released=md_adapter_buffer_release(); return result ? result : released;
}
long md_network_call(long nr,const unsigned long *a) { return control_call(nr,a,MD_PACKET_FULL); }
long md_device_event_call(long nr,const unsigned long *a) { return control_call(nr,a,MD_PACKET_EVENT); }
