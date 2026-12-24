#define _GNU_SOURCE
#include "network_endpoint.h"
#include "network_flow.h"
#include "network_internal.h"
#include "network_launch.h"
#include "network_proc.h"
#include "network_autoconf.h"
#include "network_route.h"
#include "network_route_ip.h"
#include "network_packet.h"
#include "network_raw4.h"
#include "network_raw6.h"
#include "test_network_checksum.h"
#include "test_resource_allocation.h"
#include "socket_abi.h"
#include "guest_identity.h"
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <linux/icmp.h>
#include <linux/if_addr.h>
#include <linux/if.h>
#include <netinet/udp.h>
#include <sys/syscall.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void ready(int fd) {
    struct pollfd p={.fd=fd,.events=POLLIN};
    /* EVENT_WAIT: socket data/accept readiness; timeout fails the exchange. */
    assert(poll(&p,1,2000)==1 && (p.revents&POLLIN));
}
static struct sockaddr_storage encode(struct md_inet_address a,unsigned family,socklen_t *size) {
    struct sockaddr_storage out;
    assert(!md_inet_encode(&a,family,&out,size)); return out;
}
static void send_packet(struct md_fd_object *e,int fd,const struct sockaddr_storage *to,socklen_t size) {
    struct sockaddr_storage native; socklen_t length;
    assert(!md_network_endpoint_prepare(e,fd,(const void *)to,size,NULL,&native,&length));
    assert(sendto(fd,"ping",4,0,(void *)&native,length)==4);
}
static struct sockaddr_storage receive_packet(struct md_fd_object *e,int fd,socklen_t *size) {
    struct sockaddr_storage from;
    char data[4]; *size=sizeof(from); ready(fd);
    assert(recvfrom(fd,data,sizeof(data),0,(void *)&from,size)==4 && !memcmp(data,"ping",4));
    assert(!md_network_endpoint_source(e,&from,size)); return from;
}
static void exchange(int family,int type) {
    struct md_network_profile profile={.policy=MD_NETWORK_BRIDGE};
    struct md_network_launch launch={0};
    assert(!md_network_launch_open(&profile,NULL,&launch));
    struct md_identity root=md_identity_new(0,0);
    struct md_fd_object *server,*client; int s,c;
    assert(!md_network_endpoint_open(launch.space,0,AF_INET6,type,0,&server,&s));
    assert(!md_network_endpoint_open(launch.space,0,family,type,0,&client,&c));
    socklen_t size;
    struct sockaddr_storage local=encode((struct md_inet_address){.ip=md_ip_any(AF_INET6)},AF_INET6,&size);
    assert(!md_network_endpoint_bind(server,s,&root,(void *)&local,size));
    assert(!md_network_endpoint_name(server,s,0,&local,&size));
    struct md_inet_address destination;
    assert(!md_inet_decode((void *)&local,size,&destination));
    destination.ip=md_ip_loopback(family);
    struct sockaddr_storage target=encode(destination,family,&size),native;
    if (type==SOCK_STREAM) {
        assert(!md_network_endpoint_listen(server,s,4));
        socklen_t length;
        assert(!md_network_endpoint_prepare(client,c,(void *)&target,size,NULL,&native,&length));
        assert(!connect(c,(void *)&native,length));
        assert(!md_network_endpoint_connected(client,c,(void *)&target,size));
        ready(s); int fd=accept(s,NULL,NULL); assert(fd>=0);
        struct md_fd_object *accepted;
        assert(!md_network_endpoint_accept(server,fd,&accepted));
        assert(!md_network_endpoint_name(accepted,fd,0,&local,&length));
        struct md_inet_address actual;
        assert(!md_inet_decode((void *)&local,length,&actual) && md_ip_equal(actual.ip,destination.ip));
        assert(send(c,"ping",4,0)==4); ready(fd);
        char data[4]; assert(recv(fd,data,4,0)==4 && !memcmp(data,"ping",4));
        assert(send(fd,"pong",4,0)==4); ready(c);
        assert(recv(c,data,4,0)==4 && !memcmp(data,"pong",4));
        close(fd); md_fd_object_release(accepted);
    } else {
        send_packet(client,c,&target,size);
        struct sockaddr_storage peer=receive_packet(server,s,&size);
        struct md_inet_address actual;
        assert(!md_inet_decode((void *)&peer,size,&actual) && actual.ip.family==(unsigned)family
            && md_ip_is_loopback(actual.ip));
        send_packet(server,s,&peer,size);
        peer=receive_packet(client,c,&size);
        assert(!md_inet_decode((void *)&peer,size,&actual) && md_inet_equal(&actual,&destination));
    }
    close(c); close(s); md_fd_object_release(client); md_fd_object_release(server);
    md_identity_release(&root); md_network_launch_close(&launch);
}
static void packet_scope(void) {
    struct md_network_namespace *n=md_network_namespace_new(NULL,MD_NETWORK_ROUTED);
    struct md_network_interface *link=md_network_interface_find(n,0,"eth0");
    struct md_inet_address destination={0};
    for (unsigned i=0;i<link->address_count;++i)
        if (md_ip_linklocal(link->addresses[i].address)) destination.ip=link->addresses[i].address;
    assert(md_ip_linklocal(destination.ip));
    unsigned index=link->info.index;
    struct md_identity root=md_identity_new(0,0);
    struct md_fd_object *server,*client; int s,c;
    assert(!md_network_endpoint_open(n,0,AF_INET6,SOCK_DGRAM,0,&server,&s));
    assert(!md_network_endpoint_open(n,0,AF_INET6,SOCK_DGRAM,0,&client,&c));
    socklen_t size,length;
    struct sockaddr_storage any=encode((struct md_inet_address){.ip=md_ip_any(AF_INET6)},AF_INET6,&size);
    destination.scope=index;
    struct sockaddr_storage scoped=encode(destination,AF_INET6,&size);
    assert(!md_network_endpoint_bind(server,s,&root,(void *)&scoped,size));
    assert(!md_network_endpoint_bind(client,c,&root,(void *)&any,size));
    assert(!md_network_endpoint_name(server,s,0,&any,&size));
    struct md_inet_address bound;
    assert(!md_inet_decode((void *)&any,size,&bound));
    destination.port=bound.port;
    destination.scope=0;
    struct sockaddr_storage target=encode(destination,AF_INET6,&size),native;
    assert(md_network_endpoint_prepare(client,c,(void *)&target,size,NULL,&native,&length)==-EINVAL);
    struct md_network_packet_info info={.interface=UINT32_MAX,.source=md_ip_any(AF_INET6)};
    assert(md_network_endpoint_prepare(client,c,(void *)&target,size,&info,&native,&length)==-ENODEV);
    info.interface=index;
    unsigned flags=link->info.flags; link->info.flags&=~IFF_UP;
    assert(md_network_endpoint_prepare(client,c,(void *)&target,size,&info,&native,&length)==-ENETUNREACH);
    link->info.flags=flags;
    destination.scope=1;
    target=encode(destination,AF_INET6,&size);
    assert(md_network_endpoint_prepare(client,c,(void *)&target,size,&info,&native,&length)==-EINVAL);
    for (unsigned explicit_scope=0;explicit_scope<2;++explicit_scope) {
        destination.scope=explicit_scope ? index : 0;
        target=encode(destination,AF_INET6,&size);
        info=(struct md_network_packet_info){.interface=index,.source=md_ip_any(AF_INET6)};
        if (explicit_scope) for (unsigned i=0;i<link->address_count;++i)
            if (link->addresses[i].address.family==AF_INET6 && !md_ip_linklocal(link->addresses[i].address))
                info.source=link->addresses[i].address;
        assert(!md_network_endpoint_prepare(client,c,(void *)&target,size,&info,&native,&length));
        assert(sendto(c,"ping",4,0,(void *)&native,length)==4);
        struct sockaddr_storage peer; length=sizeof(peer); char data[4]; ready(s);
        assert(recvfrom(s,data,sizeof(data),0,(void *)&peer,&length)==4 && !memcmp(data,"ping",4));
        assert(!md_network_endpoint_source_info(server,&peer,&length,&info));
        assert(info.interface==index && md_ip_equal(info.destination,destination.ip));
    }
    close(c); close(s); md_fd_object_release(client); md_fd_object_release(server);
    md_identity_release(&root); md_network_namespace_release(n);
    puts("PASS IPv6 packet scope: pktinfo supplies interface, conflicts and invalid/down links rejected");
}
static void scoped_binding(void) {
    struct md_network_namespace *n=md_network_namespace_new(NULL,MD_NETWORK_ROUTED);
    struct md_network_namespace *child=md_network_namespace_copy(n,NULL);
    struct md_identity root=md_identity_new(0,0);
    unsigned index;
    assert(!md_network_interface_add(n,MD_LINK_VETH,"scope0",&index));
    struct md_network_interface *link=md_network_interface_find(n,index,NULL);
    link->info.flags|=IFF_UP; md_network_interface_up(link);
    struct md_inet_address address={.ip=link->addresses[0].address,.port=htons(18673),.scope=index};
    assert(md_ip_linklocal(address.ip));
    struct md_fd_object *socket; int fd;
    assert(!md_network_endpoint_open(n,0,AF_INET6,SOCK_DGRAM,0,&socket,&fd));
    socklen_t size;
    struct sockaddr_storage wire=encode(address,AF_INET6,&size);
    assert(!md_network_endpoint_bind(socket,fd,&root,(void *)&wire,size));
    struct md_network_flow_path path={.destination=n->inode,.input_scope=md_network_device_of(link),
        .translated={.destination=address.ip,.destination_port=address.port}};
    struct md_inet_address native; const void *selected=NULL;
    assert(!md_network_endpoint_resolve(n->fabric,&path,SOCK_DGRAM,&native,&selected) && selected==socket);
    assert(!md_network_interface_move(n,index,child,NULL));
    assert(!md_network_interface_move(child,index,n,NULL));
    assert(md_network_endpoint_resolve(n->fabric,&path,SOCK_DGRAM,&native,&selected)==-ECONNREFUSED);
    assert(md_network_endpoint_prepare(socket,fd,(void *)&wire,size,NULL,NULL,NULL)==-ENODEV);
    assert(!md_network_endpoint_device_set(socket,&root,"scope0"));
    path.input_scope=md_network_device_of(md_network_interface_find(n,index,NULL));
    assert(!md_network_endpoint_resolve(n->fabric,&path,SOCK_DGRAM,&native,&selected) && selected==socket);
    struct md_fd_object *client; int source;
    struct sockaddr_storage target; socklen_t length;
    assert(!md_network_endpoint_open(n,0,AF_INET6,SOCK_DGRAM,0,&client,&source));
    assert(!md_network_endpoint_prepare(client,source,(void *)&wire,size,NULL,&target,&length));
    assert(sendto(source,"a",1,0,(void *)&target,length)==1);
    char ch; ready(fd); assert(read(fd,&ch,1)==1 && ch=='a');
    pthread_mutex_lock(&n->fabric->lock);
    assert(!md_network_interface_move(n,index,child,NULL));
    assert(!md_network_interface_move(child,index,n,NULL));
    md_network_links_changed(n->fabric);
    pthread_mutex_unlock(&n->fabric->lock);
    /* A fresh addressed send must not reuse an old scoped unicast carrier. */
    assert(md_network_endpoint_prepare(client,source,(void *)&wire,size,NULL,&target,&length)==-ECONNREFUSED);
    struct md_fd_object *replacement; int other;
    assert(!md_network_endpoint_open(n,0,AF_INET6,SOCK_DGRAM,0,&replacement,&other));
    assert(!md_network_endpoint_bind(replacement,other,&root,(void *)&wire,size));
    assert(!md_network_endpoint_prepare(client,source,(void *)&wire,size,NULL,&target,&length));
    assert(sendto(source,"b",1,0,(void *)&target,length)==1);
    ready(other); assert(read(other,&ch,1)==1 && ch=='b');
    close(other); md_fd_object_release(replacement);
    close(source); md_fd_object_release(client);
    close(fd); md_fd_object_release(socket);
    md_identity_release(&root); md_network_namespace_release(child); md_network_namespace_release(n);
}
static void policy(void) {
    struct md_network_namespace *n=md_network_namespace_new(NULL,MD_NETWORK_ROUTED);
    struct md_network_namespace *child=md_network_namespace_copy(n,NULL);
    assert(n && child);
    struct md_identity reader=md_identity_new(0,0);
    struct md_control_actor route_actor={.identity=&reader};
    for (enum md_proc_kind table=MD_PROC_NET_ROUTE;table<=MD_PROC_NET_ROUTE6;++table) {
        struct md_control_file routes=md_network_proc_new(n,table);
        char data[4096]; long length=routes.ops->read(routes.context,&route_actor,data,sizeof(data)-1,0);
        assert(length>0); data[length]=0;
        assert(strstr(data,"eth0"));
        if (table==MD_PROC_NET_ROUTE) assert(strstr(data,"eth0\t00000000\t0202000A\t0003"));
        else assert(strstr(data,"fd6d6473000000000000000000000000"));
        assert(routes.ops->read(routes.context,&route_actor,data,sizeof(data),length)==0);
        md_control_file_release(routes);
    }
    md_identity_release(&reader);
    uint64_t scope; uint32_t value[2]={1};
    assert(!md_network_parameter_scope(n,MD_NET_IPV6_DISABLE,"eth0",&scope));
    assert(!md_network_parameter_write(n,MD_NET_IPV6_DISABLE,scope,value));
    struct md_ip_address remote; assert(!md_network_profile_ip("2001:db8::1",&remote));
    assert(!md_network_route_find(n,remote,NULL));
    assert(md_network_route_find(n,md_ip_v4(htonl(0xc0000201)),NULL));
    assert(!md_network_parameter_read(child,MD_NET_IPV6_DISABLE,MD_NET_SCOPE_ALL,value) && !value[0]);
    assert(!md_network_parameter_write(n,MD_NET_IPV6_DISABLE,scope,value));
    const struct md_network_interface *link=md_network_interface_find(n,0,"eth0");
    unsigned local=0;
    for (unsigned i=0;i<link->address_count;++i) local+=md_ip_linklocal(link->addresses[i].address);
    assert(local==1);
    value[0]=1;
    assert(!md_network_parameter_write(n,MD_NET_IPV6_BINDONLY,0,value));
    struct md_fd_object *endpoint; int fd;
    assert(!md_network_endpoint_open(n,0,AF_INET6,SOCK_STREAM,0,&endpoint,&fd));
    int only=0; socklen_t size=sizeof(only);
    assert(!getsockopt(fd,IPPROTO_IPV6,IPV6_V6ONLY,&only,&size) && only==1);
    struct md_identity root=md_identity_new(0,0);
    struct md_inet_address dest={.ip=md_ip_loopback(AF_INET),.port=htons(18672)};
    struct sockaddr_storage mapped=encode(dest,AF_INET6,&size);
    only=0;
    assert(!setsockopt(fd,IPPROTO_IPV6,IPV6_V6ONLY,&only,sizeof(only)));
    assert(!md_network_endpoint_prepare(endpoint,fd,(void *)&mapped,size,NULL,NULL,NULL));
    close(fd); md_fd_object_release(endpoint);
    assert(!md_network_parameter_read(child,MD_NET_IPV6_BINDONLY,0,value) && !value[0]);
    assert(!md_network_endpoint_open(child,0,AF_INET6,SOCK_DGRAM,0,&endpoint,&fd));
    only=1;
    assert(!setsockopt(fd,IPPROTO_IPV6,IPV6_V6ONLY,&only,sizeof(only)));
    assert(md_network_endpoint_prepare(endpoint,fd,(void *)&mapped,size,NULL,NULL,NULL)==-EAFNOSUPPORT);
    assert(md_network_endpoint_listen(endpoint,fd,1)==-EOPNOTSUPP);
    struct md_inet_address unbound;
    assert(!md_inet_name(fd,0,&unbound) && !unbound.port);
    close(fd); md_fd_object_release(endpoint);
    struct md_control_file file=md_network_proc_new(n,MD_PROC_NET_IF_INET6);
    struct md_control_actor actor={.identity=&root}; char text[4096]={0};
    assert(file.ops && file.ops->read(file.context,&actor,text,sizeof(text)-1,0)>0);
    assert(strstr(text,"00000000000000000000000000000001") && strstr(text,"fe80"));
    md_control_file_release(file); md_identity_release(&root);
    md_network_namespace_release(child); md_network_namespace_release(n);
}
static void literals(void) {
    const char *good[]={"::","::1","2001:db8::abcd","fd12:3456:789a::1","1:2:3:4:5:6:7:8","::ffff:192.0.2.1"};
    for (unsigned i=0;i<sizeof(good)/sizeof(*good);++i) {
        struct md_ip_address a; struct in6_addr native;
        assert(inet_pton(AF_INET6,good[i],&native)==1);
        assert(!md_network_profile_ip(good[i],&a) && a.family==AF_INET6 && !memcmp(a.bytes,&native,16));
    }
    const char *bad[]={":::1","1::2::3","1:2:3:4:5:6:7","1:2:3:4:5:6:7:8:9","::12345","fe80::1%eth0","1:",":"};
    for (unsigned i=0;i<sizeof(bad)/sizeof(*bad);++i) {
        struct md_ip_address a; assert(md_network_profile_ip(bad[i],&a)<0);
    }
    struct md_network_profile p={.policy=MD_NETWORK_BRIDGE};
    assert(!md_network_profile_add(&p,"--dns","2001:db8::53"));
    assert(md_network_profile_add(&p,"--dns","2001:db8:0:0::53")==-EEXIST);
    assert(!md_network_profile_add(&p,"-p","[::1]:8090:80"));
    assert(!md_network_profile_add(&p,"-p","127.0.0.1:8090:80"));
    assert(md_network_profile_add(&p,"-p","[::]:8090:81")==-EADDRINUSE);
}
static void temporary_addresses(void) {
    struct md_network_namespace *n=md_network_namespace_new(NULL,MD_NETWORK_ROUTED);
    struct md_identity root=md_identity_new(0,0);
    struct md_network_interface *link=md_network_interface_find(n,0,"eth0");
    struct md_ip_address base,target;
    assert(!md_network_profile_ip("fd92:10::1",&base));
    assert(!md_network_profile_ip("fd92:10::2",&target));
    int64_t now=md_network_lifetime_now();
    struct md_network_ip_assignment value={.address=base,.prefix=64,.flags=IFA_F_MANAGETEMPADDR,
        .preferred_until=now+INT64_C(200000000),.valid_until=now+INT64_C(300000000)};
    pthread_mutex_lock(&n->fabric->lock);
    assert(!md_network_interface_address(link,value,0,0));
    assert(!md_network_route_privacy(n,link->policy_id,2));
    unsigned last=link->address_count-1;
    struct md_network_ip_assignment first=link->addresses[last];
    assert(first.flags&IFA_F_TEMPORARY);
    assert(!md_ip_equal(first.address,base) && md_ip_prefix(first.address,base,64));
    assert(first.valid_until>=now+INT64_C(172800000) && first.valid_until<now+INT64_C(172801000));
    assert(first.preferred_until<first.valid_until && first.regenerate_at==first.preferred_until-5000);
    assert(md_ip_equal(md_network_interface_source(link,target),first.address));
    assert(!md_network_route_privacy(n,link->policy_id,1));
    assert(md_ip_equal(md_network_interface_source(link,target),base));
    md_network_route_expire(n->fabric,first.regenerate_at);
    assert(link->address_count==last+2 && !md_ip_equal(link->addresses[last+1].address,first.address));
    md_network_route_expire(n->fabric,first.preferred_until);
    assert(link->addresses[last].flags&IFA_F_DEPRECATED);
    assert(!md_network_route_privacy(n,link->policy_id,0));
    unsigned count=link->address_count;
    assert(!md_network_address_refresh(n,link,first.valid_until));
    assert(link->address_count==count-1 && !md_network_interface_has(link,first.address));
    assert(!md_network_interface_address(link,value,1,0));
    assert(!md_network_address_refresh(n,link,first.valid_until));
    for (unsigned i=0;i<link->address_count;++i) assert(!(link->addresses[i].flags&IFA_F_TEMPORARY));
    pthread_mutex_unlock(&n->fabric->lock);
    assert(!md_network_route_set_flags(n,&root,"eth0",0));
    pthread_mutex_lock(&n->fabric->lock);
    link=md_network_interface_find(n,0,"eth0");
    value.preferred_until=value.valid_until=0;
    assert(!md_network_interface_address(link,value,0,0));
    assert(!md_network_route_privacy(n,link->policy_id,2));
    for(unsigned j=0;j<link->address_count;++j) assert(!(link->addresses[j].flags&IFA_F_TEMPORARY));
    pthread_mutex_unlock(&n->fabric->lock);
    assert(!md_network_route_set_flags(n,&root,"eth0",IFF_UP));
    pthread_mutex_lock(&n->fabric->lock);
    link=md_network_interface_find(n,0,"eth0");
    unsigned children=0;
    for(unsigned j=0;j<link->address_count;++j) {
        const struct md_network_ip_assignment *a=&link->addresses[j];
        if((a->flags&IFA_F_TEMPORARY) && !memcmp(&a->temporary_parent,&base.v6,16)) {
            ++children;
            assert(a->regenerate_at && n->configuration_deadline && n->configuration_deadline<=a->regenerate_at);
        }
    }
    assert(children==1);
    pthread_mutex_unlock(&n->fabric->lock);
    md_identity_release(&root); md_network_namespace_release(n);
    puts("PASS IPv6 privacy: random addresses, source preference, rotation, deprecation, expiry and template removal");
}
static struct ipv6_mreq multicast_group(unsigned id) {
    struct ipv6_mreq request={0};
    request.ipv6mr_multiaddr.s6_addr[0]=0xff;
    request.ipv6mr_multiaddr.s6_addr[1]=2;
    request.ipv6mr_multiaddr.s6_addr[15]=id;
    return request;
}
static void raw_error_quotes(struct md_network_namespace *n,struct md_fd_object *socket,
        struct md_identity *root,int family) {
    int v6=family==AF_INET6;
    struct md_network_interface *lo=md_network_interface_find(n,1,NULL);
    struct md_ip_address local=md_ip_loopback(family);
    unsigned char quote[8+40+8]={v6 ? 1 : 3,v6 ? 4 : 3};
    unsigned char *ip=quote+8;
    unsigned header=v6 ? 40 : 20;
    ip[0]=v6 ? 0x60 : 0x45;
    ip[v6 ? 5 : 3]=v6 ? 8 : 28;
    ip[v6 ? 6 : 9]=IPPROTO_UDP;
    memcpy(ip+(v6 ? 24 : 16),local.bytes,md_ip_size(local));
    memcpy(ip+header,"original",8);
    unsigned long receive[6]={0,0,MSG_ERRQUEUE};
    struct { struct md_error_record error; char data[8]; } result;
    /* The quote names the original sender, not the router reporting the error. */
    assert(!md_network_icmp_error(n,lo,local,local,quote,header+16,NULL,NULL));
    memcpy(ip+(v6 ? 8 : 12),local.bytes,md_ip_size(local));
    assert(!md_network_icmp_error(n,lo,local,local,quote,header+7,NULL,NULL));
    assert(md_network_socket_call(socket,root,SYS_recvmsg,receive,&result,sizeof(result),0,1,NULL,NULL,NULL)==-EAGAIN);
    assert(!md_network_icmp_error(n,lo,local,local,quote,header+16,NULL,NULL));
    quote[1]=0;
    assert(!md_network_icmp_error(n,lo,local,local,quote,header+16,NULL,NULL));
    assert(md_network_socket_call(socket,root,SYS_recvmsg,receive,&result,sizeof(result),0,1,NULL,NULL,NULL)==sizeof(result));
    assert(result.error.message.error.ee_errno==ECONNREFUSED && result.error.size==8);
    assert(!memcmp(result.data,"original",8));
    unsigned long option[6]={0,SOL_SOCKET,SO_ERROR};
    int pending=0;
    assert(md_network_socket_call(socket,root,SYS_getsockopt,option,&pending,sizeof(pending),0,1,NULL,NULL,NULL)==sizeof(pending));
    assert(pending==ENETUNREACH);
    assert(md_network_socket_call(socket,root,SYS_recvmsg,receive,&result,sizeof(result),0,1,NULL,NULL,NULL)==sizeof(result));
    assert(result.error.message.error.ee_errno==ENETUNREACH);
}
static void raw_device_options(int family) {
    struct md_network_namespace *n=md_network_namespace_new(NULL,MD_NETWORK_ROUTED);
    struct md_network_namespace *child=md_network_namespace_copy(n,NULL);
    struct md_identity root=md_identity_new(0,0),user=md_identity_new(1000,1000);
    struct md_fd_object *socket; int fd;
    assert(!md_network_socket_open(n,&root,family,SOCK_RAW,IPPROTO_UDP,&socket,&fd));
    unsigned long errors[6]={0,family==AF_INET6 ? IPPROTO_IPV6 : IPPROTO_IP,
        family==AF_INET6 ? IPV6_RECVERR : IP_RECVERR};
    int enabled=1;
    assert(!md_network_socket_call(socket,&root,SYS_setsockopt,errors,&enabled,sizeof(enabled),sizeof(enabled),1,NULL,NULL,NULL));
    enabled=0;
    assert(md_network_socket_call(socket,&root,SYS_getsockopt,errors,&enabled,sizeof(enabled),0,1,NULL,NULL,NULL)==sizeof(enabled));
    assert(enabled==1);
    unsigned long receive_error[6]={0,0,MSG_ERRQUEUE};
    assert(md_network_socket_call(socket,&root,SYS_recvmsg,receive_error,NULL,0,0,1,NULL,NULL,NULL)==-EAGAIN);
    raw_error_quotes(n,socket,&root,family);
    unsigned index;
    assert(!md_network_interface_add(n,MD_LINK_VETH,"test0",&index));
    unsigned long number[6]={0,SOL_SOCKET,SO_BINDTOIFINDEX},name[6]={0,SOL_SOCKET,SO_BINDTODEVICE};
    int id=(int)index;
    char device[IFNAMSIZ]="test0";
    assert(!md_network_socket_call(socket,&user,SYS_setsockopt,number,&id,sizeof(id),sizeof(id),1,NULL,NULL,NULL));
    assert(md_network_socket_call(socket,&user,SYS_setsockopt,name,device,sizeof(device),0,1,NULL,NULL,NULL)==-EPERM);
    int invalid=-1;
    assert(md_network_socket_call(socket,&root,SYS_setsockopt,number,&invalid,sizeof(invalid),sizeof(invalid),1,NULL,NULL,NULL)==-EINVAL);
    assert(!md_network_interface_move(n,index,n,"test1"));
    assert(md_network_socket_call(socket,&user,SYS_getsockopt,name,device,sizeof(device),0,1,NULL,NULL,NULL)==6);
    assert(!strcmp(device,"test1"));
    assert(md_network_socket_call(socket,&user,SYS_getsockopt,name,device,6,0,1,NULL,NULL,NULL)==-EINVAL);
    assert(!md_network_interface_move(n,index,child,NULL));
    assert(!md_network_interface_move(child,index,n,NULL));
    assert(md_network_socket_call(socket,&root,SYS_getsockopt,name,device,sizeof(device),0,1,NULL,NULL,NULL)==-ENODEV);
    if (family==AF_INET6) {
        unsigned long join[6]={0,IPPROTO_IPV6,IPV6_ADD_MEMBERSHIP};
        struct ipv6_mreq group=multicast_group(42);
        assert(md_network_socket_call(socket,&root,SYS_setsockopt,join,&group,sizeof(group),
            sizeof(group),1,NULL,NULL,NULL)==-ENODEV);
    }
    id=0;
    assert(md_network_socket_call(socket,&user,SYS_setsockopt,number,&id,sizeof(id),sizeof(id),1,NULL,NULL,NULL)==-EPERM);
    assert(!md_network_socket_call(socket,&root,SYS_setsockopt,name,device,sizeof(device),5,1,NULL,NULL,NULL));
    assert(md_network_socket_call(socket,&root,SYS_getsockopt,number,&id,sizeof(id),0,1,NULL,NULL,NULL)==sizeof(id));
    assert(id==(int)index);
    assert(md_network_socket_call(socket,&root,SYS_getsockopt,name,device,sizeof(device),0,1,NULL,NULL,NULL)==6);
    close(fd); md_fd_object_release(socket);
    md_identity_release(&root); md_identity_release(&user);
    md_network_namespace_release(child); md_network_namespace_release(n);
}
static void endpoint_device_lifetime(int family,int type) {
    struct md_network_namespace *n=md_network_namespace_new(NULL,MD_NETWORK_ROUTED);
    struct md_network_namespace *child=md_network_namespace_copy(n,NULL);
    struct md_identity root=md_identity_new(0,0);
    struct md_fd_object *socket; int fd;
    assert(!md_network_endpoint_open(n,0,family,type,0,&socket,&fd));
    unsigned index;
    assert(!md_network_interface_add(n,MD_LINK_VETH,"test0",&index));
    assert(!md_network_endpoint_device_set(socket,&root,"test0"));
    assert(!md_network_interface_move(n,index,child,NULL));
    assert(!md_network_interface_move(child,index,n,NULL));
    char device[IFNAMSIZ]; socklen_t length=sizeof(device);
    assert(md_network_endpoint_device_get(socket,device,&length)==-ENODEV);
    socklen_t size;
    struct sockaddr_storage any=encode((struct md_inet_address){.ip=md_ip_any(family),.port=htons(18671)},family,&size);
    assert(md_network_endpoint_bind(socket,fd,&root,(void *)&any,size)==-ENODEV);
    if (family==AF_INET6 && type==SOCK_DGRAM) {
        struct ipv6_mreq group=multicast_group(42);
        socklen_t bytes=sizeof(group);
        assert(md_network_endpoint_sockopt(socket,fd,&root,1,IPPROTO_IPV6,IPV6_ADD_MEMBERSHIP,&group,&bytes)==-ENODEV);
    }
    struct sockaddr_storage destination;
    assert(md_network_endpoint_prepare(socket,fd,(void *)&any,size,NULL,&destination,&length)==-ENODEV);
    assert(md_network_endpoint_device_set(socket,&root,"missing")==-ENODEV);
    length=sizeof(device);
    assert(md_network_endpoint_device_get(socket,device,&length)==-ENODEV);
    assert(!md_network_endpoint_device_set(socket,&root,"test0"));
    assert(!md_network_endpoint_device_get(socket,device,&length) && !strcmp(device,"test0"));
    assert(!md_network_endpoint_bind(socket,fd,&root,(void *)&any,size));
    if (type==SOCK_STREAM) assert(!md_network_endpoint_listen(socket,fd,1));
    struct md_fd_object *other; int second;
    assert(!md_network_endpoint_open(n,0,family,type,0,&other,&second));
    assert(!md_network_interface_move(n,index,n,"test1"));
    assert(!md_network_endpoint_device_set(other,&root,"test1"));
    assert(md_network_endpoint_bind(other,second,&root,(void *)&any,size)==-EADDRINUSE);
    assert(!md_network_interface_move(n,index,child,NULL));
    assert(!md_network_interface_move(child,index,n,NULL));
    assert(!md_network_endpoint_device_set(other,&root,"test1"));
    assert(!md_network_endpoint_bind(other,second,&root,(void *)&any,size));
    /* A listener changing devices must respect a non-listening owner too. */
    assert(md_network_endpoint_device_set(socket,&root,"test1")==-EADDRINUSE);
    length=sizeof(device);
    assert(md_network_endpoint_device_get(socket,device,&length)==-ENODEV);
    if (type==SOCK_STREAM) assert(!md_network_endpoint_listen(other,second,1));
    close(second); md_fd_object_release(other);
    assert(!md_network_endpoint_device_set(socket,&root,"test1"));
    assert(!md_network_endpoint_device_get(socket,device,&length) && !strcmp(device,"test1"));
    close(fd); md_fd_object_release(socket);
    md_identity_release(&root); md_network_namespace_release(child); md_network_namespace_release(n);
}
static void raw6_checksum_options(struct md_fd_object *socket,struct md_identity *root) {
    unsigned long args[6]={0,IPPROTO_IPV6,IPV6_CHECKSUM};
    int offset=2;
    assert(md_network_socket_call(socket,root,SYS_setsockopt,args,&offset,sizeof(offset),sizeof(offset),
        1,NULL,NULL,NULL)==-EINVAL);
    args[1]=IPPROTO_RAW;
    int offsets[]={-1,4,2};
    for (size_t i=0;i<sizeof(offsets)/sizeof(*offsets);i++) {
        int wanted=offsets[i];
        assert(!md_network_socket_call(socket,root,SYS_setsockopt,args,&wanted,sizeof(wanted),sizeof(wanted),
            1,NULL,NULL,NULL));
        offset=3;
        assert(md_network_socket_call(socket,root,SYS_setsockopt,args,&offset,sizeof(offset),sizeof(offset),
            1,NULL,NULL,NULL)==-EINVAL);
        unsigned long read[6]={0,IPPROTO_IPV6,IPV6_CHECKSUM};
        assert(md_network_socket_call(socket,root,SYS_getsockopt,read,&offset,sizeof(offset),0,
            1,NULL,NULL,NULL)==sizeof(offset) && offset==wanted);
    }
    offset=0;
    assert(md_network_socket_call(socket,root,SYS_getsockopt,args,&offset,1,0,1,NULL,NULL,NULL)==1 && offset==2);
}
static void raw_icmp_filters(int family) {
    int v6=family==AF_INET6,protocol=v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP;
    struct md_network_namespace *n=md_network_namespace_new(NULL,MD_NETWORK_ROUTED);
    struct md_identity root=md_identity_new(0,0);
    struct md_fd_object *filtered,*observer;
    int fd,other;
    assert(!md_network_socket_open(n,&root,family,SOCK_RAW,protocol,&filtered,&fd));
    assert(!md_network_socket_open(n,&root,family,SOCK_RAW,protocol,&observer,&other));
    if (v6) raw6_checksum_options(filtered,&root);
    unsigned long args[6]={0,v6 ? IPPROTO_ICMPV6 : IPPROTO_RAW,v6 ? ICMP6_FILTER : ICMP_FILTER};
    unsigned char mask[sizeof(struct icmp6_filter)]={0};
    size_t size=v6 ? sizeof(mask) : sizeof(struct icmp_filter);
    mask[size-1]=0x80;
    assert(!md_network_socket_call(filtered,&root,SYS_setsockopt,args,mask,size,size,1,NULL,NULL,NULL));
    mask[0]=1|(1<<3);
    assert(!md_network_socket_call(filtered,&root,SYS_setsockopt,args,mask,1,1,1,NULL,NULL,NULL));
    memset(mask,0,sizeof(mask));
    assert(md_network_socket_call(filtered,&root,SYS_getsockopt,args,mask,1,0,1,NULL,NULL,NULL)==1);
    assert(mask[0]==(1|(1<<3)));
    assert(md_network_socket_call(filtered,&root,SYS_getsockopt,args,mask,sizeof(mask),0,1,NULL,NULL,NULL)==(long)size);
    assert(mask[size-1]==0x80);
    struct md_network_interface *lo=md_network_interface_find(n,1,NULL);
    struct md_ip_address addr=md_ip_loopback(family);
    unsigned char packet[32]={0x46,0,0,32,0,0,0,0,64,IPPROTO_ICMP};
    memcpy(packet+12,addr.bytes,4);
    memcpy(packet+16,addr.bytes,4);
    /* The IPv4 mask ends at 31. Type 32 must not alias bit zero. */
    const unsigned char types[]={3,32};
    for (unsigned i=0;i<sizeof(types);i++) {
        unsigned type=types[i];
        packet[24]=type;
        if (v6) md_network_raw6_observe(n,lo,addr,addr,protocol,64,packet+24,8);
        else md_network_raw4_observe(n,lo,packet,sizeof(packet));
        unsigned char data[512];
        assert(recv(other,data,sizeof(data),MSG_DONTWAIT)>0);
        ssize_t count=recv(fd,data,sizeof(data),MSG_DONTWAIT);
        if (type==3) assert(count==-1 && errno==EAGAIN);
        else assert(count>0);
    }
    close(fd); close(other);
    md_fd_object_release(filtered); md_fd_object_release(observer);
    md_identity_release(&root); md_network_namespace_release(n);
}
static void raw_bindings(void) {
    struct md_network_namespace *n=md_network_namespace_new(NULL,MD_NETWORK_ROUTED);
    struct md_network_namespace *child=md_network_namespace_copy(n,NULL);
    struct md_identity root=md_identity_new(0,0),user=md_identity_new(1000,1000);
    struct md_fd_object *socket=NULL; int fd=-1;
    assert(md_network_socket_open(n,&user,AF_INET6,SOCK_RAW,IPPROTO_ICMPV6,&socket,&fd)==-EPERM);
    assert(!md_network_socket_open(n,&root,AF_INET6,SOCK_RAW,IPPROTO_ICMPV6,&socket,&fd));
    unsigned index;
    assert(!md_network_interface_add(n,MD_LINK_VETH,"raw0",&index));
    struct md_network_interface *link=md_network_interface_find(n,index,NULL);
    link->info.flags|=IFF_UP; md_network_interface_up(link);
    unsigned long args[6]={0,SOL_SOCKET,SO_BINDTODEVICE}; char name[IFNAMSIZ]="raw0";
    assert(!md_network_socket_call(socket,&root,SYS_setsockopt,args,name,sizeof(name),5,1,NULL,NULL,NULL));
    assert(md_network_socket_call(socket,&user,SYS_setsockopt,args,name,sizeof(name),0,1,NULL,NULL,NULL)==-EPERM);
    struct md_inet_address local={.ip=link->addresses[0].address,.scope=index};
    struct md_network_send to={0}; socklen_t length;
    struct sockaddr_storage wire=encode(local,AF_INET6,&length);
    memcpy(to.value,&wire,length); to.size=length;
    unsigned char echo[8]={128,0,0,0,0,1,0,1};
    struct md_cmsghdr control={.cmsg_len=MD_CMSG_LEN(sizeof(int))|(UINT64_C(1)<<32),
        .cmsg_level=IPPROTO_IPV6,.cmsg_type=IPV6_HOPLIMIT};
    int hops=42;
    to.control_size=MD_CMSG_SPACE(sizeof(hops));
    memcpy(to.control,&control,sizeof(control));
    memcpy(to.control+sizeof(control),&hops,sizeof(hops));
    assert(md_network_socket_call(socket,&root,SYS_sendmsg,args,echo,sizeof(echo),sizeof(echo),1,&to,NULL,NULL)==-EINVAL);
    control.cmsg_len=MD_CMSG_LEN(sizeof(hops));
    memcpy(to.control,&control,sizeof(control));
    assert(md_network_socket_call(socket,&root,SYS_sendto,args,echo,sizeof(echo),sizeof(echo),1,&to,NULL,NULL)==8);
    unsigned char data[sizeof(struct md_network_packet)+8]; unsigned replies=0;
    while (recv(fd,data,sizeof(data),MSG_DONTWAIT)>0) replies+=data[sizeof(struct md_network_packet)]==129;
    assert(replies==1);
    struct md_fd_object *connected; int peer;
    assert(!md_network_socket_open(n,&root,AF_INET6,SOCK_RAW,IPPROTO_ICMPV6,&connected,&peer));
    assert(!md_network_socket_call(connected,&root,SYS_connect,args,&wire,length,length,1,NULL,NULL,NULL));
    struct sockaddr_in6 remote={.sin6_family=AF_INET6,.sin6_scope_id=UINT32_MAX};
    assert(md_network_socket_call(connected,&root,SYS_connect,args,&remote,sizeof(remote),sizeof(remote),1,NULL,NULL,NULL)==-ENODEV);
    assert(md_network_socket_call(connected,&root,SYS_getpeername,args,&remote,sizeof(remote),0,1,NULL,NULL,NULL)==sizeof(remote));
    assert(remote.sin6_scope_id==index && IN6_ARE_ADDR_EQUAL(&remote.sin6_addr,&local.ip.v6));
    assert(md_network_socket_call(connected,&root,SYS_write,args,echo,sizeof(echo),sizeof(echo),1,NULL,NULL,NULL)==8);
    while (recv(peer,data,sizeof(data),MSG_DONTWAIT)>0) {}
    assert(!md_network_interface_move(n,index,child,NULL));
    assert(!md_network_interface_move(child,index,n,NULL));
    assert(md_network_socket_call(socket,&root,SYS_sendto,args,echo,sizeof(echo),sizeof(echo),1,&to,NULL,NULL)==-ENODEV);
    assert(md_network_socket_call(connected,&root,SYS_write,args,echo,sizeof(echo),sizeof(echo),1,NULL,NULL,NULL)==-ENODEV);
    /* A per-message destination is a fresh choice, but must not silently
     * change the interface on which the connected socket receives replies. */
    assert(md_network_socket_call(connected,&root,SYS_sendto,args,echo,sizeof(echo),sizeof(echo),1,&to,NULL,NULL)==8);
    assert(recv(peer,data,sizeof(data),MSG_DONTWAIT)==-1 && errno==EAGAIN);
    assert(!md_network_socket_call(connected,&root,SYS_connect,args,&wire,length,length,1,NULL,NULL,NULL));
    assert(md_network_socket_call(connected,&root,SYS_write,args,echo,sizeof(echo),sizeof(echo),1,NULL,NULL,NULL)==8);
    assert(recv(peer,data,sizeof(data),MSG_DONTWAIT)>0);
    close(peer); md_fd_object_release(connected);
    close(fd); md_fd_object_release(socket); md_identity_release(&root); md_identity_release(&user);
    md_network_namespace_release(child); md_network_namespace_release(n);
    puts("PASS ICMPv6: capability custody, local echo and retired device binding");
}
static int hops_received(int fd) {
    char byte; union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control;
    struct iovec iov={&byte,1};
    struct msghdr message={.msg_iov=&iov,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control)};
    ready(fd); assert(recvmsg(fd,&message,0)==1);
    struct cmsghdr *c=CMSG_FIRSTHDR(&message);
    assert(c && c->cmsg_level==IPPROTO_IPV6 && c->cmsg_type==IPV6_HOPLIMIT);
    int value; memcpy(&value,CMSG_DATA(c),sizeof(value)); return value;
}
static void raw_reply(int family) {
    struct md_network_namespace *n=md_network_namespace_new(NULL,MD_NETWORK_ROUTED);
    struct md_identity root=md_identity_new(0,0);
    struct md_fd_object *socket; int fd;
    assert(!md_network_socket_open(n,&root,family,SOCK_RAW,IPPROTO_UDP,&socket,&fd));
    struct md_inet_address from={.ip=md_ip_loopback(family),.port=htons(311)},to={.ip=from.ip,.port=htons(312)};
    const unsigned char body[]={1,2,3,4,5};
    for (unsigned i=0;i<2;++i) {
        size_t bytes=i ? sizeof(body) : 0;
        pthread_mutex_lock(&n->fabric->lock);
        struct md_network_interface *link=md_network_local_interface(n,to.ip,1);
        assert(link);
        allocation_budget=0;
        if (family==AF_INET) md_network_raw4_reply(n,link,&from,&to,body,bytes);
        else md_network_raw6_reply(n,link,&from,&to,body,bytes);
        allocation_budget=-1;
        pthread_mutex_unlock(&n->fabric->lock);
        struct { struct md_network_packet envelope; unsigned char data[64]; } packet;
        size_t header=family==AF_INET ? 20 : 0;
        size_t length=sizeof(struct udphdr)+bytes;
        assert(recv(fd,&packet,sizeof(packet),MSG_DONTWAIT)==(ssize_t)(sizeof(packet.envelope)+header+length));
        struct udphdr udp; memcpy(&udp,packet.data+header,sizeof(udp));
        assert(udp.source==from.port && udp.dest==to.port && ntohs(udp.len)==length);
        assert(!memcmp(packet.data+header+sizeof(udp),body,bytes));
        if (family==AF_INET) assert(!udp.check && check_sum(0,packet.data,header)==65535);
        else {
            unsigned sum=check_sum(IPPROTO_UDP+length,from.ip.bytes,16);
            sum=check_sum(sum,to.ip.bytes,16);
            assert(udp.check && check_sum(sum,packet.data,length)==65535);
        }
    }
    close(fd); md_fd_object_release(socket);
    md_identity_release(&root); md_network_namespace_release(n);
}
static void raw_datagrams(int family) {
    struct md_network_namespace *n=md_network_namespace_new(NULL,MD_NETWORK_ROUTED);
    struct md_identity root=md_identity_new(0,0);
    struct md_fd_object *raw,*server,*client; int r,s,c;
    assert(!md_network_socket_open(n,&root,family,SOCK_RAW,IPPROTO_UDP,&raw,&r));
    struct md_fd_object *observer,*other; int copy,unmatched;
    assert(!md_network_socket_open(n,&root,family,SOCK_RAW,IPPROTO_UDP,&observer,&copy));
    assert(!md_network_socket_open(n,&root,family,SOCK_RAW,family==AF_INET ? IPPROTO_ICMP : IPPROTO_ICMPV6,
        &other,&unmatched));
    assert(!md_network_endpoint_open(n,0,family,SOCK_DGRAM,0,&server,&s));
    assert(!md_network_endpoint_open(n,0,family,SOCK_DGRAM,0,&client,&c));
    socklen_t size;
    struct sockaddr_storage local=encode((struct md_inet_address){.ip=md_ip_loopback(family)},family,&size);
    assert(!md_network_endpoint_bind(server,s,&root,(void *)&local,size));
    assert(!md_network_endpoint_bind(client,c,&root,(void *)&local,size));
    struct sockaddr_storage source,target;
    assert(!md_network_endpoint_name(client,c,0,&source,&size));
    struct md_inet_address from,to;
    assert(!md_inet_decode((void *)&source,size,&from));
    assert(!md_network_endpoint_name(server,s,0,&target,&size));
    assert(!md_inet_decode((void *)&target,size,&to));
    unsigned long args[6]={0,IPPROTO_IPV6,IPV6_CHECKSUM}; int offset=6;
    if (family==AF_INET6)
        assert(!md_network_socket_call(raw,&root,SYS_setsockopt,args,&offset,sizeof(offset),sizeof(offset),1,NULL,NULL,NULL));
    struct { struct udphdr header; char data[4]; } packet={
        .header={.source=from.port,.dest=to.port,.len=htons(12)},.data={'p','i','n','g'}};
    struct md_network_send destination={.size=size}; memcpy(destination.value,&target,size);
    assert(md_network_socket_call(raw,&root,SYS_sendto,args,&packet,sizeof(packet),sizeof(packet),1,
        &destination,NULL,NULL)==sizeof(packet));
    struct sockaddr_storage peer=receive_packet(server,s,&size);
    struct md_inet_address actual;
    assert(!md_inet_decode((void *)&peer,size,&actual) && md_inet_equal(&actual,&from));
    unsigned char data[sizeof(struct md_network_packet)+48];
    size_t header=sizeof(struct md_network_packet)+(family==AF_INET ? 20 : 0);
    ready(r); assert(recv(r,data,sizeof(data),0)==(ssize_t)(header+12));
    assert(!memcmp(data+header+8,"ping",4));
    struct md_network_packet first;
    memcpy(&first,data,sizeof(first));
    assert(first.ip.interface && first.ip.hops>0 && first.arrival.tv_sec>0);
    assert(!memcmp(first.ip.source,from.ip.bytes,md_ip_size(from.ip)));
    assert(!memcmp(first.ip.destination,to.ip.bytes,md_ip_size(to.ip)));
    if (family==AF_INET) assert(first.ip.local4==to.ip.v4);
    struct { struct md_network_packet envelope; unsigned char bytes[32]; } second;
    assert(recv(copy,&second,sizeof(second),MSG_DONTWAIT)==(ssize_t)(header+12));
    assert(second.envelope.arrival.tv_sec==first.arrival.tv_sec && second.envelope.arrival.tv_nsec==first.arrival.tv_nsec);
    assert(!memcmp(second.bytes,data+sizeof(first),header+12-sizeof(first)));
    assert(recv(unmatched,&second,sizeof(second),MSG_DONTWAIT)==-1 && errno==EAGAIN);
    close(copy); close(unmatched);
    md_fd_object_release(observer); md_fd_object_release(other);
    send_packet(server,s,&peer,size);
    peer=receive_packet(client,c,&size);
    assert(!md_inet_decode((void *)&peer,size,&actual) && md_inet_equal(&actual,&to));
    ready(r); assert(recv(r,data,sizeof(data),0)==(ssize_t)(header+12));
    struct udphdr reply; memcpy(&reply,data+header,sizeof(reply));
    assert(reply.source==to.port && reply.dest==from.port && !memcmp(data+header+8,"ping",4));
    /* A raw sender may include extra IP payload outside the UDP length. */
    if (family==AF_INET6) {
        offset=-1;
        assert(!md_network_socket_call(raw,&root,SYS_setsockopt,args,&offset,sizeof(offset),sizeof(offset),1,NULL,NULL,NULL));
        unsigned sum=check_sum(IPPROTO_UDP+sizeof(packet),from.ip.bytes,16);
        sum=check_sum(sum,to.ip.bytes,16);
        packet.header.check=htons((uint16_t)~check_sum(sum,(const unsigned char *)&packet,sizeof(packet)));
        if (!packet.header.check) packet.header.check=UINT16_MAX;
    }
    unsigned char padded[sizeof(packet)+3];
    memcpy(padded,&packet,sizeof(packet)); memcpy(padded+sizeof(packet),"pad",3);
    assert(md_network_socket_call(raw,&root,SYS_sendto,args,padded,sizeof(padded),sizeof(padded),1,
        &destination,NULL,NULL)==sizeof(padded));
    ready(s); assert(recv(s,data,sizeof(data),0)==4 && !memcmp(data,"ping",4));
    ready(r); assert(recv(r,data,sizeof(data),0)==(ssize_t)(header+sizeof(padded)));
    assert(!memcmp(data+header,padded,sizeof(padded)));
    close(r); close(s); close(c);
    md_fd_object_release(raw); md_fd_object_release(server); md_fd_object_release(client);
    md_identity_release(&root); md_network_namespace_release(n);
}
static void transport_policy(void) {
    struct md_network_profile profile={.policy=MD_NETWORK_BRIDGE};
    struct md_network_launch launch={0};
    assert(!md_network_launch_open(&profile,NULL,&launch));
    for (unsigned i=0;i<launch.space->route_count;++i) if (launch.space->routes[i].destination.family==AF_INET6)
        launch.space->routes[i].metrics=(struct md_network_route_metrics){.mtu=1440,.hops=37};
    struct md_identity root=md_identity_new(0,0);
    for (unsigned tcp=0;tcp<2;++tcp) {
        int type=tcp ? SOCK_STREAM : SOCK_DGRAM;
        struct md_fd_object *client; int fd;
        assert(!md_network_endpoint_open(launch.space,0,AF_INET6,type,0,&client,&fd));
        struct sockaddr_in6 logical={.sin6_family=AF_INET6,.sin6_port=htons(12345)};
        assert(inet_pton(AF_INET6,"2001:db8::1",&logical.sin6_addr)==1);
        assert(!md_network_endpoint_prepare(client,fd,(void *)&logical,sizeof(logical),NULL,NULL,NULL));
        int server=socket(AF_INET6,type|SOCK_CLOEXEC,0); assert(server>=0);
        struct sockaddr_in6 native={.sin6_family=AF_INET6,.sin6_addr=IN6ADDR_LOOPBACK_INIT};
        assert(!bind(server,(void *)&native,sizeof(native)));
        socklen_t size=sizeof(native); assert(!getsockname(server,(void *)&native,&size));
        int one=1;
        if (tcp) assert(!listen(server,4));
        else assert(!setsockopt(server,IPPROTO_IPV6,IPV6_RECVHOPLIMIT,&one,sizeof(one)));
        assert(!connect(fd,(void *)&native,sizeof(native)));
        assert(!md_network_endpoint_connected(client,fd,(void *)&logical,sizeof(logical)));
        uint64_t scope; uint32_t requested[2]={1280},current[2];
        assert(!md_network_parameter_scope(launch.space,MD_NET_IPV6_MTU,"eth0",&scope));
        assert(!md_network_parameter_read(launch.space,MD_NET_IPV6_MTU,scope,current));
        assert(md_network_parameter_write(launch.space,MD_NET_IPV6_MTU,scope,requested)==-EBUSY);
        uint32_t unchanged[2];
        assert(!md_network_parameter_read(launch.space,MD_NET_IPV6_MTU,scope,unchanged) && unchanged[0]==current[0]);
        int value=0; size=sizeof(value);
        assert(!md_network_endpoint_sockopt(client,fd,&root,0,IPPROTO_IPV6,IPV6_MTU,&value,&size) && value==1440);
        if (tcp) {
            ready(server); int peer=accept(server,NULL,NULL); assert(peer>=0);
            size=sizeof(value); assert(!getsockopt(fd,IPPROTO_TCP,TCP_MAXSEG,&value,&size) && value<=1380);
            assert(send(fd,"x",1,0)==1); ready(peer); char byte; assert(recv(peer,&byte,1,0)==1);
            close(peer);
        } else {
            assert(!setsockopt(fd,IPPROTO_IPV6,IPV6_DONTFRAG,&one,sizeof(one)));
            char bytes[1450]={0};
            assert(send(fd,bytes,sizeof(bytes),0)==-1 && errno==EMSGSIZE);
            assert(send(fd,"x",1,0)==1 && hops_received(server)==37);
            value=41; size=sizeof(value);
            assert(!md_network_endpoint_sockopt(client,fd,&root,1,IPPROTO_IPV6,IPV6_UNICAST_HOPS,&value,&size));
            assert(!md_network_endpoint_prepare(client,fd,(void *)&logical,sizeof(logical),NULL,NULL,NULL));
            assert(send(fd,"x",1,0)==1 && hops_received(server)==41);
            value=-1;
            assert(!md_network_endpoint_sockopt(client,fd,&root,1,IPPROTO_IPV6,IPV6_UNICAST_HOPS,&value,&size));
            assert(send(fd,"x",1,0)==1 && hops_received(server)==37);
            value=1280;
            assert(!md_network_endpoint_sockopt(client,fd,&root,1,IPPROTO_IPV6,IPV6_MTU,&value,&size));
            assert(send(fd,bytes,1300,0)==-1 && errno==EMSGSIZE);
            value=0;
            assert(!md_network_endpoint_sockopt(client,fd,&root,1,IPPROTO_IPV6,IPV6_MTU,&value,&size));
            assert(send(fd,bytes,1300,0)==1300); ready(server);
            assert(recv(server,bytes,sizeof(bytes),0)==1300);
        }
        close(fd); close(server); md_fd_object_release(client);
        assert(!md_network_parameter_write(launch.space,MD_NET_IPV6_MTU,scope,requested));
        assert(!md_network_parameter_write(launch.space,MD_NET_IPV6_MTU,scope,current));
    }
    md_identity_release(&root); md_network_launch_close(&launch);
    puts("PASS IPv6 route transport: native UDP MTU/hops, application override/reset and TCP MSS without payload mediation");
}
void test_network_ipv6(void) {
    packet_scope();
    scoped_binding();
    transport_policy();
    literals(); policy(); temporary_addresses(); raw_bindings();
    raw_device_options(AF_INET); raw_device_options(AF_INET6);
    raw_icmp_filters(AF_INET); raw_icmp_filters(AF_INET6);
    raw_datagrams(AF_INET); raw_datagrams(AF_INET6);
    raw_reply(AF_INET); raw_reply(AF_INET6);
    for (unsigned tcp=0;tcp<2;++tcp) for (unsigned v6=0;v6<2;++v6) {
        endpoint_device_lifetime(v6 ? AF_INET6 : AF_INET,tcp ? SOCK_STREAM : SOCK_DGRAM);
        exchange(v6 ? AF_INET6 : AF_INET,tcp ? SOCK_STREAM : SOCK_DGRAM);
    }
    puts("PASS IPv6: literal grammar, scoped policy, proc, IPv6-only defaults and dual-stack TCP/UDP round trips");
}
