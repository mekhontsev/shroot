#define _GNU_SOURCE
#include "network_launch.h"
#include "guest_identity.h"
#include "network_internal.h"
#include "network_endpoint.h"
#include "network_flow.h"
#include "network_stack.h"
#include "network_filter.h"
#include "network_forward.h"
#include "network_nft.h"
#include "network_nft_objects.h"
#include "network_nft_expression.h"
#include <assert.h>
#include "test_netlink_reply.h"
#include "test_network_fixture.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/if.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static unsigned reserve(int *fd) {
    *fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0); assert(*fd>=0);
    struct sockaddr_in a={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    assert(!bind(*fd,(void *)&a,sizeof(a)));
    socklen_t size=sizeof(a); assert(!getsockname(*fd,(void *)&a,&size));
    return ntohs(a.sin_port);
}
static struct md_network_profile bridge(void) {
    struct md_network_profile p={0};
    assert(!md_network_profile_add(&p,"--network","bridge")); return p;
}
static void parsing(void) {
    struct md_network_profile p={0};
    assert(!md_network_profile_validate(&p) && !md_network_profile_arguments(&p,NULL));
    assert(md_network_profile_option("--network-stack"));
    assert(md_network_profile_add(&p,"--network-stack","unknown")==-EINVAL);
    assert(!md_network_profile_add(&p,"--network-stack","packet"));
    const char *reason=NULL;
    assert(md_network_profile_check(&p,&reason)==-EINVAL && strstr(reason,"--network-stack packet"));
    assert(md_network_profile_add(&p,"--network-stack","auto")==-EEXIST);
    assert(!md_network_profile_add(&p,"-p","127.0.0.1:8080:80/tcp"));
    assert(md_network_profile_validate(&p)==-EINVAL);
    assert(!md_network_profile_add(&p,"--network","bridge"));
    assert(!md_network_profile_add(&p,"--publish","8080:53/udp"));
    assert(!md_network_profile_add(&p,"--dns","192.0.2.53"));
    assert(!md_network_profile_validate(&p));
    assert(md_network_profile_add(&p,"-p","8080:81/tcp")==-EADDRINUSE);
    assert(md_network_profile_add(&p,"--network","host")==-EEXIST);
    assert(md_network_profile_add(&p,"--dns","127.0.0.53")==-EADDRNOTAVAIL);
    assert(md_network_profile_add(&p,"--dns","::ffff:127.0.0.53")==-EADDRNOTAVAIL);
    assert(md_network_profile_add(&p,"--dns","::ffff:e000:1")==-EADDRNOTAVAIL);
    assert(md_network_profile_add(&p,"--dns","::ffff:0:0")==-EADDRNOTAVAIL);
    assert(md_network_profile_add(&p,"--dns","010.0.0.53")==-EINVAL);
    assert(md_network_profile_add(&p,"--dns","::ffff:192.0.02.53")==-EINVAL);
    assert(md_network_profile_add(&p,"--dns","192.0.2.53")==-EEXIST);
    assert(md_network_profile_add(&p,"--dns","::ffff:c000:235")==-EEXIST);
    assert(!md_network_profile_add(&p,"--dns","::ffff:192.0.2.54"));
    assert(md_network_profile_add(&p,"--dns","192.0.2.54")==-EEXIST);
    assert(md_network_profile_add(&p,"--ip","10.88.0.042")==-EINVAL);
    assert(md_network_profile_add(&p,"--subnet","010.88.0.0/24")==-EINVAL);
    assert(md_network_profile_add(&p,"--gateway","10.88.00.1")==-EINVAL);
    assert(md_network_profile_add(&p,"-p","127.0.0.01:80:80")==-EINVAL);
    assert(md_network_profile_add(&p,"-p","[::ffff:127.0.0.1]:80:80")==-EADDRNOTAVAIL);
    const char *bad[]={"80","0:80","80:0","65536:80","1:999999999999999",":80","80:",
        "127.0.0.256:80:80","127.0.0:80:80","127.0.0.1.:80:80","1:2/sctp","[:::1]:80:80","-1:80","1:2/udp/extra"};
    for (unsigned i=0;i<sizeof(bad)/sizeof(*bad);++i) assert(md_network_profile_add(&p,"-p",bad[i])<0);
    char *args[2*(2+MD_NETWORK_PUBLICATIONS_MAX+MD_NETWORK_DNS_MAX)];
    unsigned count=md_network_profile_arguments(&p,args);
    assert(count==md_network_profile_arguments(&p,NULL));
    struct md_network_profile copy={0};
    for (unsigned i=0;i<count;i+=2) assert(!md_network_profile_add(&copy,args[i],args[i+1]));
    assert(!md_network_profile_validate(&copy) && copy.count==p.count && copy.dns_count==p.dns_count);
    assert(copy.packet_mode);
    struct md_network_launch launch={0};
    p=bridge();
    assert(!md_network_profile_add(&p,"--network-stack","auto"));
    assert(!md_network_launch_open(&p,NULL,&launch) && !launch.space->stack && !launch.gateway->stack);
    md_network_launch_close(&launch);
    p=bridge();
    assert(!md_network_profile_add(&p,"--network-stack","packet"));
    assert(!md_network_launch_open(&p,NULL,&launch) && launch.space->stack && launch.gateway->stack);
    struct md_network_namespace *child=md_network_namespace_copy(launch.space,NULL);
    assert(child && child->stack && !child->publish_ports);
    md_network_namespace_release(child);
    md_network_launch_close(&launch);
    p=(struct md_network_profile){0};
    assert(!md_network_profile_add(&p,"--network","routed"));
    assert(!md_network_profile_add(&p,"--network-stack","packet"));
    assert(!md_network_launch_open(&p,NULL,&launch));
    struct md_filter_packet request={.destination=md_ip_v4(htonl(0xc0000201)),
        .destination_port=htons(80),.protocol=IPPROTO_TCP,.state=8};
    struct md_network_flow_path path;
    assert(!md_network_flow_route(launch.space,&request,0,0,&path));
    assert(path.packet_space==launch.space->inode && path.packet_policy && path.mediated);
    assert(path.packet_output==md_network_interface_find(launch.space,0,"eth0")->info.index);
    assert(md_network_stack_send_ip(launch.space,path.packet_output,(unsigned char[20]){0x45},20)==-ENETUNREACH);
    md_network_launch_close(&launch);
    assert(copy.dns_count==2 && !strcmp(copy.dns[1],"::ffff:192.0.2.54"));
    assert(copy.ports[0].host==htons(8080) && copy.ports[0].guest==htons(80));
    puts("PASS launch network grammar, conflicts, DNS and argument round trip");
}
static void routes(void) {
    struct md_network_launch a={0},b={0};
    struct md_network_profile p={0};
    assert(!md_network_launch_open(&p,NULL,&a) && !a.space && !a.gateway);
    assert(!md_network_profile_add(&p,"--network","none"));
    assert(!md_network_launch_open(&p,NULL,&a));
    assert(md_network_endpoint_enabled(a.space) && a.space->count==1 && !a.gateway);
    struct md_filter_packet packet={.destination=md_ip_v4(htonl(0xc0000201)),.destination_port=htons(80),.protocol=6};
    struct md_network_flow_path path;
    assert(md_network_flow_route(a.space,&packet,0,0,&path)==-ENETUNREACH);
    packet.destination=md_ip_v4(htonl(INADDR_LOOPBACK));
    assert(!md_network_flow_route(a.space,&packet,0,0,&path) && path.destination==a.space->inode && !path.mediated);
    md_network_launch_close(&a);
    p=bridge();
    assert(!md_network_launch_open(&p,NULL,&a));
    assert(!md_network_launch_open(&p,NULL,&b));
    assert(a.space->fabric!=b.space->fabric && a.space->mode==MD_NETWORK_PRIVATE);
    assert(a.space->count==2 && a.gateway->count==4);
    packet=(struct md_filter_packet){.destination=md_ip_v4(htonl(0xc0000201)),.destination_port=htons(80),.protocol=6};
    assert(!md_network_flow_route(a.space,&packet,0,0,&path));
    assert(!path.mediated && !path.destination && packet.source.v4==htonl(0x0a580002));
    for (unsigned ipv6=0;ipv6<2;++ipv6) {
        struct md_network_family_config config;
        assert(!md_network_profile_family(&p,ipv6 ? AF_INET6 : AF_INET,&config));
        struct md_network_interface *input=md_network_local_interface(a.gateway,config.gateway,1);
        assert(input);
        packet=(struct md_filter_packet){.source=config.address,.source_port=htons(32000),
            .destination_port=htons(443),.protocol=IPPROTO_TCP,.state=8};
        assert(!md_network_profile_ip(ipv6 ? "2001:db8::1" : "192.0.2.1",&packet.destination));
        assert(!md_network_flow_route(a.gateway,&packet,1,input->info.index,&path));
        assert(!path.destination && packet.input==input->info.index && packet.output!=input->info.index);
        int forwarded=0;
        for (unsigned i=0;i<path.count;++i) forwarded|=path.steps[i].hook==NF_INET_FORWARD;
        assert(forwarded);
    }
    struct md_fd_object *sa=NULL,*sb=NULL; int fa=-1,fb=-1;
    struct md_identity identity=md_identity_new(0,0);
    struct sockaddr_in local={.sin_family=AF_INET,.sin_port=htons(80)};
    assert(!md_network_endpoint_open(a.space,0,AF_INET,SOCK_STREAM,0,&sa,&fa));
    assert(!md_network_endpoint_open(b.space,0,AF_INET,SOCK_STREAM,0,&sb,&fb));
    assert(!md_network_endpoint_bind(sa,fa,&identity,(void *)&local,sizeof(local)));
    assert(!md_network_endpoint_bind(sb,fb,&identity,(void *)&local,sizeof(local)));
    close(fa); close(fb); md_fd_object_release(sa); md_fd_object_release(sb);
    md_identity_release(&identity);
    md_network_launch_close(&a); md_network_launch_close(&b);
    puts("PASS host no-op, offline loopback, private bridge and unmediated outbound flow");
}
static void routed_connect(int listening) {
    struct md_network_profile p={.policy=MD_NETWORK_BACKEND_ROUTED,.packet_mode=1};
    struct md_network_launch launch={0};
    assert(!md_network_launch_open(&p,NULL,&launch));
    int held,fd;
    struct sockaddr_in local={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK),
        .sin_port=htons(reserve(&held))};
    if (listening) assert(!listen(held,1));
    struct md_fd_object *client;
    assert(!md_network_endpoint_open(launch.space,0,AF_INET,SOCK_STREAM,0,&client,&fd));
    struct sockaddr_storage destination; socklen_t length;
    assert(!md_network_endpoint_prepare(client,fd,(void *)&local,sizeof(local),NULL,&destination,&length));
    assert(!connect(fd,(void *)&destination,length));
    assert(!md_network_endpoint_connected(client,fd,(void *)&local,sizeof(local)));
    struct pollfd ready={.events=POLLIN};
    if (md_network_endpoint_connect_result(client,&ready.fd)==-EINPROGRESS) {
        /* EVENT_WAIT: the native endpoint admits or refuses this virtual SYN. */
        assert(ready.fd>=0 && poll(&ready,1,2000)==1);
    }
    assert(md_network_endpoint_connect_result(client,NULL)==(listening ? 0 : -ECONNREFUSED));
    if (listening) {
        int accepted=accept(held,NULL,NULL);
        assert(accepted>=0 && send(fd,"a",1,MSG_NOSIGNAL)==1);
        ready.fd=accepted;
        /* EVENT_WAIT: the bytes reach the same accepted native stream. */
        char value;
        assert(poll(&ready,1,2000)==1 && recv(accepted,&value,1,0)==1 && value=='a');
        close(accepted);
    }
    close(held); close(fd); md_fd_object_release(client);
    md_network_launch_close(&launch);
}
static void stream_lifetime(int packet) {
    struct md_network_profile p={.packet_mode=packet};
    assert(!md_network_profile_add(&p,"--network","none"));
    struct md_network_launch launch={0};
    assert(!md_network_launch_open(&p,NULL,&launch));
    struct md_network_namespace *n=launch.space;
    struct md_identity root=md_identity_new(0,0);
    struct md_fd_object *server,*client,*connection;
    int listener,fd;
    struct sockaddr_in addr={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK),.sin_port=htons(8080)};
    assert(!md_network_endpoint_open(n,0,AF_INET,SOCK_STREAM,0,&server,&listener));
    assert(!md_network_endpoint_bind(server,listener,&root,(void *)&addr,sizeof(addr)));
    assert(!md_network_endpoint_listen(server,listener,1));
    assert(!md_network_endpoint_open(n,0,AF_INET,SOCK_STREAM,0,&client,&fd));
    /* Device binding also selects the ordinary relay in automatic mode. */
    assert(!md_network_endpoint_device_set(client,&root,"lo"));
    struct sockaddr_storage destination; socklen_t length;
    assert(!md_network_endpoint_prepare(client,fd,(void *)&addr,sizeof(addr),NULL,&destination,&length));
    assert(!connect(fd,(void *)&destination,length));
    assert(!md_network_endpoint_connected(client,fd,(void *)&addr,sizeof(addr)));
    struct pollfd ready={.fd=listener,.events=POLLIN};
    /* EVENT_WAIT: accept, then remove the listening endpoint before replying. */
    assert(poll(&ready,1,2000)==1);
    int peer=accept(listener,NULL,NULL);
    assert(peer>=0 && !md_network_endpoint_accept(server,peer,&connection));
    close(listener); md_fd_object_release(server);
    assert(send(peer,"!",1,MSG_NOSIGNAL)==1);
    ready.fd=fd;
    char byte;
    /* EVENT_WAIT: the accepted stream survives listener retirement. */
    assert(poll(&ready,1,2000)==1 && recv(fd,&byte,1,0)==1 && byte=='!');
    /* Give the relay its close notification before it can read the last byte. */
    pthread_mutex_lock(&n->fabric->lock);
    assert(md_network_forward_endpoint_active(n,client));
    assert(send(fd,"x",1,MSG_NOSIGNAL)==1);
    close(fd);
    md_network_forward_endpoint_closed(n,client);
    pthread_mutex_unlock(&n->fabric->lock);
    md_fd_object_release(client);
    ready.fd=peer;
    /* EVENT_WAIT: a close must forward all queued bytes before EOF. */
    assert(poll(&ready,1,2000)==1 && recv(peer,&byte,1,0)==1 && byte=='x');
    assert(poll(&ready,1,2000)==1 && !recv(peer,&byte,1,0));
    close(peer); md_fd_object_release(connection);
    md_identity_release(&root); md_network_launch_close(&launch);
    printf("PASS TCP relay (%s): listener retirement and sender close preserve accepted stream data\n",
        packet ? "packet" : "auto");
}
static void routed_ports(void) {
    routed_connect(0);
    routed_connect(1);
    struct md_network_profile p={0};
    assert(!md_network_profile_add(&p,"--network","routed"));
    struct md_network_launch guest={0},published={0};
    assert(!md_network_launch_open(&p,NULL,&guest));
    struct md_identity root=md_identity_new(0,0),user=md_identity_new(1000,1000);
    int held,fd,other;
    struct sockaddr_in local={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK),
        .sin_port=htons(reserve(&held))};
    struct md_fd_object *server,*client;
    assert(!md_network_endpoint_open(guest.space,0,AF_INET,SOCK_STREAM,0,&server,&fd));
    assert(!md_network_endpoint_bind(server,fd,&root,(void *)&local,sizeof(local)));
    assert(!md_network_endpoint_listen(server,fd,1));
    assert(!md_network_endpoint_open(guest.space,0,AF_INET,SOCK_STREAM,0,&client,&other));
    assert(md_network_endpoint_bind(client,other,&root,(void *)&local,sizeof(local))==-EADDRINUSE);
    struct sockaddr_storage destination; socklen_t length;
    assert(!md_network_endpoint_prepare(client,other,(void *)&local,sizeof(local),NULL,&destination,&length));
    assert(!connect(other,(void *)&destination,length));
    struct pollfd ready={.fd=fd,.events=POLLIN};
    /* EVENT_WAIT: the guest listener, not a native peer, must receive the connection. */
    assert(poll(&ready,1,2000)==1 && (ready.revents&POLLIN));
    int accepted=accept(fd,NULL,NULL); assert(accepted>=0);
    close(accepted); close(other); md_fd_object_release(client);
    assert(!md_network_profile_add(&p,"--publish","auto"));
    char *args[4];
    assert(md_network_profile_arguments(&p,NULL)==4 && md_network_profile_arguments(&p,args)==4);
    struct md_network_profile copy={0};
    for (unsigned i=0;i<4;i+=2) assert(!md_network_profile_add(&copy,args[i],args[i+1]));
    assert(!md_network_launch_open(&copy,NULL,&published));
    assert(!md_network_endpoint_open(published.space,0,AF_INET,SOCK_STREAM,0,&client,&other));
    assert(md_network_endpoint_bind(client,other,&root,(void *)&local,sizeof(local))==-EADDRINUSE);
    close(held);
    assert(!md_network_endpoint_bind(client,other,&root,(void *)&local,sizeof(local)));
    close(other); md_fd_object_release(client);
    close(fd); md_fd_object_release(server);
    md_network_launch_close(&published);
    local.sin_port=htons(67); local.sin_addr.s_addr=INADDR_ANY;
    assert(!md_network_endpoint_open(guest.space,1000,AF_INET,SOCK_DGRAM,0,&server,&fd));
    assert(md_network_endpoint_bind(server,fd,&user,(void *)&local,sizeof(local))==-EACCES);
    assert(!md_network_endpoint_bind(server,fd,&root,(void *)&local,sizeof(local)));
    assert(!guest.space->fabric->forward);
    close(fd); md_fd_object_release(server);
    md_identity_release(&user); md_identity_release(&root);
    md_network_launch_close(&guest);
    assert(md_network_profile_add(&p,"-p","auto")==-EEXIST);
    assert(md_network_profile_add(&p,"-p","8080:80")==-EINVAL);
    p=(struct md_network_profile){0};
    assert(!md_network_profile_add(&p,"-p","auto"));
    assert(md_network_profile_validate(&p)==-EINVAL);
    assert(!md_network_profile_add(&p,"--network","bridge"));
    assert(md_network_profile_validate(&p)==-EINVAL);
    p=bridge();
    assert(!md_network_profile_add(&p,"-p","8080:80"));
    assert(md_network_profile_add(&p,"--publish","auto")==-EINVAL);
    puts("PASS routed: private TCP/UDP, guest privileges, independent host conflicts and explicit publication");
}
static void addressing(void) {
    struct md_network_profile p=bridge();
    const char *options[]={"--ip6","fd42:1234::42","--gateway","172.23.8.7","--ip","172.23.8.42",
        "--subnet","fd42:1234::/64","--subnet","172.23.8.0/24","--gateway","fd42:1234::7"};
    for (unsigned i=0;i<sizeof(options)/sizeof(*options);i+=2) {
        assert(md_network_profile_option(options[i]));
        assert(!md_network_profile_add(&p,options[i],options[i+1]));
    }
    assert(!md_network_profile_validate(&p));
    char *args[14]; assert(md_network_profile_arguments(&p,NULL)==14);
    assert(md_network_profile_arguments(&p,args)==14);
    struct md_network_profile copy={0};
    for (unsigned i=0;i<14;i+=2) assert(!md_network_profile_add(&copy,args[i],args[i+1]));
    assert(!md_network_profile_validate(&copy));
    struct md_network_launch launch={0};
    assert(!md_network_launch_open(&copy,NULL,&launch));
    for (unsigned i=0;i<2;++i) {
        struct md_network_family_config c;
        assert(!md_network_profile_family(&copy,i ? AF_INET6 : AF_INET,&c));
        assert(c.address.bytes[i ? 15 : 3]==(i ? 0x42 : 42));
        struct md_network_route_entry route;
        struct md_ip_address destination;
        assert(!md_network_profile_ip(i ? "2001:db8:42::1" : "192.0.2.1",&destination));
        assert(md_network_route_lookup(launch.space,destination,0,&route));
        assert(md_ip_equal(route.gateway,c.gateway));
        struct md_filter_packet packet={.destination=destination,.destination_port=htons(80),.protocol=6};
        struct md_network_flow_path path;
        assert(!md_network_flow_route(launch.space,&packet,0,0,&path));
        assert(!path.mediated && !path.destination && md_ip_equal(packet.source,c.address));
    }
    md_network_launch_close(&launch);
    assert(md_network_profile_add(&p,"--gateway","172.23.8.9")==-EEXIST);
    assert(md_network_profile_add(&p,"--ip","::1")==-EAFNOSUPPORT);
    assert(md_network_profile_add(&p,"--subnet","172.23.8.1/24")==-EINVAL);
    const char *invalid[][4]={{"10.0.2.0/24",NULL,NULL,NULL},{"fd6d:6473::/64",NULL,NULL,NULL},
        {"172.23.8.0/24","--ip","172.23.8.255",NULL},{"172.23.8.0/24","--ip","172.23.9.1",NULL},
        {"172.23.8.0/24","--gateway","172.23.8.0",NULL},{"127.0.0.0/8",NULL,NULL,NULL},
        {"fe80::/64",NULL,NULL,NULL},{"::ffff:192.0.2.0/120",NULL,NULL,NULL},
        {"172.23.8.0/32",NULL,NULL,NULL},{"fd42:1234::/128",NULL,NULL,NULL}};
    for (unsigned i=0;i<sizeof(invalid)/sizeof(*invalid);++i) {
        p=bridge(); assert(!md_network_profile_add(&p,"--subnet",invalid[i][0]));
        if (invalid[i][1]) assert(!md_network_profile_add(&p,invalid[i][1],invalid[i][2]));
        assert(md_network_profile_validate(&p)<0);
        assert(md_network_launch_open(&p,NULL,&launch)<0 && !launch.space && !launch.gateway);
    }
    for (unsigned i=0;i<2;++i) {
        p=bridge();
        assert(!md_network_profile_add(&p,"--subnet",i ? "fd42:1234::/127" : "172.23.8.0/31"));
        assert(!md_network_profile_validate(&p));
        assert(!md_network_launch_open(&p,NULL,&launch));
        md_network_launch_close(&launch);
    }
    p=bridge(); assert(!md_network_profile_add(&p,"--ip","10.88.0.1"));
    struct md_network_family_config c;
    assert(!md_network_profile_family(&p,AF_INET,&c) && c.gateway.bytes[3]==2);
    assert(!md_network_profile_add(&p,"--gateway","10.88.0.1"));
    assert(md_network_profile_validate(&p)==-EADDRNOTAVAIL);
    p=(struct md_network_profile){0};
    assert(!md_network_profile_add(&p,"--subnet","172.23.8.0/24"));
    assert(md_network_profile_validate(&p)==-EINVAL);
    puts("PASS launch dual-stack addressing, round trip, routes, automatic endpoints and invalid topology");
}
static void publication_ack(struct md_network_namespace *gateway) {
    /* Submit a second real port rule, asking for an ACK only at batch end:
     * the port is already reserved when encoding that ACK fails. */
    int held;
    struct sockaddr_in address={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK),
        .sin_port=htons(reserve(&held))};
    struct md_filter_rule rule=gateway->filter->rules[0];
    unsigned matches=0;
    for (unsigned i=0;i<rule.count;++i) {
        struct md_filter_expression *e=&rule.expressions[i];
        if (e->code==MD_FILTER_COMPARE && e->size==2) {
            memcpy(e->value,&address.sin_port,2); ++matches;
        }
    }
    assert(matches==1);
    _Alignas(struct nlmsghdr) unsigned char bytes[4096],reply[128];
    struct md_network_message out={.data=bytes,.capacity=sizeof(bytes)};
    const unsigned types[]={NFNL_MSG_BATCH_BEGIN,(NFNL_SUBSYS_NFTABLES<<8)|NFT_MSG_NEWRULE,NFNL_MSG_BATCH_END};
    for (unsigned i=0;i<3;++i) {
        struct nlmsghdr request={.nlmsg_seq=i+1};
        struct nfgenmsg nf={.nfgen_family=i==1 ? NFPROTO_INET : AF_UNSPEC,
            .res_id=i==0 ? htons(NFNL_SUBSYS_NFTABLES) : 0};
        assert(!md_network_message_begin(&out,&request,0,types[i],0,&nf,sizeof(nf)));
        out.message->nlmsg_flags=NLM_F_REQUEST|(i==1 ? NLM_F_CREATE : i==2 ? NLM_F_ACK : 0);
        if (i==1) {
            assert(!md_network_message_attribute(&out,NFTA_RULE_TABLE,"shroot",7));
            assert(!md_network_message_attribute(&out,NFTA_RULE_CHAIN,"publish",8));
            assert(!md_nft_emit_expressions(gateway->filter,&rule,&out));
        }
    }
    struct md_identity root=md_identity_new(0,0);
    uint32_t generation=gateway->filter->generation;
    close(held);
    assert(md_network_nft(gateway,&root,bytes,out.size,43,0,reply,0,NULL)==-EMSGSIZE);
    assert(gateway->filter->generation==generation);
    int probe=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);
    assert(probe>=0 && !bind(probe,(void *)&address,sizeof(address)));
    close(probe);
    long length=md_network_nft(gateway,&root,bytes,out.size,43,0,reply,sizeof(reply),NULL);
    struct nlmsghdr *ack=(void *)reply;
    assert(!test_netlink_ack(ack,length)->error && ack->nlmsg_seq==3);
    assert(gateway->filter->generation!=generation);
    probe=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);
    assert(probe>=0 && bind(probe,(void *)&address,sizeof(address))==-1 && errno==EADDRINUSE);
    close(probe); md_identity_release(&root);
}
static void ports(void) {
    int held=-1; unsigned number=reserve(&held);
    char text[64]; snprintf(text,sizeof(text),"127.0.0.1:%u:80/tcp",number);
    struct md_network_profile p=bridge();
    assert(!md_network_profile_add(&p,"-p",text));
    struct md_network_launch a={0},b={0};
    assert(md_network_launch_open(&p,NULL,&a)==-EADDRINUSE && !a.space && !a.gateway);
    close(held);
    assert(!md_network_launch_open(&p,NULL,&a));
    assert(md_network_launch_open(&p,NULL,&b)==-EADDRINUSE && !b.space && !b.gateway);
    struct md_filter_packet packet={.source=md_ip_v4(htonl(INADDR_LOOPBACK)),.source_port=htons(40000),
        .destination=md_ip_v4(htonl(INADDR_LOOPBACK)),.destination_port=htons(number),.protocol=6,.state=8};
    struct md_network_flow_path path;
    assert(!md_network_flow_route(a.gateway,&packet,1,0,&path));
    assert(path.mediated && path.destination==a.space->inode && packet.destination.v4==htonl(0x0a580002)
        && packet.destination_port==htons(80));
    packet=(struct md_filter_packet){.source=md_ip_v4(htonl(INADDR_LOOPBACK)),.source_port=htons(40000),
        .destination=md_ip_v4(htonl(INADDR_LOOPBACK)),.destination_port=htons(number),.protocol=6,.state=8};
    assert(!md_network_flow_route(a.gateway,&packet,0,0,&path));
    assert(path.steps[0].hook==NF_INET_LOCAL_OUT && path.destination==a.space->inode
        && packet.destination.v4==htonl(0x0a580002) && packet.destination_port==htons(80));
    const uint32_t sources[]={0x7f000001,0x7f020304,0xc0000201};
    for (unsigned i=0;i<sizeof(sources)/sizeof(*sources);++i) {
        packet=(struct md_filter_packet){.source=md_ip_v4(htonl(sources[i])),.source_port=htons(40000),
            .destination=md_ip_loopback(AF_INET),.destination_port=htons(number),.protocol=6,.state=8};
        assert(!md_network_flow_route(a.gateway,&packet,i==2,0,&path));
        assert(packet.source.v4==htonl(i==2 ? sources[i] : 0x0a580001));
        assert(path.original.source.v4==htonl(sources[i]));
        struct md_network_interface *reverse=md_network_route_find(a.space,packet.source,NULL);
        assert(reverse && !strcmp(reverse->info.name,"eth0"));
        assert(!md_network_flow_check(a.space->fabric,&path,0));
        assert(!md_network_flow_check(a.space->fabric,&path,1));
    }
    unsigned char bytes[4096]={0};
    struct md_network_message output={.data=bytes,.capacity=sizeof(bytes),.size=NLMSG_HDRLEN,.message=(void *)bytes};
    struct md_filter_rule *rule=&a.gateway->filter->rules[0];
    assert(!md_nft_emit_expressions(a.gateway->filter,rule,&output));
    const struct nlattr *list=(void *)(bytes+NLMSG_HDRLEN);
    struct md_filter_rule roundtrip={0};
    assert(!md_nft_expressions(a.gateway->filter,a.gateway->filter->tables[0].handle,&roundtrip,
        list+1,list->nla_len-sizeof(*list)));
    assert(roundtrip.count==rule->count && !memcmp(roundtrip.expressions,rule->expressions,
        rule->count*sizeof(*rule->expressions)));
    free(roundtrip.wire);
    publication_ack(a.gateway);
    md_network_launch_close(&a);
    assert(!md_network_launch_open(&p,NULL,&b));
    md_network_launch_close(&b);
    p=bridge();
    snprintf(text,sizeof(text),"0.0.0.0:%u:80/tcp",number);
    assert(!md_network_profile_add(&p,"-p",text));
    assert(!md_network_launch_open(&p,NULL,&a));
    struct md_network_interface *inside=md_network_interface_find(a.space,0,"eth0");
    struct md_network_interface *port=md_network_interface_find(a.gateway,inside->peer,NULL);
    struct md_filter_packet reflect={.source=md_ip_v4(htonl(0x0a580002)),.source_port=htons(40000),
        .destination=md_ip_v4(htonl(0x0a580001)),.destination_port=htons(number),.protocol=6,.state=8};
    packet=reflect;
    assert(md_network_flow_route(a.space,&packet,0,0,&path)==-EACCES);
    port->hairpin=1; packet=reflect;
    assert(!md_network_flow_route(a.space,&packet,0,0,&path));
    assert(path.mediated && path.destination==a.space->inode);
    assert(!md_network_flow_check(a.space->fabric,&path,0));
    assert(!md_network_flow_check(a.space->fabric,&path,1));
    port->hairpin=0;
    assert(md_network_flow_check(a.space->fabric,&path,0)==-EACCES);
    assert(md_network_flow_check(a.space->fabric,&path,1)==-EACCES);
    md_network_launch_close(&a);
    puts("PASS launch NAT, typed nft round trip, occupied-port rollback and release");
}
static void partial_rollback(void) {
    int first=-1,last=-1;
    unsigned available=reserve(&first),occupied=reserve(&last);
    char ports[2][64];
    snprintf(ports[0],sizeof(ports[0]),"127.0.0.1:%u:80",available);
    snprintf(ports[1],sizeof(ports[1]),"127.0.0.1:%u:81",occupied);
    struct md_network_profile p=bridge();
    for (unsigned i=0;i<2;++i) assert(!md_network_profile_add(&p,"-p",ports[i]));
    close(first);
    struct md_network_launch launch={0};
    assert(md_network_launch_open(&p,NULL,&launch)==-EADDRINUSE && !launch.space && !launch.gateway);
    first=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0); assert(first>=0);
    struct sockaddr_in a={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK),.sin_port=htons(available)};
    assert(!bind(first,(void *)&a,sizeof(a)));
    close(first); close(last);
    assert(!md_network_launch_open(&p,NULL,&launch));
    md_network_launch_close(&launch);
    puts("PASS partial multi-port reservation rollback and retry");
}
static void port_state(const struct sockaddr_in *address,int listening) {
    int fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0); assert(fd>=0);
    struct timeval timeout={.tv_sec=2};
    assert(!setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout)));
    /* EVENT_WAIT: native TCP handshake; a timeout is a failed assertion. */
    int r=connect(fd,(const void *)address,sizeof(*address));
    assert(listening ? !r : r==-1 && errno==ECONNREFUSED);
    close(fd);
    fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0); assert(fd>=0);
    assert(bind(fd,(const void *)address,sizeof(*address))==-1 && errno==EADDRINUSE);
    close(fd);
}
static void reserved_publication(void) {
    struct md_network_namespace *n=test_network_published();
    int held=-1,token=0;
    unsigned number=reserve(&held); close(held);
    struct sockaddr_in address={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK),.sin_port=htons(number)};
    struct md_network_filter_table table={.handle=1,.family=NFPROTO_IPV4};
    struct md_filter_chain chain={.table=1,.handle=2,.hook=NF_INET_PRE_ROUTING,.nat=1,.policy=NF_ACCEPT};
    struct md_filter_rule rule={.chain=2,.count=8};
    struct md_filter_expression *e=rule.expressions;
    e[0]=(struct md_filter_expression){.code=MD_FILTER_PAYLOAD,.key=NFT_PAYLOAD_NETWORK_HEADER,.aux=16,.size=4};
    e[1]=(struct md_filter_expression){.code=MD_FILTER_COMPARE,.operation=NFT_CMP_EQ,.size=4};
    memcpy(e[1].value,&address.sin_addr.s_addr,4);
    e[2]=(struct md_filter_expression){.code=MD_FILTER_META,.key=NFT_META_L4PROTO,.size=1};
    e[3]=(struct md_filter_expression){.code=MD_FILTER_COMPARE,.operation=NFT_CMP_EQ,.size=1,.value={IPPROTO_TCP}};
    e[4]=(struct md_filter_expression){.code=MD_FILTER_PAYLOAD,.key=NFT_PAYLOAD_TRANSPORT_HEADER,.aux=2,.size=2};
    e[5]=(struct md_filter_expression){.code=MD_FILTER_COMPARE,.operation=NFT_CMP_EQ,.size=2};
    memcpy(e[5].value,&address.sin_port,2);
    e[6]=(struct md_filter_expression){.code=MD_FILTER_IMMEDIATE,.dst=4,.size=4};
    memcpy(e[6].value,&address.sin_addr.s_addr,4);
    e[7]=(struct md_filter_expression){.code=MD_FILTER_NAT,.operation=NFT_NAT_DNAT,.key=1,.dst=4};
    struct md_network_filter f={.tables=&table,.count=1,.chains=&chain,.chain_count=1,.rules=&rule,.rule_count=1};
    assert(!md_filter_compile(&f));
    struct md_network_port_reservation *reservation=NULL;
    struct md_network_forward_update *update=NULL;
    struct md_inet_address logical={.ip=md_ip_v4(address.sin_addr.s_addr),.port=address.sin_port};
    pthread_mutex_lock(&n->fabric->lock);
    assert(!md_network_forward_bind(n,&token,SOCK_STREAM,&logical,0,&reservation));
    md_network_forward_bound(reservation,1);
    port_state(&address,0);
    assert(!md_network_forward_prepare(n,&f,&update,NULL));
    md_network_forward_abort(update);
    port_state(&address,0);
    int occupied=-1;
    unsigned busy=reserve(&occupied);
    struct md_filter_rule rules[2]={rule,rule};
    uint16_t port=htons(busy);
    memcpy(rules[1].expressions[5].value,&port,2);
    f.rules=rules; f.rule_count=2;
    assert(!md_filter_compile(&f));
    struct md_filter_port failed={0};
    struct md_network_namespace *other=md_network_namespace_new(NULL,MD_NETWORK_ROUTED);
    assert(other);
    pthread_mutex_lock(&other->fabric->lock);
    assert(!md_network_forward_prepare(other,&f,&update,NULL) && !update && !other->fabric->forward);
    pthread_mutex_unlock(&other->fabric->lock);
    md_network_namespace_release(other);
    assert(md_network_forward_prepare(n,&f,&update,&failed)==-EADDRINUSE && !update);
    assert(failed.port==port && failed.protocol==IPPROTO_TCP);
    port_state(&address,0);
    close(occupied); f.rules=&rule; f.rule_count=1;
    assert(!md_filter_compile(&f));
    for (unsigned i=0;i<3;++i) {
        assert(!md_network_forward_prepare(n,&f,&update,NULL));
        md_network_forward_commit(n,update);
        port_state(&address,1);
        assert(!md_network_forward_prepare(n,NULL,&update,NULL));
        md_network_forward_commit(n,update);
        port_state(&address,0);
    }
    assert(!md_network_forward_prepare(n,&f,&update,NULL));
    md_network_forward_commit(n,update);
    assert(!md_network_forward_listen(n,&token,4));
    assert(!md_network_forward_prepare(n,NULL,&update,NULL));
    md_network_forward_commit(n,update);
    port_state(&address,1);
    md_network_forward_endpoint_closed(n,&token);
    /* A guest may reserve a port after NAT publication, then outlive it. */
    assert(!md_network_forward_prepare(n,&f,&update,NULL));
    md_network_forward_commit(n,update);
    assert(!md_network_forward_bind(n,&token,SOCK_STREAM,&logical,0,&reservation));
    md_network_forward_bound(reservation,1);
    assert(!md_network_forward_prepare(n,NULL,&update,NULL));
    md_network_forward_commit(n,update);
    port_state(&address,0);
    md_network_forward_endpoint_closed(n,&token);
    pthread_mutex_unlock(&n->fabric->lock);
    struct md_identity root=md_identity_new(0,0);
    struct md_fd_object *endpoint=NULL; int udp=-1,one=1;
    assert(!md_network_endpoint_open(n,0,AF_INET,SOCK_DGRAM,0,&endpoint,&udp));
    socklen_t size=sizeof(one);
    assert(!md_network_endpoint_sockopt(endpoint,udp,&root,1,SOL_SOCKET,SO_REUSEADDR,&one,&size));
    struct sockaddr_in udp_address={.sin_family=AF_INET,.sin_addr=address.sin_addr};
    assert(!md_network_endpoint_bind(endpoint,udp,&root,(void *)&udp_address,sizeof(udp_address)));
    struct sockaddr_storage selected;
    socklen_t selected_size=sizeof(selected);
    assert(!md_network_endpoint_name(endpoint,udp,0,&selected,&selected_size));
    assert(selected_size==sizeof(udp_address));
    memcpy(&udp_address,&selected,sizeof(udp_address));
    assert(udp_address.sin_family==AF_INET && udp_address.sin_addr.s_addr==address.sin_addr.s_addr
        && udp_address.sin_port);
    e[3].value[0]=IPPROTO_UDP;
    memcpy(e[5].value,&udp_address.sin_port,sizeof(udp_address.sin_port));
    assert(!md_filter_compile(&f));
    for (unsigned stage=0;stage<5;++stage) {
        pthread_mutex_lock(&n->fabric->lock);
        if (stage==1 || stage==3) {
            assert(!md_network_forward_prepare(n,&f,&update,NULL));
            if (stage==1) md_network_forward_abort(update);
            else md_network_forward_commit(n,update);
        } else if (stage==4) {
            assert(!md_network_forward_prepare(n,NULL,&update,NULL));
            md_network_forward_commit(n,update);
        }
        pthread_mutex_unlock(&n->fabric->lock);
        int probe=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);
        assert(probe>=0 && !setsockopt(probe,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one)));
        int result=bind(probe,(void *)&udp_address,sizeof(udp_address));
        assert(stage==3 ? result==-1 && errno==EADDRINUSE : !result);
        close(probe);
    }
    close(udp); md_fd_object_release(endpoint); md_identity_release(&root);
    md_network_namespace_release(n);
    held=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0); assert(held>=0);
    assert(!bind(held,(const void *)&address,sizeof(address))); close(held);
    puts("PASS bound-only TCP: NAT admission, abort, removal, guest listen, late bind and port release");
    puts("PASS UDP publication: NAT exclusively reserves a reusable guest port, abort/removal restores guest ownership");
}
static void ping_pong(int client,int server,int udp) {
    struct timeval timeout={.tv_sec=2};
    char data[8];
    assert(!setsockopt(client,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout)));
    assert(send(client,"ping",4,MSG_NOSIGNAL)==4);
    struct pollfd ready={.fd=server,.events=POLLIN};
    /* EVENT_WAIT: admitted payload/accept; timeout fails delivery. */
    assert(poll(&ready,1,2000)==1 && (ready.revents&POLLIN));
    int peer=udp ? server : accept4(server,NULL,NULL,SOCK_CLOEXEC);
    assert(peer>=0);
    assert(!setsockopt(peer,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout)));
    struct sockaddr_in source; socklen_t size=sizeof(source);
    assert(recvfrom(peer,data,sizeof(data),0,(void *)&source,&size)==4 && !memcmp(data,"ping",4));
    assert((udp ? sendto(peer,"pong",4,0,(void *)&source,size) : send(peer,"pong",4,MSG_NOSIGNAL))==4);
    assert(recv(client,data,sizeof(data),0)==4 && !memcmp(data,"pong",4));
    if (!udp) close(peer);
}
/* Exercise the accepted side of a non-loopback publication without binding
 * a host interface. Use a test-net destination not assigned to the guest. */
static void published_ingress(struct md_network_launch *launch,int server,int udp,
        struct sockaddr_in address) {
    struct md_network_namespace *n=launch->gateway ? launch->gateway : launch->space;
    struct md_filter_packet packet={.source=md_ip_v4(htonl(0xc0000201)),.source_port=htons(51000),
        .destination=md_ip_v4(address.sin_addr.s_addr),.destination_port=address.sin_port,
        .protocol=udp ? IPPROTO_UDP : IPPROTO_TCP,.state=8};
    struct md_network_flow_path path;
    pthread_mutex_lock(&n->fabric->lock);
    struct md_network_filter_table table={.handle=1,.family=NFPROTO_IPV4};
    struct md_filter_chain chain={.table=1,.handle=2,.hook=NF_INET_PRE_ROUTING,.nat=1,.policy=NF_ACCEPT};
    struct md_filter_rule rule={.chain=2,.count=3};
    rule.expressions[0]=(struct md_filter_expression){.code=MD_FILTER_COUNTER};
    rule.expressions[1]=(struct md_filter_expression){.code=MD_FILTER_IMMEDIATE,.dst=4,.size=4,.value={10,88,0,2}};
    rule.expressions[2]=(struct md_filter_expression){.code=MD_FILTER_NAT,.operation=NFT_NAT_DNAT,.key=1,.dst=4};
    struct md_network_filter filter={.tables=&table,.count=1,.chains=&chain,.chain_count=1,
        .rules=&rule,.rule_count=1,.packet_mode=1};
    if (launch->gateway) {
        assert(!n->filter && !md_filter_compile(&filter));
        n->filter=&filter;
    }
    assert(!md_network_flow_route(n,&packet,1,0,&path));
    assert(!rule.expressions[0].counter.packets);
    path.require_dnat=!!launch->gateway;
    assert(path.packet_space==n->inode && path.packet_policy);
    assert(path.packet_output==md_network_interface_find(n,0,"eth0")->info.index);
    struct md_stack_channel *channel;
    int fd=md_network_stack_connect(n->fabric,&path,udp ? SOCK_DGRAM : SOCK_STREAM,&channel);
    assert(fd>=0);
    pthread_mutex_unlock(&n->fabric->lock);
    assert(!fcntl(fd,F_SETFL,0));
    ping_pong(fd,server,udp);
    pthread_mutex_lock(&n->fabric->lock);
    md_network_stack_close(channel);
    if (launch->gateway) {
        assert(rule.expressions[0].counter.packets==1);
        n->filter=NULL;
    }
    pthread_mutex_unlock(&n->fabric->lock);
    close(fd);
}
static void packet_publication(int routed,int udp,int external) {
    int type=udp ? SOCK_DGRAM : SOCK_STREAM,server;
    struct md_network_profile p={.policy=routed ? MD_NETWORK_BACKEND_ROUTED : MD_NETWORK_BRIDGE,.packet_mode=1};
    struct sockaddr_in local={.sin_family=AF_INET,.sin_port=htons(8080)},address=local;
    if (external) address.sin_addr.s_addr=htonl(0xc0000202);
    else {
        int held;
        unsigned number=reserve(&held);
        address.sin_addr.s_addr=htonl(INADDR_LOOPBACK); address.sin_port=htons(number);
        if (routed) {
            assert(!md_network_profile_add(&p,"--publish","auto"));
            local=address;
        } else {
            char text[64]; snprintf(text,sizeof(text),"127.0.0.1:%u:8080/%s",number,udp ? "udp" : "tcp");
            assert(!md_network_profile_add(&p,"-p",text));
        }
        close(held);
    }
    struct md_network_launch launch={0};
    assert(!md_network_launch_open(&p,NULL,&launch));
    struct md_identity root=md_identity_new(0,0);
    struct md_fd_object *endpoint=NULL;
    assert(!md_network_endpoint_open(launch.space,0,AF_INET,type,0,&endpoint,&server));
    assert(!md_network_endpoint_bind(endpoint,server,&root,(void *)&local,sizeof(local)));
    if (!udp) assert(!md_network_endpoint_listen(endpoint,server,4));
    if (external) published_ingress(&launch,server,udp,address);
    else {
        int client=socket(AF_INET,type|SOCK_CLOEXEC,0); assert(client>=0);
        assert(!connect(client,(void *)&address,sizeof(address)));
        ping_pong(client,server,udp);
        close(client);
    }
    close(server); md_fd_object_release(endpoint);
    md_identity_release(&root); md_network_launch_close(&launch);
}
static void packet_publications(void) {
    for (unsigned routed=0;routed<2;++routed)
        for (unsigned udp=0;udp<2;++udp)
            for (unsigned external=0;external<2;++external) packet_publication(routed,udp,external);
    puts("PASS packet TCP/UDP: bridge port mapping and automatic routed publication");
}
static void loopback_origin(void) {
    for (unsigned udp=0;udp<2;++udp) {
        int type=udp ? SOCK_DGRAM : SOCK_STREAM;
        struct md_network_namespace *n=test_network_published();
        struct md_identity root=md_identity_new(0,0);
        struct md_fd_object *endpoint=NULL;
        int server=-1;
        struct sockaddr_in local={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
        assert(!md_network_endpoint_open(n,0,AF_INET,type,0,&endpoint,&server));
        assert(!md_network_endpoint_bind(endpoint,server,&root,(void *)&local,sizeof(local)));
        struct sockaddr_storage assigned; socklen_t assigned_size=sizeof(assigned);
        assert(!md_network_endpoint_name(endpoint,server,0,&assigned,&assigned_size));
        memcpy(&local,&assigned,sizeof(local));
        if (!udp) assert(!md_network_endpoint_listen(endpoint,server,4));
        struct md_network_filter_table table={.handle=1,.family=NFPROTO_IPV4};
        struct md_filter_chain chains[]={
            {.table=1,.handle=2,.hook=NF_INET_PRE_ROUTING,.policy=NF_DROP},
            {.table=1,.handle=3,.hook=NF_INET_LOCAL_OUT,.policy=NF_ACCEPT},
            {.table=1,.handle=4,.hook=NF_INET_LOCAL_IN,.policy=NF_ACCEPT},
            {.table=1,.handle=5,.hook=NF_INET_POST_ROUTING,.policy=NF_ACCEPT}};
        struct md_network_filter filter={.tables=&table,.count=1,.chains=chains,.chain_count=4};
        assert(!md_filter_compile(&filter));
        pthread_mutex_lock(&n->fabric->lock);
        n->filter=&filter; md_network_forward_changed(n->fabric);
        pthread_mutex_unlock(&n->fabric->lock);
        for (unsigned denied=0;denied<4;++denied) {
            pthread_mutex_lock(&n->fabric->lock);
            chains[1].policy=denied==1 ? NF_DROP : NF_ACCEPT;
            chains[2].policy=denied==2 ? NF_DROP : NF_ACCEPT;
            chains[3].policy=denied==3 ? NF_DROP : NF_ACCEPT;
            assert(!md_filter_compile(&filter));
            md_network_forward_changed(n->fabric);
            pthread_mutex_unlock(&n->fabric->lock);
            int client=socket(AF_INET,type|SOCK_CLOEXEC,0); assert(client>=0);
            struct timeval timeout={.tv_sec=2};
            assert(!setsockopt(client,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout)));
            assert(!connect(client,(void *)&local,sizeof(local)));
            if (denied) {
                long sent=send(client,"ping",4,MSG_NOSIGNAL);
                char data[8];
                assert(sent==4 || (!udp && sent<0));
                /* EVENT_WAIT: denied TCP closes, UDP has no reply; timeout
                 * bounds the negative observation, not server readiness. */
                assert(recv(client,data,sizeof(data),0)<=0);
            } else ping_pong(client,server,udp);
            close(client);
        }
        pthread_mutex_lock(&n->fabric->lock);
        n->filter=NULL; md_network_forward_changed(n->fabric);
        pthread_mutex_unlock(&n->fabric->lock);
        close(server); md_fd_object_release(endpoint);
        md_identity_release(&root); md_network_namespace_release(n);
    }
    puts("PASS native loopback TCP/UDP: OUTPUT, POSTROUTING and INPUT policy, no duplicate ingress");
}
static void expect_reset(int fd) {
    struct pollfd ready={.fd=fd,.events=POLLIN};
    /* EVENT_WAIT: native reset wakes the peer; timeout is a failure, not DROP. */
    assert(poll(&ready,1,2000)==1);
    char data[8];
    assert(recv(fd,data,sizeof(data),MSG_DONTWAIT)==-1 && errno==ECONNRESET);
}
static void reject_streams(void) {
    for (unsigned ipv6=0;ipv6<2;++ipv6) {
        int family=ipv6 ? AF_INET6 : AF_INET;
        struct md_inet_address address={.ip=md_ip_loopback(family)};
        struct sockaddr_storage wire; socklen_t size;
        assert(!md_inet_encode(&address,0,&wire,&size));
        struct md_network_namespace *n=test_network_published();
        struct md_identity root=md_identity_new(0,0);
        struct md_fd_object *endpoint=NULL;
        int server=-1;
        assert(!md_network_endpoint_open(n,0,family,SOCK_STREAM,0,&endpoint,&server));
        assert(!md_network_endpoint_bind(endpoint,server,&root,(void *)&wire,size));
        size=sizeof(wire);
        assert(!md_network_endpoint_name(endpoint,server,0,&wire,&size));
        assert(!md_network_endpoint_listen(endpoint,server,4));
        struct md_network_filter_table table={.handle=1,.family=ipv6 ? NFPROTO_IPV6 : NFPROTO_IPV4};
        struct md_filter_chain chain={.table=1,.handle=2,.hook=NF_INET_LOCAL_IN,.policy=NF_ACCEPT,.counters=1};
        struct md_filter_rule rule={.chain=2,.count=2,.expressions={
            {.code=MD_FILTER_TRANSPORT,.transport={.protocol=IPPROTO_TCP,.source={0,65535},.destination={0,65535}}},
            {.code=MD_FILTER_REJECT,.key=MD_REJECT_TCP}}};
        struct md_network_filter filter={.tables=&table,.count=1,.chains=&chain,.chain_count=1,.rules=&rule};
        assert(!md_filter_compile(&filter));
        pthread_mutex_lock(&n->fabric->lock);
        n->filter=&filter; md_network_forward_changed(n->fabric);
        pthread_mutex_unlock(&n->fabric->lock);
        int client=socket(family,SOCK_STREAM|SOCK_CLOEXEC,0); assert(client>=0);
        assert(!connect(client,(void *)&wire,size));
        struct pollfd ready={.fd=server,.events=POLLIN};
        /* EVENT_WAIT: forwarded accept; timeout fails the established-flow fixture. */
        assert(poll(&ready,1,2000)==1);
        int peer=accept4(server,NULL,NULL,SOCK_CLOEXEC); assert(peer>=0);
        pthread_mutex_lock(&n->fabric->lock);
        filter.rule_count=1;
        assert(!md_filter_compile(&filter));
        md_network_forward_changed(n->fabric);
        pthread_mutex_unlock(&n->fabric->lock);
        expect_reset(client); close(client); close(peer);
        client=socket(family,SOCK_STREAM|SOCK_CLOEXEC,0); assert(client>=0);
        int connected=connect(client,(void *)&wire,size);
        if (!connected) expect_reset(client);
        else assert(errno==ECONNRESET || errno==ECONNREFUSED);
        close(client);
        pthread_mutex_lock(&n->fabric->lock);
        n->filter=NULL; md_network_forward_changed(n->fabric);
        pthread_mutex_unlock(&n->fabric->lock);
        close(server); md_fd_object_release(endpoint);
        md_identity_release(&root); md_network_namespace_release(n);
    }
    puts("PASS TCP REJECT: IPv4/IPv6 native clients receive prompt RST for new and established connections");
}
static void reject_admission(void) {
    for(unsigned ipv6=0;ipv6<2;++ipv6) for(unsigned tcp=0;tcp<2;++tcp) {
        struct md_network_namespace *n=md_network_namespace_new(NULL,MD_NETWORK_ROUTED); assert(n);
        struct md_identity root=md_identity_new(0,0);
        struct md_network_filter_table table={.handle=1,.family=NFPROTO_INET};
        struct md_filter_chain chain={.table=1,.handle=2,.hook=NF_INET_LOCAL_OUT,.policy=NF_ACCEPT};
        struct md_filter_rule rule={.chain=2,.count=1,.expressions={{.code=MD_FILTER_REJECT,.key=MD_REJECT_ICMPX}}};
        struct md_network_filter filter={.tables=&table,.count=1,.chains=&chain,.chain_count=1,.rules=&rule,.rule_count=1};
        struct md_inet_address target={.ip=md_ip_loopback(ipv6 ? AF_INET6 : AF_INET),.port=htons(32123)};
        struct sockaddr_storage wire,translated; socklen_t size,length;
        assert(!md_inet_encode(&target,0,&wire,&size));
        struct md_fd_object *endpoint; int fd;
        assert(!md_network_endpoint_open(n,0,target.ip.family,tcp ? SOCK_STREAM : SOCK_DGRAM,0,&endpoint,&fd));
        const int errors[]={-ENETUNREACH,-ECONNREFUSED,-EHOSTUNREACH,ipv6 ? -EACCES : -EHOSTUNREACH};
        for(unsigned code=0;code<4;++code) {
            pthread_mutex_lock(&n->fabric->lock);
            rule.expressions[0].aux=code;
            assert(!md_filter_compile(&filter));
            n->filter=&filter; md_network_forward_changed(n->fabric);
            pthread_mutex_unlock(&n->fabric->lock);
            assert(md_network_endpoint_prepare(endpoint,fd,(void *)&wire,size,NULL,&translated,&length)==errors[code]);
        }
        pthread_mutex_lock(&n->fabric->lock);
        n->filter=NULL; md_network_forward_changed(n->fabric);
        pthread_mutex_unlock(&n->fabric->lock);
        close(fd); md_fd_object_release(endpoint); md_network_namespace_release(n); md_identity_release(&root);
    }
    puts("PASS ICMP refusal admission: IPv4/IPv6 TCP/UDP receive typed errors without payload interception");
}
static void independent_datagram_budget(void) {
    struct md_network_namespace *n=test_network_published();
    struct md_identity root=md_identity_new(0,0);
    struct md_fd_object *sender,*receiver;
    int from,to;
    assert(n && !md_network_endpoint_open(n,0,AF_INET,SOCK_DGRAM,0,&sender,&from));
    assert(!md_network_endpoint_open(n,0,AF_INET,SOCK_DGRAM,0,&receiver,&to));
    struct sockaddr_in local={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    assert(!md_network_endpoint_bind(receiver,to,&root,(void *)&local,sizeof(local)));
    struct sockaddr_storage wire,target; socklen_t size,length;
    assert(!md_network_endpoint_name(receiver,to,0,&wire,&size));
    pthread_mutex_lock(&n->fabric->lock);
    for (unsigned i=1;i<=MD_NETWORK_LISTENER_LIMIT;++i) {
        struct md_inet_address address={.ip=md_ip_loopback(AF_INET)};
        struct md_network_port_reservation *r;
        int error=md_network_forward_bind(n,NULL,SOCK_STREAM,&address,0,&r);
        if (i==MD_NETWORK_LISTENER_LIMIT) assert(error==-ENOSPC && !r);
        else { assert(!error && r); md_network_forward_bound(r,1); }
    }
    pthread_mutex_unlock(&n->fabric->lock);
    assert(!md_network_endpoint_prepare(sender,from,(void *)&wire,size,NULL,&target,&length));
    assert(sendto(from,"d",1,0,(void *)&target,length)==1);
    struct pollfd ready={.fd=to,.events=POLLIN};
    /* EVENT_WAIT: a full listener table must not block private UDP delivery. */
    assert(poll(&ready,1,2000)==1 && (ready.revents&POLLIN));
    char ch; assert(read(to,&ch,1)==1 && ch=='d');
    close(from); md_fd_object_release(sender);
    close(to); md_fd_object_release(receiver);
    md_identity_release(&root); md_network_namespace_release(n);
}
static void source_nat_ports(void) {
    for (unsigned ipv6=0;ipv6<2;++ipv6) for (unsigned tcp=0;tcp<2;++tcp) for (unsigned snat=0;snat<2;++snat) {
        struct md_network_namespace *n=md_network_namespace_new(NULL,MD_NETWORK_ROUTED); assert(n);
        int type=tcp ? SOCK_STREAM : SOCK_DGRAM;
        struct md_inet_address target={.ip=md_ip_loopback(AF_INET)};
        int server=socket(AF_INET,type|SOCK_CLOEXEC,0); assert(server>=0);
        assert(!md_inet_bind(server,&target,0) && !md_inet_name(server,0,&target));
        if (tcp) assert(!listen(server,8));
        struct md_network_filter_table table={.handle=1,.family=NFPROTO_INET};
        struct md_filter_chain chain={.table=1,.handle=2,.hook=NF_INET_POST_ROUTING,.nat=1,.policy=NF_ACCEPT};
        struct md_filter_rule rule={.chain=2,.count=1,.expressions={{
            .code=snat ? MD_FILTER_NAT : MD_FILTER_MASQUERADE,.operation=NFT_NAT_SNAT,
            .constant=1,.aux=1,.nat_port=htons(40000),.port_range=1,.port_max=htons(40001)}}};
        struct md_network_filter filter={.tables=&table,.count=1,.chains=&chain,.chain_count=1,.rules=&rule,.rule_count=1};
        struct md_filter_packet original={.source_port=htons(80),.destination_port=htons(443),
            .protocol=tcp ? IPPROTO_TCP : IPPROTO_UDP,.state=8};
        assert(!md_network_profile_ip(ipv6 ? "2001:db8::1" : "192.0.2.1",&original.destination));
        struct md_network_flow_path paths[2],path;
        struct md_fd_object owners[3]={{0}};
        struct md_inet_address client={.ip=md_ip_loopback(ipv6 ? AF_INET6 : AF_INET),.port=htons(31000)},gateway;
        assert(!md_filter_compile(&filter));
        pthread_mutex_lock(&n->fabric->lock);
        n->filter=&filter; md_network_forward_changed(n->fabric);
        for (unsigned i=0;i<2;++i) {
            struct md_filter_packet p=original;
            assert(!md_network_flow_route(n,&p,0,0,&paths[i]));
            assert(p.source_port==htons(40000+i));
            assert(!md_network_forward_route(n,&owners[i],type,&client,&target,NULL,&paths[i],&gateway));
        }
        struct md_filter_packet p=original;
        assert(md_network_flow_route(n,&p,0,0,&path)==-EADDRNOTAVAIL);
        /* Distinct peers and protocols may reuse the same translated port. */
        p=original; p.destination_port=htons(444);
        assert(!md_network_flow_route(n,&p,0,0,&path) && p.source_port==htons(40000));
        p=original; p.protocol=tcp ? IPPROTO_UDP : IPPROTO_TCP;
        assert(!md_network_flow_route(n,&p,0,0,&path) && p.source_port==htons(40000));
        rule.expressions[0].nat_port=htons(41000); rule.expressions[0].port_max=htons(41001);
        assert(!md_filter_compile(&filter));
        md_network_forward_changed(n->fabric);
        for (unsigned i=0;i<2;++i) {
            assert(!md_network_flow_check(n->fabric,&paths[i],0));
            assert(!md_network_flow_check(n->fabric,&paths[i],1));
            assert(paths[i].translated.source_port==htons(40000+i));
        }
        p=original;
        assert(!md_network_flow_route(n,&p,0,0,&path) && p.source_port==htons(41000));
        rule.expressions[0].nat_port=htons(40000); rule.expressions[0].port_max=htons(40001);
        assert(!md_filter_compile(&filter));
        md_network_forward_changed(n->fabric);
        md_network_forward_endpoint_closed(n,&owners[0]);
        p=original; assert(!md_network_flow_route(n,&p,0,0,&path) && p.source_port==htons(40000));
        struct md_inet_address invalid={0};
        /* Cleanup of the front leg must preserve the target socket error. */
        assert(socket(AF_UNSPEC,type|SOCK_CLOEXEC|SOCK_NONBLOCK,0)==-1);
        int expected=-errno;
        assert(md_network_forward_route(n,&owners[2],type,&client,&invalid,NULL,&path,&gateway)==expected);
        p=original; assert(!md_network_flow_route(n,&p,0,0,&path) && p.source_port==htons(40000));
        assert(!md_network_forward_route(n,&owners[2],type,&client,&target,NULL,&path,&gateway));
        p=original; assert(md_network_flow_route(n,&p,0,0,&path)==-EADDRNOTAVAIL);
        md_network_forward_endpoint_closed(n,&owners[1]); md_network_forward_endpoint_closed(n,&owners[2]);
        n->filter=NULL; md_network_forward_changed(n->fabric);
        pthread_mutex_unlock(&n->fabric->lock);
        close(server); md_network_namespace_release(n);
    }
    puts("PASS source NAT ranges: IPv4/IPv6 TCP/UDP, pending connects, collisions, exhaustion, retained bindings, rollback and release");
}
void test_network_launch(void) {
    stream_lifetime(1);
    stream_lifetime(0);
    packet_publications();
    parsing(); routes(); routed_ports(); addressing(); ports(); partial_rollback(); reserved_publication();
    loopback_origin(); reject_streams(); reject_admission(); source_nat_ports(); independent_datagram_budget();
}
