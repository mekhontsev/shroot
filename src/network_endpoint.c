#define _GNU_SOURCE
#include "network_endpoint.h"
#include "network_internal.h"
#include "network_forward.h"
#include "network_connection.h"
#include "network_loopback.h"
#include "network_policy.h"
#include "fd_selector.h"
#include "guest_identity.h"
#include <errno.h>
#include <linux/if.h>
#include <netinet/tcp.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

struct direct_path { struct direct_path *next; struct md_network_flow_path path; };
struct md_network_endpoint {
    struct md_fd_object object;
    struct md_network_namespace *space;
    struct md_network_endpoint *next, **previous;
    int type, protocol, bound, fixed_port, connected, accepted, v6only, local_carrier;
    int reuse_address, reuse_port, priority, nodelay;
    unsigned family;
    int published, publication_requested, listening, backlog;
    struct md_network_device device;
    uint32_t mark;
    struct md_ip_address source, binding;
    struct md_inet_address local, native, peer;
    struct direct_path *direct;
    unsigned direct_count;
    uint64_t inode;
    uint32_t uid;
    struct md_network_transport transport;
    struct md_network_multicast multicast[2];
    struct md_network_connection *connection;
};
static void endpoint_changed(struct md_network_endpoint *e) {
    if (e->type==SOCK_DGRAM && e->bound) ++e->space->fabric->endpoint_generation;
}
static void unlink_endpoint(struct md_network_endpoint *e) {
    *e->previous=e->next;
    if (e->next) e->next->previous=e->previous;
}
/* Newest bind wins among otherwise equivalent address-reuse candidates.
 * The namespace's own UDP services first enter this list at successful bind. */
static void move_to_front(struct md_network_endpoint *e) {
    struct md_network_endpoint **head=&e->space->fabric->endpoints;
    if (*head==e) return;
    if (e->previous) unlink_endpoint(e);
    e->previous=head; e->next=*head;
    if (e->next) e->next->previous=&e->next;
    *head=e;
}
static void attach_guest(struct md_network_endpoint *e) {
    md_network_namespace_retain(e->space);
    move_to_front(e);
}
static void clear_direct(struct md_network_endpoint *e) {
    while (e->direct) { struct direct_path *p=e->direct; e->direct=p->next; free(p); }
    e->direct_count=0;
}
static void free_endpoint(struct md_network_endpoint *e) {
    clear_direct(e);
    md_network_connection_free(e->connection);
    free(e);
}
static void detach(struct md_network_endpoint *e) {
    struct md_network_fabric *f=e->space->fabric;
    /* The forwarder may still have queued replies from a departing worker.
     * Let it validate those against the live binding under the fabric lock. */
    md_network_forward_endpoint_closed(e->space,e);
    unlink_endpoint(e);
    if (e->local_carrier && e->bound && !e->accepted)
        md_loopback_unbind(f,e->inode,e->native);
    endpoint_changed(e);
    for (unsigned i=0;i<2;++i) md_network_multicast_destroy(&e->multicast[i]);
}
static void destroy(struct md_fd_object *object) {
    struct md_network_endpoint *e=(void *)object;
    pthread_mutex_lock(&e->space->fabric->lock);
    detach(e);
    pthread_mutex_unlock(&e->space->fabric->lock);
    md_network_namespace_release(e->space); free_endpoint(e);
}
static int direct_path(struct md_network_endpoint *e,const struct md_network_flow_path *path) {
    for (struct direct_path *p=e->direct;p;p=p->next)
        if (md_ip_equal(p->path.original.destination,path->original.destination)
                && p->path.original.destination_port==path->original.destination_port) return 0;
    if (e->direct_count==1024) return -ENOSPC;
    struct direct_path *p=malloc(sizeof(*p));
    if (!p) return -ENOMEM;
    p->path=*path; p->next=e->direct; e->direct=p; ++e->direct_count; return 0;
}
void md_network_endpoint_nat_ports(struct md_network_namespace *n,const struct md_filter_packet *packet,
        struct md_network_nat_ports *ports) {
    for (struct md_network_endpoint *e=n->fabric->endpoints;e;e=e->next)
        for (struct direct_path *p=e->direct;p;p=p->next)
            md_network_flow_nat_ports(&p->path,n->inode,packet,ports);
}
int md_network_endpoint_policy_update(struct md_network_namespace *n,struct md_network_filter *filter) {
    /* Direct kernel streams cannot be moved into a relay after connect. Reject
     * a revoking transaction atomically rather than retain a stale allowance.
     * No per-read/write broker call is added to the ordinary data path. */
    for (struct md_network_endpoint *e=n->fabric->endpoints;e;e=e->next)
        for (struct direct_path *p=e->direct;p;p=p->next) {
            int error=md_network_flow_admits(n,filter,&p->path);
            if (error) return error==-EACCES ? -EBUSY : error;
        }
    return 0;
}
static unsigned selectors(const struct md_fd_object *object) {
    const struct md_network_endpoint *e=(const void *)object;
    return e->connection ? (1U<<MD_FD_SELECTOR_EPOLL_TARGET)|(1U<<MD_FD_SELECTOR_POLL) : 0;
}
static struct md_control_file readiness(struct md_fd_object *object) {
    struct md_network_endpoint *e=(void *)object;
    return md_network_connection_readiness(e->connection);
}
static const struct md_fd_object_type endpoint_type={.destroy=destroy,.native_link=1,
    .selectors=1U<<MD_FD_SELECTOR_IOCTL,.selector_mask=selectors,.readiness=readiness};
int md_network_endpoint_tcp_idle(const struct md_network_namespace *n) {
    for (const struct md_network_endpoint *e=n->fabric->endpoints;e;e=e->next)
        if (e->space==n && e->protocol==IPPROTO_TCP) return 0;
    return 1;
}
int md_network_endpoint_transport_update(struct md_network_namespace *n) {
    /* An established native stream cannot acquire a new route ceiling without
     * retaining extra socket FDs. Reject that mutation before publication;
     * unrelated routes and subsequent addressed datagrams remain independent. */
    for (struct md_network_endpoint *e=n->fabric->endpoints;e;e=e->next) {
        for (struct direct_path *p=e->direct;p;p=p->next)
            if (md_network_flow_routing_admits(n,&p->path)) return -EBUSY;
        if (e->space!=n || !e->connected || e->peer.ip.family!=AF_INET6) continue;
        struct md_network_route_entry route={0};
        struct md_network_interface *link=md_network_policy_route(n,e->source,e->peer.ip,e->mark,
            e->device.index ? e->device.index : e->peer.scope,&route,NULL);
        if (!link || !md_network_device_matches(e->device,link)) continue;
        struct md_network_transport_policy policy=md_network_route_transport(link,&route);
        if (policy.mtu!=e->transport.route.mtu || policy.hops!=e->transport.route.hops) return -EBUSY;
    }
    return 0;
}
int md_network_endpoint_is(const struct md_fd_object *o) { return o && o->type==&endpoint_type; }
uint32_t md_network_endpoint_mark(const void *object) {
    const struct md_network_endpoint *e=object;
    return e ? e->mark : 0;
}
int md_network_endpoint_datagram(const struct md_fd_object *o) {
    return md_network_endpoint_is(o) && ((const struct md_network_endpoint *)o)->type==SOCK_DGRAM;
}
int md_network_endpoint_local_carrier(const struct md_fd_object *o) {
    return md_network_endpoint_is(o) && ((const struct md_network_endpoint *)o)->local_carrier;
}
struct md_network_namespace *md_network_endpoint_namespace(const struct md_fd_object *o) {
    return md_network_endpoint_is(o) ? ((const struct md_network_endpoint *)o)->space : NULL;
}
int md_network_endpoint_enabled(const struct md_network_namespace *n) {
    return n && (n->fabric->endpoints_enabled || atomic_load_explicit(&n->packet_enabled,memory_order_acquire));
}
unsigned md_network_endpoint_family(const struct md_fd_object *o) {
    return md_network_endpoint_is(o) ? ((const struct md_network_endpoint *)o)->family : AF_UNSPEC;
}
static struct md_network_endpoint *create(struct md_network_namespace *n,unsigned family,int type,int protocol) {
    struct md_network_endpoint *e=calloc(1,sizeof(*e));
    if (!e) return NULL;
    md_fd_object_init(&e->object,&endpoint_type);
    e->space=n; e->type=type; e->protocol=protocol;
    e->transport=(struct md_network_transport)MD_NETWORK_TRANSPORT_INITIALIZER;
    e->family=family; e->binding=e->source=e->local.ip=e->native.ip=e->peer.ip=md_ip_any(family);
    for (unsigned i=0;i<2;++i) e->multicast[i]=(struct md_network_multicast)MD_NETWORK_MULTICAST_INITIALIZER;
    return e;
}
int md_network_endpoint_open(struct md_network_namespace *n,uint32_t uid,int family,int type,int protocol,
        struct md_fd_object **out,int *fd) {
    if (!md_network_endpoint_enabled(n)) return -EOPNOTSUPP;
    if (family!=AF_INET && family!=AF_INET6) return -EAFNOSUPPORT;
    int base=type&15;
    if (base!=SOCK_STREAM && base!=SOCK_DGRAM) return -ESOCKTNOSUPPORT;
    int expected=base==SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP;
    if (protocol && protocol!=expected) return -EPROTONOSUPPORT;
    struct md_network_endpoint *e=create(n,family,base,expected);
    if (!e) return -ENOMEM;
    int native=socket(family,type|SOCK_CLOEXEC,protocol);
    if (native<0 && (errno==EPERM || errno==EACCES) && n->mode==MD_NETWORK_PRIVATE && n->fabric->loopback_parent) {
        native=socket(AF_UNIX,type|SOCK_CLOEXEC,0);
        e->local_carrier=native>=0;
    }
    struct stat st;
    if (native<0 || fstat(native,&st) || (base==SOCK_STREAM && !e->local_carrier
            && !(e->connection=md_network_connection_new(native)))) {
        int error=-errno;
        if (native>=0) close(native);
        free_endpoint(e); return error;
    }
    pthread_mutex_lock(&n->fabric->lock);
    e->inode=st.st_ino; e->uid=uid;
    int error=0;
    if (family==AF_INET6) {
        e->v6only=(int)n->bindv6only;
        if (!e->local_carrier && setsockopt(native,IPPROTO_IPV6,IPV6_V6ONLY,&e->v6only,sizeof(e->v6only))) error=-errno;
    }
    if (expected==IPPROTO_TCP && !e->local_carrier) {
        const int options[]={TCP_KEEPIDLE,TCP_KEEPINTVL,TCP_KEEPCNT};
        for (unsigned i=0;i<3 && !error;++i) {
            int value=(int)n->tcp_keepalive[i];
            if (setsockopt(native,IPPROTO_TCP,options[i],&value,sizeof(value))) error=-errno;
        }
    }
    if (!error) attach_guest(e);
    pthread_mutex_unlock(&n->fabric->lock);
    if (error) { close(native); free_endpoint(e); return error; }
    *out=&e->object; *fd=native; return 0;
}
static int address(struct md_network_endpoint *e,const struct sockaddr *a,socklen_t length,struct md_inet_address *out) {
    int error=md_inet_decode(a,length,out);
    if (!error && out->ip.family!=e->family && (e->family!=AF_INET6 || e->v6only)) error=-EAFNOSUPPORT;
    return error;
}
static int publishable(struct md_network_namespace *n,struct md_ip_address ip,
        const struct md_network_interface *device,const struct md_network_interface *local) {
    if (!n->publish_ports || md_ip_multicast(ip)) return 0;
    if (device && device->kind!=MD_LINK_UPLINK && device->kind!=MD_LINK_LOOPBACK) return 0;
    if (md_ip_unspecified(ip) || md_ip_is_loopback(ip)) return 1;
    if (!local) local=md_network_local_interface(n,ip,0);
    return local && local->kind==MD_LINK_UPLINK;
}
static int matches(const struct md_network_endpoint *e,struct md_ip_address ip) {
    if (e->local.ip.family==ip.family) return md_ip_unspecified(e->local.ip) || md_ip_unspecified(ip) || md_ip_equal(e->local.ip,ip);
    return e->family==AF_INET6 && !e->v6only && md_ip_unspecified(e->local.ip);
}
static int conflicts(struct md_network_endpoint *e,const struct md_inet_address *a,
        struct md_network_device device,int listening) {
    for (struct md_network_endpoint *other=e->space->fabric->endpoints;other;other=other->next)
        if (other!=e && other->space==e->space && other->type==e->type && other->bound && !other->accepted
                && (!listening || other->listening)
                && other->local.port==a->port
                && (!other->device.index || !device.index || md_network_device_equal(other->device,device))
                && (matches(other,a->ip)
                    || (e->family==AF_INET6 && !e->v6only && md_ip_unspecified(a->ip)))
                && !(e->reuse_port && other->reuse_port && e->uid==other->uid)
                && !(e->reuse_address && other->reuse_address && !other->listening)) return 1;
    return 0;
}
static int direct_endpoint_active(struct md_network_endpoint *e) {
    if (e->direct || e->connected) return 1;
    for (struct md_network_endpoint *other=e->space->fabric->endpoints;other;other=other->next)
        if (other->type==e->type) for (struct direct_path *p=other->direct;p;p=p->next)
            if (p->path.destination==e->space->inode && p->path.translated.destination_port==e->local.port
                    && matches(e,p->path.translated.destination)) return 1;
    return 0;
}
static int device_set(struct md_fd_object *o,const struct md_identity *identity,const char *name,int selected) {
    if (!md_network_endpoint_is(o)) return -EBADF;
    struct md_network_endpoint *e=(void *)o;
    struct md_network_namespace *n=e->space;
    pthread_mutex_lock(&n->fabric->lock);
    struct md_network_device next=e->device;
    int error=md_network_device_set(n,identity,&next,name,selected);
    int changed=!md_network_device_equal(e->device,next);
    /* Existing native streams cannot be retargeted in place. An idle bound
     * socket can change its publication without replacing the guest's OFD. */
    if (!error && changed && ((e->bound && direct_endpoint_active(e))
            || md_network_forward_endpoint_active(n,e))) error=-EBUSY;
    if (!error && changed) {
        struct md_inet_address local=e->local;
        if (local.scope || md_ip_linklocal(local.ip)) local.scope=next.index;
        if (e->bound && conflicts(e,&local,next,0)) error=-EADDRINUSE;
        int publish=0;
        if (!error && e->bound && e->publication_requested) {
            struct md_network_interface *link=next.index ? md_network_interface_find(n,next.index,NULL) : NULL;
            publish=(!next.index || link) && publishable(n,local.ip,link,NULL);
        }
        struct md_network_port_reservation *reservation=NULL;
        if (!error && publish && !e->published) {
            error=md_network_forward_bind(n,e,e->type,&local,e->v6only,&reservation);
            if (!error && e->listening) error=md_network_forward_listen(n,e,e->backlog);
        }
        md_network_forward_bound(reservation,!error);
        if (!error) {
            if (e->published && !publish) md_network_forward_endpoint_disconnected(n,e,1);
            e->device=next; e->local=local; e->published=publish;
            endpoint_changed(e);
        }
    }
    pthread_mutex_unlock(&n->fabric->lock); return error;
}
int md_network_endpoint_device_set(struct md_fd_object *o,const struct md_identity *identity,const char *name) {
    return device_set(o,identity,name,0);
}
int md_network_endpoint_device_get(struct md_fd_object *o,char *name,socklen_t *length) {
    if (!md_network_endpoint_is(o)) return -EBADF;
    if ((int)*length<0) return -EINVAL;
    struct md_network_endpoint *e=(void *)o;
    pthread_mutex_lock(&e->space->fabric->lock);
    int result=md_network_device_name(e->space,e->device,name,*length);
    pthread_mutex_unlock(&e->space->fabric->lock);
    if (result<0) return result;
    *length=(socklen_t)result;
    return 0;
}
static int device_admits(const struct md_network_endpoint *e,unsigned interface) {
    unsigned index=e->device.index;
    if (!index) return 0;
    struct md_network_interface *link=md_network_interface_find(e->space,index,NULL);
    return link && (link->info.flags&IFF_UP) && index==interface
        && md_network_device_matches(e->device,link) ? 0 : -ENETUNREACH;
}
const struct md_network_multicast *md_network_endpoint_multicast(const void *object,unsigned family) {
    return md_network_endpoint_is(object) ? &((const struct md_network_endpoint *)object)->multicast[family==AF_INET6] : NULL;
}
int md_network_endpoint_group_member(struct md_network_namespace *n,struct md_network_interface *link,
        const struct md_filter_packet *p,int joined,const void *endpoint) {
    const struct md_network_endpoint *e=endpoint;
    if (e->space!=n || e->type!=SOCK_DGRAM || !e->bound || e->local.port!=p->destination_port
            || !matches(e,p->destination) || device_admits(e,link->info.index)
            || (e->connected && (!md_ip_equal(e->peer.ip,p->source) || e->peer.port!=p->source_port))) return 0;
    const struct md_network_multicast *m=&e->multicast[p->destination.family==AF_INET6];
    return !md_ip_multicast(p->destination) || (m->all && joined) || md_network_multicast_joined(m,link,p->destination);
}
const void *md_network_endpoint_group_next(struct md_network_namespace *n,struct md_network_interface *link,
        const struct md_filter_packet *p,int joined,const void *after,struct md_inet_address *native) {
    for (struct md_network_endpoint *e=after ? ((const struct md_network_endpoint *)after)->next : n->fabric->endpoints;e;e=e->next) {
        if (!md_network_endpoint_group_member(n,link,p,joined,e)) continue;
        *native=e->native; native->ip=md_ip_loopback(p->destination.family); return e;
    }
    return NULL;
}
static int bind_locked(struct md_network_endpoint *e,int fd,struct md_inet_address logical,int external,int privileged) {
    struct md_network_namespace *n=e->space;
    int error=0;
    if (md_ip_linklocal(logical.ip) && !logical.scope) logical.scope=e->device.index;
    struct md_network_interface *local=md_ip_unspecified(logical.ip) || md_ip_multicast(logical.ip) ? NULL
        : md_network_local_interface(n,logical.ip,0);
    if (e->bound) error=-EINVAL;
    else if (e->local_carrier && !md_ip_unspecified(logical.ip) && !md_ip_is_loopback(logical.ip)) error=-EADDRNOTAVAIL;
    else if (!md_ip_unspecified(logical.ip) && !md_ip_multicast(logical.ip) && !local) error=-EADDRNOTAVAIL;
    else if (md_ip_linklocal(logical.ip) && !logical.scope && !e->device.index) error=-EINVAL;
    else if (logical.port && ntohs(logical.port)<n->unprivileged_port
            && !privileged) error=-EACCES;
    struct md_inet_address native=logical;
    struct md_network_port_reservation *reservation=NULL;
    unsigned selected=e->device.index ? e->device.index : logical.scope;
    struct md_network_interface *device=selected ? md_network_interface_find(n,selected,NULL) : NULL;
    if (!error && selected && (!device || !md_network_device_matches(e->device,device))) error=-ENODEV;
    if (!error && e->device.index && logical.scope && e->device.index!=logical.scope) error=-EINVAL;
    if (!error && md_ip_linklocal(logical.ip) && device && !md_network_interface_has(device,logical.ip)) error=-EADDRNOTAVAIL;
    /* A scoped IPv6 bind selects the same live device as SO_BINDTODEVICE. */
    struct md_network_device binding=md_network_device_of(device);
    if (!error && logical.port && conflicts(e,&logical,binding,0)) error=-EADDRINUSE;
    int published=!error && external && publishable(n,logical.ip,device,logical.scope ? device : local);
    if (!error) {
        native.ip=md_ip_is_loopback(logical.ip) ? md_ip_loopback(e->family) : md_ip_any(e->family);
        native.scope=0;
        /* bind/getsockname are nonblocking. Publication and conflict checking
         * share one fabric turn; no guest memory or stream IO is under it. */
        unsigned attempts=logical.port ? 1 : n->local_ports[1]-n->local_ports[0]+1;
        int automatic=!logical.port;
        /* Sibling namespaces can share a NAT address. Start their auto-bind
         * walks independently, including after changing the guest port range. */
        if (automatic && (n->next_port<n->local_ports[0] || n->next_port>n->local_ports[1]))
            n->next_port=n->local_ports[0]+(uint32_t)(n->inode%attempts);
        error=-EADDRINUSE;
        for (unsigned i=0;i<attempts;++i) {
            if (automatic) {
                logical.port=htons((uint16_t)n->next_port++);
                if (n->next_port>n->local_ports[1]) n->next_port=n->local_ports[0];
                if (conflicts(e,&logical,binding,0)) continue;
            }
            if (published) {
                error=md_network_forward_bind(n,e,e->type,&logical,e->v6only,&reservation);
                if (automatic && (error==-EPERM || error==-EACCES)) {
                    /* The host may reserve individual ports. Ask its allocator:
                     * a socket-wide denial still fails immediately. */
                    logical.port=0;
                    error=md_network_forward_bind(n,e,e->type,&logical,e->v6only,&reservation);
                    if (error) break;
                    unsigned port=ntohs(logical.port);
                    if (port<n->local_ports[0] || port>n->local_ports[1] || conflicts(e,&logical,binding,0)) {
                        md_network_forward_bound(reservation,0); reservation=NULL;
                        error=-EADDRINUSE; continue;
                    }
                }
                if (error) { if (automatic && error==-EADDRINUSE) continue; break; }
            }
            if (e->local_carrier) {
                error=md_loopback_bind(n->fabric,fd,e->inode,logical);
                native=logical; break;
            }
            native.port=0;
            if (!md_inet_bind(fd,&native,e->family)) { error=0; break; }
            error=-errno;
            md_network_forward_bound(reservation,0); reservation=NULL;
            if (!automatic || error!=-EADDRINUSE) break;
        }
        if (!error) {
            if (!e->local_carrier && md_inet_name(fd,0,&native)) error=-errno;
            else {
                e->local=logical; e->binding=logical.ip; e->native=native; e->bound=1;
                e->device=binding; e->fixed_port=!automatic;
                e->published=published; e->publication_requested=external;
                move_to_front(e);
                endpoint_changed(e);
            }
        }
    }
    md_network_forward_bound(reservation,!error);
    return error;
}
/* IPV6_V6ONLY is a native option until a socket is bound. Refresh it before
 * validating the first destination, including implicit bind and listen. */
static int binding_options(struct md_network_endpoint *e,int fd) {
    if (e->bound || e->local_carrier || e->family!=AF_INET6) return 0;
    socklen_t size=sizeof(e->v6only);
    return getsockopt(fd,IPPROTO_IPV6,IPV6_V6ONLY,&e->v6only,&size) ? -errno : 0;
}
static int autobind_locked(struct md_network_endpoint *e,int fd,int publish) {
    if (e->bound) return 0;
    return bind_locked(e,fd,(struct md_inet_address){.ip=md_ip_any(e->family)},publish,0);
}
int md_network_endpoint_bind(struct md_fd_object *o,int fd,const struct md_identity *identity,
        const struct sockaddr *a,socklen_t length) {
    if (!md_network_endpoint_is(o)) return -EBADF;
    struct md_network_endpoint *e=(void *)o;
    struct md_inet_address logical;
    struct md_network_namespace *n=e->space;
    pthread_mutex_lock(&n->fabric->lock);
    int error=binding_options(e,fd);
    if (!error) error=address(e,a,length,&logical);
    if (!error) error=bind_locked(e,fd,logical,1,md_identity_capable_in(identity,n->owner,CAP_NET_BIND_SERVICE));
    pthread_mutex_unlock(&n->fabric->lock); return error;
}
int md_network_endpoint_listen(struct md_fd_object *o,int fd,int backlog) {
    if (!md_network_endpoint_is(o)) return -EBADF;
    struct md_network_endpoint *e=(void *)o;
    if (e->type!=SOCK_STREAM) return -EOPNOTSUPP;
    pthread_mutex_lock(&e->space->fabric->lock);
    int error=binding_options(e,fd);
    if (!error) error=autobind_locked(e,fd,1);
    if (error) { pthread_mutex_unlock(&e->space->fabric->lock); return error; }
    struct md_network_port_reservation *reservation=NULL;
    struct md_network_interface *device=md_network_interface_find(e->space,e->device.index,NULL);
    int external=e->published || publishable(e->space,e->local.ip,device,NULL);
    if (!md_network_device_matches(e->device,device)) error=-ENODEV;
    else if (conflicts(e,&e->local,e->device,1)) error=-EADDRINUSE;
    else if (external && !e->published) error=md_network_forward_bind(e->space,e,e->type,&e->local,e->v6only,&reservation);
    if (!error && listen(fd,backlog)) error=-errno;
    if (!error && external) error=md_network_forward_listen(e->space,e,backlog);
    if (!error) { e->listening=e->publication_requested=1; e->backlog=backlog; e->published=external; }
    md_network_forward_bound(reservation,!error);
    pthread_mutex_unlock(&e->space->fabric->lock); return error;
}
int md_network_endpoint_publishes(const void *endpoint,struct md_network_namespace *n,int type,
        const struct md_inet_address *address) {
    const struct md_network_endpoint *e=endpoint;
    if (!e || e->space!=n || e->type!=type || !e->bound || !e->published) return 0;
    struct md_inet_address binding=e->local;
    if (type==SOCK_DGRAM) binding.ip=e->binding;
    return md_inet_equal(&binding,address) || (type==SOCK_DGRAM
        && binding.port==address->port && binding.ip.family==address->ip.family
        && md_ip_unspecified(address->ip));
}
const void *md_network_endpoint_publication(struct md_network_namespace *n,const void *except,int type,
        const struct md_inet_address *address) {
    for (const struct md_network_endpoint *e=n->fabric->endpoints;e;e=e->next)
        if (e!=except && md_network_endpoint_publishes(e,n,type,address)) return e;
    return NULL;
}
int md_network_endpoint_publication_reuse(struct md_network_namespace *n,const struct md_inet_address *address,
        const void *include,const void *except) {
    const struct md_network_endpoint *pending=include;
    int owned=pending!=NULL;
    if (pending && !pending->reuse_address) return 0;
    for (const struct md_network_endpoint *e=n->fabric->endpoints;e;e=e->next)
        if (e!=except && md_network_endpoint_publishes(e,n,SOCK_DGRAM,address)) {
            if (!e->reuse_address) return 0;
            owned=1;
        }
    return owned;
}
static uint64_t reuse_score(const struct md_network_endpoint *e,const struct md_filter_packet *p) {
    uint64_t value=e->inode ^ ((uint64_t)p->source_port<<32) ^ p->destination_port;
    for (unsigned i=0;i<md_ip_size(p->source)/4;++i)
        value=(value ^ p->source.words[i] ^ p->destination.words[i])*UINT64_C(0x9e3779b97f4a7c15);
    value^=value>>30; value*=UINT64_C(0xbf58476d1ce4e5b9); value^=value>>27;
    value*=UINT64_C(0x94d049bb133111eb); return value^(value>>31);
}
static int receives(const struct md_network_endpoint *e,const struct md_network_flow_path *path,int type) {
    return e->space->inode==path->destination && e->type==type && e->bound && !e->accepted
        && (type!=SOCK_STREAM || e->listening)
        && e->local.port==path->translated.destination_port && matches(e,path->translated.destination)
        && (!e->connected || type!=SOCK_DGRAM || (md_ip_equal(e->peer.ip,path->translated.source)
            && e->peer.port==path->translated.source_port));
}
int md_network_endpoint_connected_peer(const void *endpoint,const struct md_network_flow_path *path) {
    const struct md_network_endpoint *e=endpoint;
    return e && e->connected && receives(e,path,SOCK_DGRAM);
}
int md_network_endpoint_can_reply(const void *endpoint,const struct md_network_flow_path *path) {
    const struct md_network_endpoint *e=endpoint;
    return receives(e,path,SOCK_DGRAM) && !device_admits(e,md_network_flow_input(path));
}
int md_network_endpoint_reply(struct md_network_fabric *f,const struct md_network_flow_path *path,
        const struct md_inet_address *native) {
    if (!md_ip_is_loopback(native->ip)) return 0;
    for (struct md_network_endpoint *e=f->endpoints;e;e=e->next)
        if (e->native.port==native->port && md_network_endpoint_can_reply(e,path)) return 1;
    return 0;
}
int md_network_endpoint_resolve(struct md_network_fabric *f,struct md_network_flow_path *path,int type,
        struct md_inet_address *native,const void **endpoint) {
    struct md_inet_address logical={.ip=path->translated.destination,
        .port=path->translated.destination_port};
    *native=logical;
    if (endpoint) *endpoint=NULL;
    if (!path->destination) return 0;
    struct md_network_namespace *n=md_network_space_find(f,path->destination);
    if (!n) return -ENETUNREACH;
    int excluded=0;
    struct md_network_endpoint *best=NULL;
    unsigned specificity=0;
    uint64_t score=0;
    for (struct md_network_endpoint *e=f->endpoints;e;e=e->next)
        if (receives(e,path,type)) {
            if (device_admits(e,md_network_flow_input(path))) { excluded=1; continue; }
            unsigned candidate=(e->connected ? 8 : 0)+(!md_ip_unspecified(e->local.ip) ? 4 : 0)
                +(e->device.index ? 2 : 0)+(e->family==logical.ip.family ? 1 : 0);
            uint64_t hash=e->reuse_port ? reuse_score(e,&path->translated) : 0;
            if (!best || candidate>specificity || (candidate==specificity && e->reuse_port && best->reuse_port && hash>score)) {
                best=e; specificity=candidate; score=hash;
            }
        }
    if (best) {
        if (best->device.index) path->mediated=1;
        if (endpoint) *endpoint=best;
        *native=best->native; native->ip=md_ip_loopback(logical.ip.family); return 0;
    }
    return !excluded && n->mode==MD_NETWORK_ROUTED && md_ip_is_loopback(logical.ip) ? 0 : -ECONNREFUSED;
}
static struct md_ip_address socket_destination(struct md_network_endpoint *e,struct md_ip_address source,
        struct md_ip_address destination,unsigned output) {
    if (!md_ip_unspecified(destination)) return destination;
    /* Linux treats an unspecified socket destination as local, not a default
     * route. Keep this out of packet ingress and wildcard bind handling. */
    if (destination.family==AF_INET) {
        if (md_ip_unspecified(source) && output)
            source=md_network_interface_source(md_network_interface_find(e->space,output,NULL),destination);
        return source.family==AF_INET && !md_ip_unspecified(source) ? source : md_ip_loopback(AF_INET);
    }
    return md_ip_loopback(source.family==AF_INET ? AF_INET : AF_INET6);
}
static int destination_locked(struct md_network_endpoint *e,int fd,struct md_inet_address logical,
        struct md_network_packet_info *info,struct sockaddr_storage *out,socklen_t *out_length) {
    struct md_network_namespace *n=e->space;
    int error=0;
    struct md_inet_address native=logical;
    struct md_inet_address local=e->local;
    local.ip=e->binding;
    int multicast=md_ip_multicast(logical.ip);
    if (multicast && md_ip_multicast(local.ip)) local.ip=md_ip_any(logical.ip.family);
    unsigned selected=e->device.index ? e->device.index : md_ip_linklocal(logical.ip) ? logical.scope : 0;
    if (multicast && !selected) selected=logical.scope;
    if (e->device.index && logical.scope && e->device.index!=logical.scope) error=-EINVAL;
    if (info) {
        struct md_network_interface *link=info->interface ? md_network_interface_find(n,info->interface,NULL) : NULL;
        if (info->interface && !link) error=-ENODEV;
        else if (info->interface && ((selected && selected!=info->interface)
                || (logical.scope && logical.scope!=info->interface))) error=-EINVAL;
        else if (!md_ip_unspecified(info->source)) {
            struct md_network_interface *source=md_network_local_interface(n,info->source,0);
            if (!source) error=-EADDRNOTAVAIL;
            else if (link && source!=link) error=-EINVAL;
            else local.ip=info->source;
        }
    }
    if (!error && info && info->interface) selected=info->interface;
    if (!error && multicast && !selected)
        error=md_network_multicast_output(n,&e->multicast[logical.ip.family==AF_INET6],&selected);
    /* Per-message packet info supplies the scope before destination validation. */
    struct md_network_interface *device=selected ? md_network_interface_find(n,selected,NULL) : NULL;
    if (!error && selected && (!device || !md_network_device_matches(e->device,device))) error=-ENODEV;
    if (!error && md_ip_linklocal(logical.ip) && !selected) error=-EINVAL;
    if (!error && device && !(device->info.flags&IFF_UP)) error=-ENETUNREACH;
    if (error) return error;
    logical.ip=socket_destination(e,local.ip,logical.ip,selected);
    if (e->local_carrier && !md_ip_is_loopback(logical.ip)) return -ENETUNREACH;
    struct md_network_route_entry entry={0};
    struct md_network_interface *route=NULL;
    if (fd>=0 || selected)
        route=md_network_policy_route(n,local.ip,logical.ip,e->mark,selected,&entry,selected ? &error : NULL);
    if (error) return error;
    if (fd>=0) {
        if (!e->local_carrier && e->family==AF_INET6 && route) {
            error=md_network_transport_apply(&e->transport,fd,e->type,md_network_route_transport(route,&entry));
            if (error) return error;
        }
        error=autobind_locked(e,fd,0);
        if (error) return error;
        e->source=md_network_route_source(n,route,&entry,logical.ip);
        local.port=e->local.port;
    }
    if (!out) return 0;
    if (multicast && e->type==SOCK_DGRAM) {
        struct md_filter_packet packet={.source=local.ip,.source_port=local.port,
            .destination=logical.ip,.destination_port=logical.port,.protocol=e->protocol,.state=8,.mark=e->mark};
        error=md_network_forward_group(n,e,&e->native,&packet,selected,info && info->hops_set ? info->hops : -1,&native);
    } else if (e->local_carrier || !md_network_forward_destination(n,e,e->type,&local,&logical,
            md_network_device_of(device),&native)) {
        struct md_filter_packet packet={.source=local.ip,.source_port=local.port,
            .destination=logical.ip,.destination_port=logical.port,.protocol=e->protocol,.state=8,.mark=e->mark};
        struct md_network_flow_path path;
        error=md_network_flow_route(n,&packet,0,selected,&path);
        const void *receiver=NULL;
        if (!error) error=md_network_endpoint_resolve(n->fabric,&path,e->type,&native,&receiver);
        if (e->local_carrier) {
            if (error) return error;
            const struct md_network_endpoint *peer=receiver;
            if (!peer || !peer->local_carrier || peer->space!=n || !md_ip_is_loopback(path.translated.destination))
                return -ENETUNREACH;
            if (path.mediated) return -EOPNOTSUPP;
            error=direct_path(e,&path);
            if (error) return error;
            if (info) *info=(struct md_network_packet_info){0};
            return md_loopback_address(n->fabric,peer->inode,peer->native,out,out_length);
        }
        /* A private datagram's queued source must outlive the sending socket.
         * The existing bounded flow owner retains both logical directions. */
        if (!error && e->type==SOCK_DGRAM && path.destination) path.mediated=1;
        if (!error && e->device.index) path.mediated=1;
        if (!error && path.mediated) {
            struct md_inet_address target=native;
            error=md_network_forward_route(n,e,e->type,&e->native,&target,receiver,&path,&native);
        } else if (!error) error=direct_path(e,&path);
    }
    if (!error) {
        error=md_inet_encode(&native,e->family,out,out_length);
        if (info) *info=(struct md_network_packet_info){.source=e->native.ip,.destination=md_ip_any(e->family)};
    }
    return error;
}
int md_network_endpoint_prepare(struct md_fd_object *o,int fd,const struct sockaddr *a,socklen_t length,
        struct md_network_packet_info *info,struct sockaddr_storage *out,socklen_t *out_length) {
    if (!md_network_endpoint_is(o)) return -EBADF;
    struct md_network_endpoint *e=(void *)o;
    struct md_inet_address logical;
    pthread_mutex_lock(&e->space->fabric->lock);
    int error=binding_options(e,fd);
    if (!error) error=address(e,a,length,&logical);
    if (!error) error=destination_locked(e,fd,logical,info,out,out_length);
    pthread_mutex_unlock(&e->space->fabric->lock); return error;
}
static struct md_ip_address source_address(struct md_network_namespace *n,struct md_ip_address target) {
    struct md_network_route_entry route;
    struct md_network_interface *l=md_network_route_find(n,target,&route);
    return md_network_route_source(n,l,&route,target);
}
int md_network_endpoint_service_open(struct md_network_namespace *n,struct md_inet_address local,unsigned device,
        struct md_fd_object **out,int *fd) {
    *out=NULL; *fd=-1;
    if (local.ip.family!=AF_INET && local.ip.family!=AF_INET6) return -EAFNOSUPPORT;
    struct md_network_endpoint *e=create(n,local.ip.family,SOCK_DGRAM,IPPROTO_UDP);
    if (!e) return -ENOMEM;
    e->device=md_network_device_by_index(n,device); e->v6only=local.ip.family==AF_INET6;
    int native=socket(e->family,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    int error=native<0 ? -errno : 0;
    if (!error && e->v6only && setsockopt(native,IPPROTO_IPV6,IPV6_V6ONLY,&e->v6only,sizeof(e->v6only))) error=-errno;
    struct stat st;
    if (!error && fstat(native,&st)) error=-errno;
    if (!error) { e->inode=st.st_ino; error=bind_locked(e,native,local,1,1); }
    if (error) {
        free_endpoint(e);
        if (native>=0) close(native);
        return error;
    }
    *out=&e->object; *fd=native; return 0;
}
void md_network_endpoint_service_close(struct md_fd_object *object) {
    if (!object) return;
    struct md_network_endpoint *e=(void *)object;
    detach(e); free_endpoint(e);
}
int md_network_endpoint_service_destination(struct md_fd_object *object,struct md_inet_address target,
        struct sockaddr_storage *out,socklen_t *size) {
    return destination_locked((void *)object,-1,target,NULL,out,size);
}
static int set_mark(struct md_network_endpoint *e,uint32_t mark) {
    if (mark==e->mark) return 0;
    if (e->type==SOCK_DGRAM) {
        /* Direct carriers cannot be recalled. Validate every retained tuple
         * before publishing a change to any of them under the fabric lock. */
        for (struct direct_path *p=e->direct;p;p=p->next) {
            uint32_t old=p->path.original.mark;
            p->path.original.mark=mark;
            int error=md_network_flow_admits(e->space,e->space->filter,&p->path);
            p->path.original.mark=old;
            if (error) return error;
        }
        for (struct direct_path *p=e->direct;p;p=p->next) p->path.original.mark=mark;
        md_network_forward_datagram_mark(e->space,e,mark);
    } else if (e->connected || e->direct || md_network_forward_endpoint_active(e->space,e)) return -EBUSY;
    e->mark=mark;
    return 0;
}
int md_network_endpoint_sockopt(struct md_fd_object *o,int fd,const struct md_identity *identity,int writing,unsigned level,unsigned option,
        void *buffer,socklen_t *size) {
    if (!md_network_endpoint_is(o)) return -EBADF;
    struct md_network_endpoint *e=(void *)o;
    if ((int)*size<0) return -EINVAL;
    if (level==SOL_SOCKET && option==SO_BINDTOIFINDEX && writing) {
        int value;
        if (*size<sizeof(value)) return -EINVAL;
        memcpy(&value,buffer,sizeof(value));
        return device_set(o,identity,NULL,value);
    }
    pthread_mutex_lock(&e->space->fabric->lock);
    int error=0;
    if (e->local_carrier && ((level==SOL_SOCKET && (option==SO_PROTOCOL || option==SO_DOMAIN))
            || (level==IPPROTO_IPV6 && option==IPV6_V6ONLY && e->family==AF_INET6)
            || (level==IPPROTO_TCP && option==TCP_NODELAY && e->type==SOCK_STREAM))) {
        int value=level==SOL_SOCKET ? (option==SO_DOMAIN ? (int)e->family : e->protocol)
            : level==IPPROTO_IPV6 ? e->v6only : e->nodelay;
        if (writing && level==SOL_SOCKET) error=-ENOPROTOOPT;
        else if (writing && (*size<sizeof(value) || (level==IPPROTO_IPV6 && e->bound))) error=-EINVAL;
        else if (writing) {
            memcpy(&value,buffer,sizeof(value));
            if (level==IPPROTO_IPV6) e->v6only=!!value; else e->nodelay=!!value;
        } else { if (*size>sizeof(value)) *size=sizeof(value); memcpy(buffer,&value,*size); }
    } else if (e->local_carrier && (!md_network_endpoint_option(level,option) || level!=SOL_SOCKET)) error=-ENOPROTOOPT;
    else if (md_network_multicast_option(level,option)) {
        error=e->type!=SOCK_DGRAM ? -EOPNOTSUPP : md_network_multicast_option_io(e->space,
            &e->multicast[level==IPPROTO_IPV6],e->family,e->device,writing,level,option,buffer,size);
    } else if (level==SOL_SOCKET && option==SO_MARK) {
        if (writing) {
            if (*size<sizeof(e->mark)) error=-EINVAL;
            else if (!md_identity_capable_in(identity,e->space->owner,CAP_NET_ADMIN)) error=-EPERM;
            else {
                uint32_t mark; memcpy(&mark,buffer,sizeof(mark));
                error=set_mark(e,mark);
            }
        } else { if (*size>sizeof(e->mark)) *size=sizeof(e->mark); memcpy(buffer,&e->mark,*size); }
    } else if (level==SOL_SOCKET && (option==SO_BINDTOIFINDEX || option==SO_PRIORITY)) {
        int value=option==SO_PRIORITY ? e->priority : (int)e->device.index;
        if (writing) {
            if (*size<sizeof(value)) error=-EINVAL;
            else {
                memcpy(&value,buffer,sizeof(value));
                if ((value<0 || value>6) && !md_identity_capable_in(identity,e->space->owner,CAP_NET_ADMIN)) error=-EPERM;
                else e->priority=value;
            }
        } else {
            if (*size>sizeof(value)) *size=sizeof(value);
            memcpy(buffer,&value,*size);
        }
    } else if (level==SOL_SOCKET && option==SO_ERROR && !writing) {
        int value=0; socklen_t length=sizeof(value);
        if (getsockopt(fd,SOL_SOCKET,SO_ERROR,&value,&length)) error=-errno;
        if (!error) {
            md_network_connection_error(e->connection,&value);
            if (*size>sizeof(value)) *size=sizeof(value);
            memcpy(buffer,&value,*size);
        }
    } else if (level==SOL_SOCKET && (option==SO_REUSEADDR || option==SO_REUSEPORT)) {
        int *setting=option==SO_REUSEADDR ? &e->reuse_address : &e->reuse_port;
        if (writing) {
            if (*size<sizeof(int)) error=-EINVAL;
            else {
                int value; memcpy(&value,buffer,sizeof(value));
                /* Reuse belongs to the logical bind and its publication.
                 * Private carriers need unique ports: the host must not
                 * dispatch a packet again after we selected its receiver. */
                int previous=*setting;
                if (previous!=!!value) {
                    *setting=!!value;
                    if (option==SO_REUSEADDR && e->type==SOCK_DGRAM && e->published)
                        error=md_network_forward_reuse(e->space,e);
                    if (error) {
                        *setting=previous;
                        md_network_forward_reuse(e->space,e);
                    } else if (option==SO_REUSEPORT) endpoint_changed(e);
                }
            }
        } else { if (*size>sizeof(int)) *size=sizeof(int); memcpy(buffer,setting,*size); }
    } else if (writing) {
        int value;
        if (*size<sizeof(value)) error=-EINVAL;
        else {
            memcpy(&value,buffer,sizeof(value));
            if (e->family==AF_INET6) {
                int current=level==IPPROTO_TCP ? e->transport.user_mss
                    : option==IPV6_MTU ? e->transport.user_mtu : e->transport.user_hops;
                /* A relayed connection has two native legs. Until changing
                 * both is supported, do not acknowledge only the local leg. */
                error=current!=value && md_network_forward_endpoint_active(e->space,e) ? -EBUSY
                    : md_network_transport_set(&e->transport,fd,e->type,level,option,value);
            } else error=setsockopt(fd,level,option,&value,sizeof(value)) ? -errno : 0;
        }
    } else {
        int value; socklen_t length=sizeof(value);
        if (getsockopt(fd,level,option,&value,&length)) error=-errno;
        if (!error) {
            if (level==IPPROTO_IPV6 && option==IPV6_MTU && e->transport.route.mtu
                    && e->transport.route.mtu<(unsigned)value) value=(int)e->transport.route.mtu;
            if (*size>sizeof(value)) *size=sizeof(value);
            memcpy(buffer,&value,*size);
        }
    }
    pthread_mutex_unlock(&e->space->fabric->lock);
    return error;
}
void md_network_endpoint_transport(const void *object,struct md_network_transport *out) {
    *out=(struct md_network_transport)MD_NETWORK_TRANSPORT_INITIALIZER;
    if (!md_network_endpoint_is(object)) return;
    const struct md_network_endpoint *e=object;
    out->user_mtu=e->transport.user_mtu;
    out->user_hops=e->transport.user_hops;
    out->user_mss=e->transport.user_mss;
}
struct md_network_connection *md_network_endpoint_connection(const void *o) {
    return md_network_endpoint_is(o) ? ((const struct md_network_endpoint *)o)->connection : NULL;
}
int md_network_endpoint_connect_begin(const void *o) {
    return md_network_connection_begin(md_network_endpoint_connection(o));
}
void md_network_endpoint_connect_complete(const void *o,int result) {
    md_network_connection_complete(md_network_endpoint_connection(o),result);
}
int md_network_endpoint_connect_result(struct md_fd_object *o,int *wait) {
    return md_network_connection_result(md_network_endpoint_connection(o),wait);
}
void md_network_endpoint_connect_reported(struct md_fd_object *o,int result) {
    if (result>=0 || result==-EINPROGRESS || result==-EALREADY) return;
    int error;
    md_network_connection_error(md_network_endpoint_connection(o),&error);
}
static int change_peer(struct md_fd_object *o,int fd,const struct sockaddr *a,socklen_t length,
        const struct sockaddr *datagram,socklen_t size) {
    if (!md_network_endpoint_is(o)) return -EBADF;
    struct md_network_endpoint *e=(void *)o;
    struct md_inet_address peer={.ip=md_ip_any(e->family)},native;
    int disconnect=length>=sizeof(sa_family_t) && a->sa_family==AF_UNSPEC;
    pthread_mutex_lock(&e->space->fabric->lock);
    int error=disconnect ? 0 : address(e,a,length,&peer);
    if (error) goto done;
    /* A UDP peer change never waits for a handshake. Keep the kernel change
     * and route publication indivisible to the forwarder. TCP gets here only
     * after the caller has performed the potentially blocking operation. */
    if (datagram && connect(fd,datagram,size)) { error=-errno; goto done; }
    if (e->local_carrier) native=e->native;
    else if (md_inet_name(fd,0,&native)) { error=-errno; goto done; }
    /* A fixed guest port uses an ephemeral private carrier. AF_UNSPEC can
     * release the latter, but must leave the guest binding and listener in
     * place. Restore only the carrier before publishing the new route. */
    if (disconnect && e->type==SOCK_DGRAM && e->fixed_port && !native.port) {
        if (md_inet_bind(fd,&native,e->family) || md_inet_name(fd,0,&native)) error=-errno;
    }
    if (disconnect) md_network_forward_endpoint_disconnected(e->space,e,!native.port);
    else peer.ip=socket_destination(e,e->binding,peer.ip,e->device.index);
    e->peer=peer; e->connected=!disconnect; e->native=native;
    if (disconnect) {
        endpoint_changed(e);
        md_network_connection_reset(e->connection);
        clear_direct(e);
        e->source=md_ip_any(e->family);
        e->local.ip=e->binding;
        if (!native.port) { e->bound=e->fixed_port=0; e->local.port=0; e->published=e->publication_requested=0; }
    } else {
        if (!e->bound) { e->local=native; e->local.ip=e->binding; e->bound=1; }
        endpoint_changed(e);
        /* Like Linux, an assigned UDP source survives reconnect until an
         * AF_UNSPEC disconnect resets it to the original binding. */
        if (md_ip_unspecified(e->local.ip)) e->local.ip=source_address(e->space,peer.ip);
    }
done:
    pthread_mutex_unlock(&e->space->fabric->lock); return error;
}
int md_network_endpoint_connected(struct md_fd_object *o,int fd,const struct sockaddr *a,socklen_t length) {
    return change_peer(o,fd,a,length,NULL,0);
}
int md_network_endpoint_datagram_connect(struct md_fd_object *o,int fd,const struct sockaddr *a,socklen_t length,
        const struct sockaddr *transport,socklen_t size) {
    if (!md_network_endpoint_datagram(o) || !transport) return -EINVAL;
    return change_peer(o,fd,a,length,transport,size);
}
int md_network_endpoint_name(struct md_fd_object *o,int fd,int peer,struct sockaddr_storage *out,socklen_t *size) {
    if (!md_network_endpoint_is(o)) return -EBADF;
    struct md_network_endpoint *e=(void *)o;
    struct md_inet_address native;
    if (!e->local_carrier && md_inet_name(fd,peer,&native)) return -errno;
    pthread_mutex_lock(&e->space->fabric->lock);
    struct md_inet_address result=peer ? e->peer : e->local;
    if (peer && ((e->local_carrier && !e->connected) || md_network_connection_result(e->connection,NULL))) {
        pthread_mutex_unlock(&e->space->fabric->lock); return -ENOTCONN;
    }
    if (!e->local_carrier && (peer ? !e->connected : !e->bound)) result=native;
    int error=md_inet_encode(&result,e->family,out,size);
    pthread_mutex_unlock(&e->space->fabric->lock); return error;
}
int md_network_endpoint_source(struct md_fd_object *o,struct sockaddr_storage *address,socklen_t *length) {
    return md_network_endpoint_source_info(o,address,length,NULL);
}
int md_network_endpoint_source_info(struct md_fd_object *o,struct sockaddr_storage *address,socklen_t *length,
        struct md_network_packet_info *info) {
    if (!md_network_endpoint_is(o)) return -EBADF;
    struct md_network_endpoint *e=(void *)o;
    struct md_inet_address decoded,*a=&decoded;
    if (e->local_carrier) {
        pthread_mutex_lock(&e->space->fabric->lock);
        int directory=e->space->fabric->loopback_directory-1;
        struct md_ip_address local=e->local.ip;
        pthread_mutex_unlock(&e->space->fabric->lock);
        int error=md_loopback_source(directory,address,*length,a);
        if (error) return error;
        if (md_ip_unspecified(a->ip)) a->ip=md_ip_loopback(e->family==AF_INET ? AF_INET : a->ip.family);
        if (md_ip_unspecified(local)) local=md_ip_loopback(a->ip.family);
        if (info) *info=(struct md_network_packet_info){.interface=1,.source=local,.destination=local};
        return md_inet_encode(a,e->family,address,length);
    }
    int error=md_inet_decode((void *)address,*length,a);
    if (error) return error;
    /* Logical inter-namespace traffic is transported over native loopback.
     * An internet peer sharing a local ephemeral port is still that peer. */
    pthread_mutex_lock(&e->space->fabric->lock);
    struct md_ip_address local=e->local.ip;
    unsigned input=0;
    struct md_network_packet_info provenance={0};
    int forwarded=md_ip_is_loopback(a->ip) && md_network_forward_source(e->space,e->type,a,&provenance);
    if (forwarded) { local=provenance.destination; input=provenance.interface; }
    if (md_ip_is_loopback(a->ip) && !forwarded)
      for (struct md_network_endpoint *other=e->space->fabric->endpoints;other;other=other->next)
        if (other->bound && !other->accepted && other->type==e->type && other->native.port==a->port
                && (other->family==a->ip.family || (other->family==AF_INET6 && !other->v6only))
                && (md_ip_unspecified(other->native.ip) || md_ip_equal(other->native.ip,a->ip))) {
            *a=other->local;
            if (md_ip_unspecified(a->ip)) a->ip=!md_ip_unspecified(other->source) ? other->source
                : source_address(other->space,e->local.ip);
            if (md_ip_unspecified(local)) for (struct direct_path *p=other->direct;p;p=p->next)
                if (p->path.destination==e->space->inode
                        && p->path.translated.destination_port==e->local.port) {
                    local=p->path.translated.destination; break;
                }
            break;
        }
    if (md_ip_unspecified(local)) local=source_address(e->space,a->ip);
    struct md_network_interface *link=input ? md_network_interface_find(e->space,input,NULL)
        : e->local.scope ? md_network_interface_find(e->space,e->local.scope,NULL)
        : md_network_local_interface(e->space,local,0);
    if (md_ip_linklocal(a->ip)) a->scope=link ? link->info.index : 0;
    if (info) {
        *info=(struct md_network_packet_info){.interface=link ? link->info.index : 0,
            .source=md_ip_multicast(local) ? md_network_interface_source(link,a->ip) : local,.destination=local,
            .hops=provenance.hops,.hops_set=provenance.hops_set};
    }
    error=md_inet_encode(a,e->family,address,length);
    pthread_mutex_unlock(&e->space->fabric->lock); return error;
}
int md_network_endpoint_accept(struct md_fd_object *o,int fd,struct md_fd_object **out) {
    if (!md_network_endpoint_is(o)) return -EBADF;
    struct md_network_endpoint *parent=(void *)o;
    struct sockaddr_storage peer; socklen_t length=sizeof(peer);
    if (getpeername(fd,(void *)&peer,&length)) return -errno;
    struct stat st;
    if (fstat(fd,&st)) return -errno;
    struct md_network_packet_info info;
    int error=md_network_endpoint_source_info(o,&peer,&length,&info); if (error) return error;
    struct md_network_endpoint *e=create(parent->space,parent->family,parent->type,parent->protocol);
    if (!e) return -ENOMEM;
    pthread_mutex_lock(&parent->space->fabric->lock);
    e->local=parent->local; e->native=parent->native; e->bound=e->connected=e->accepted=1;
    e->local_carrier=parent->local_carrier;
    e->reuse_address=parent->reuse_address; e->reuse_port=parent->reuse_port;
    e->nodelay=parent->nodelay;
    if (md_ip_unspecified(e->local.ip)) e->local.ip=info.destination;
    if (md_ip_linklocal(e->local.ip)) e->local.scope=info.interface;
    e->device=parent->device; e->v6only=parent->v6only; e->binding=e->local.ip;
    e->transport=parent->transport; e->priority=parent->priority; e->mark=parent->mark;
    e->inode=st.st_ino; e->uid=parent->uid;
    error=md_inet_decode((void *)&peer,length,&e->peer);
    if (!error && e->family==AF_INET6 && !e->local_carrier) {
        struct md_network_route_entry route={0};
        struct md_network_interface *link=md_network_policy_route(e->space,e->local.ip,e->peer.ip,e->mark,e->device.index,&route,NULL);
        if (link) error=md_network_transport_apply(&e->transport,fd,e->type,md_network_route_transport(link,&route));
    }
    for (struct md_network_endpoint *client=parent->space->fabric->endpoints;client && !error;client=client->next)
        if (client->type==SOCK_STREAM)
            for (struct direct_path *p=client->direct;p && !error;p=p->next)
                if (p->path.destination==parent->space->inode
                        && md_ip_equal(p->path.original.source,e->peer.ip) && p->path.original.source_port==e->peer.port
                        && p->path.translated.destination_port==e->local.port) error=direct_path(e,&p->path);
    if (!error) attach_guest(e);
    pthread_mutex_unlock(&parent->space->fabric->lock);
    if (error) { free_endpoint(e); return error; }
    *out=&e->object; return 0;
}
static int in_table(const struct md_network_endpoint *e,const struct md_network_namespace *n,
        unsigned family,int protocol) {
    /* Route addresses may be normalized to IPv4 on a dual-stack socket.
     * The socket's own ABI family still selects its proc table. */
    return e->space==n && e->family==family && e->protocol==protocol && e->inode && e->bound;
}
int md_network_endpoint_snapshot(struct md_network_namespace *n,unsigned family,int protocol,
        struct md_network_endpoint_table *out) {
    *out=(struct md_network_endpoint_table){0};
    if (!md_network_namespace_managed(n)) return -EXDEV;
    pthread_mutex_lock(&n->fabric->lock);
    size_t count=0;
    for (struct md_network_endpoint *e=n->fabric->endpoints;e;e=e->next)
        if (in_table(e,n,family,protocol)) ++count;
    if (!count) { pthread_mutex_unlock(&n->fabric->lock); return 0; }
    struct md_network_endpoint_info *items=calloc(count,sizeof(*items));
    if (!items) { pthread_mutex_unlock(&n->fabric->lock); return -ENOMEM; }
    size_t native=0,local=count;
    for (struct md_network_endpoint *e=n->fabric->endpoints;e;e=e->next) {
        if (!in_table(e,n,family,protocol)) continue;
        int result=e->connected ? md_network_connection_result(e->connection,NULL) : 0;
        unsigned state=e->listening ? TCP_LISTEN : !e->connected ? TCP_CLOSE
            : result==-EINPROGRESS ? TCP_SYN_SENT : result ? TCP_CLOSE : TCP_ESTABLISHED;
        size_t index=e->local_carrier ? --local : native++;
        items[index]=(struct md_network_endpoint_info){
            .inode=e->inode,.uid=e->uid,.state=state,.local=e->local,.peer=e->peer};
    }
    pthread_mutex_unlock(&n->fabric->lock);
    *out=(struct md_network_endpoint_table){.items=items,.count=count,.native_count=native};
    return 0;
}
