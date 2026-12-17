#include "network_neighbor.h"
#include "network_internal.h"
#include "network_message.h"
#include "network_stack.h"
#include "netlink_attributes.h"
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>
#include <linux/sockios.h>
#include <stdlib.h>
#include <string.h>

struct entry { unsigned index,family; uint64_t lifetime; struct md_ip_address ip; unsigned char mac[6]; uint16_t state; };
struct md_network_neighbors { unsigned references,count; struct entry entries[]; };
struct md_network_neighbors *md_network_neighbors_retain(struct md_network_neighbors *s) { if(s) ++s->references; return s; }
void md_network_neighbors_release(struct md_network_neighbors *s) { if(s && !--s->references) free(s); }
static int compare(const struct entry *a,const struct entry *b) {
    if(a->index!=b->index) return a->index<b->index ? -1 : 1;
    if(a->family!=b->family) return a->family<b->family ? -1 : 1;
    return a->family==AF_BRIDGE ? memcmp(a->mac,b->mac,6) : memcmp(a->ip.bytes,b->ip.bytes,md_ip_size(a->ip));
}
/* A miss also gives the insertion point. Interface lifetimes are not keys:
 * a retired interface can never leave a second value at the same address. */
static unsigned lower_bound(const struct md_network_neighbors *s,const struct entry *key) {
    unsigned lo=0,hi=s ? s->count : 0;
    while(lo<hi) {
        unsigned mid=lo+(hi-lo)/2;
        if(compare(&s->entries[mid],key)<0) lo=mid+1;
        else hi=mid;
    }
    return lo;
}
static const struct entry *find(const struct md_network_neighbors *s,const struct entry *key,unsigned *position) {
    unsigned i=lower_bound(s,key);
    if(position) *position=i;
    return s && i<s->count && !compare(&s->entries[i],key) ? &s->entries[i] : NULL;
}
static int equal(const struct entry *a,const struct entry *b) {
    return b && a->lifetime==b->lifetime && a->state==b->state
        && md_ip_equal(a->ip,b->ip) && !memcmp(a->mac,b->mac,6);
}
static int live(struct md_network_namespace *n,const struct entry *e) {
    const struct md_network_interface *l=md_network_interface_find(n,e->index,NULL);
    return l && l->policy_id==e->lifetime;
}
int md_network_neighbor_mac(struct md_network_namespace *n,const struct md_network_interface *l,
        struct md_ip_address ip,unsigned char mac[6]) {
    const struct entry key={.index=l->info.index,.family=ip.family,.ip=ip};
    const struct entry *e=find(n->neighbors,&key,NULL);
    if(!e || e->lifetime!=l->policy_id) return 0;
    memcpy(mac,e->mac,6); return 1;
}
int md_network_neighbor_remote(struct md_network_namespace *n,const struct md_network_interface *l,
        const unsigned char mac[6],struct md_ip_address *remote) {
    struct entry key={.index=l->info.index,.family=AF_BRIDGE}; memcpy(key.mac,mac,6);
    const struct entry *e=find(n->neighbors,&key,NULL);
    if(!e || e->lifetime!=l->policy_id) return 0;
    *remote=e->ip; return 1;
}
static int reply(struct md_network_message *out,const struct nlmsghdr *h,uint32_t port,int dump,const struct entry *e) {
    struct ndmsg m={.ndm_family=e->family,.ndm_ifindex=(int)e->index,.ndm_state=e->state,
        .ndm_flags=e->family==AF_BRIDGE ? NTF_SELF : 0,.ndm_type=RTN_UNICAST};
    int error=md_network_message_begin(out,h,port,RTM_NEWNEIGH,dump,&m,sizeof(m));
    if(!error) error=md_network_message_attribute(out,NDA_DST,e->ip.bytes,md_ip_size(e->ip));
    if(!error) error=md_network_message_attribute(out,NDA_LLADDR,e->mac,6);
    return error;
}
static unsigned announce(struct md_network_namespace *n,const struct entry *e,unsigned type) {
    union { struct nlmsghdr align; unsigned char bytes[128]; } packet;
    struct md_network_message out={.data=packet.bytes,.capacity=sizeof(packet)};
    const struct nlmsghdr h={0};
    if(reply(&out,&h,0,0,e)) return 0;
    packet.align.nlmsg_type=type;
    return md_network_broadcast(n,RTNLGRP_NEIGH,packet.bytes,out.size);
}
/* Replace one sorted range. A retained snapshot belongs to a rollback journal;
 * final device close owns its snapshot exclusively and never needs to allocate. */
static int splice_entries(struct md_network_namespace *n,unsigned first,unsigned remove,const struct entry *insert) {
    struct md_network_neighbors *old=n->neighbors,*next=NULL;
    unsigned old_count=old ? old->count : 0;
    unsigned tail=old_count-first-remove,count=first+(insert!=NULL)+tail;
    if(count>1024) return -ENOSPC;
    if(count) {
        if(count<=old_count && old->references==1) next=old;
        else {
            next=malloc(sizeof(*next)+count*sizeof(struct entry));
            if(!next) return -ENOMEM;
            next->references=1;
            if(first) memcpy(next->entries,old->entries,first*sizeof(struct entry));
        }
        if(tail && (next!=old || remove!=(insert!=NULL)))
            memmove(next->entries+first+(insert!=NULL),old->entries+first+remove,tail*sizeof(struct entry));
        if(insert) next->entries[first]=*insert;
        next->count=count;
    }
    if(next!=old) { n->neighbors=next; md_network_neighbors_release(old); }
    return 0;
}
int md_network_neighbors_remove_link(struct md_network_namespace *n,unsigned index,uint32_t groups) {
    const struct md_network_neighbors *s=n->neighbors;
    if(!s) return 0;
    unsigned first=lower_bound(s,&(struct entry){.index=index}),end=first;
    while(end<s->count && s->entries[end].index==index) ++end;
    if(first==end) return 0;
    if(groups&RTMGRP_NEIGH)
        for(unsigned i=first;i<end;++i) announce(n,&s->entries[i],RTM_DELNEIGH);
    return splice_entries(n,first,end-first,NULL);
}
int md_network_neighbors_control(struct md_network_namespace *n,const struct nlmsghdr *h,uint32_t port,int dump,
        struct md_network_message *out) {
    if(h->nlmsg_len<NLMSG_LENGTH(sizeof(struct ndmsg))) return -EINVAL;
    const struct ndmsg *m=NLMSG_DATA(h);
    if(m->ndm_ifindex<0 || m->ndm_pad1 || m->ndm_pad2) return -EINVAL;
    if(m->ndm_family!=AF_UNSPEC && m->ndm_family!=AF_INET && m->ndm_family!=AF_INET6 && m->ndm_family!=AF_BRIDGE) return -EAFNOSUPPORT;
    struct entry key={.index=(unsigned)m->ndm_ifindex,.family=m->ndm_family};
    int has_ip=0,has_mac=0;
    uint64_t seen=0;
    struct md_netlink_cursor cursor={(const char *)m+NLMSG_ALIGN(sizeof(*m)),h->nlmsg_len-NLMSG_LENGTH(sizeof(*m))};
    struct md_netlink_attribute a; int error;
    while((error=md_netlink_field_next(&cursor,&a,&seen))>0) {
        if(a.type==NDA_DST) {
            if((a.size!=4 && a.size!=16) || (key.family!=AF_BRIDGE && a.size!=md_ip_size(md_ip_any(key.family)))) return -EINVAL;
            key.ip=md_ip_load(a.size==4 ? AF_INET : AF_INET6,a.data); has_ip=1;
        } else if(a.type==NDA_LLADDR) {
            if(md_netlink_read(&a,key.mac,sizeof(key.mac))) return -EINVAL;
            has_mac=1;
        } else if(a.type==NDA_IFINDEX && dump) {
            if(key.index || md_netlink_read(&a,&key.index,sizeof(key.index))) return -EINVAL;
        } else return -EOPNOTSUPP;
    }
    if(error) return error;
    if(h->nlmsg_type==RTM_GETNEIGH && dump) {
        if(has_ip || has_mac || m->ndm_state || m->ndm_type || (m->ndm_flags&~NTF_SELF)) return -EOPNOTSUPP;
        for(unsigned i=0;n->neighbors && i<n->neighbors->count;++i) {
            const struct entry *e=&n->neighbors->entries[i];
            if((key.family && key.family!=e->family) || (key.index && key.index!=e->index) || !live(n,e)) continue;
            error=reply(out,h,port,1,e); if(error) return error;
        }
        return 0;
    }
    struct md_network_interface *link=md_network_interface_find(n,key.index,NULL);
    if(!key.index || !link) return -ENODEV;
    key.lifetime=link->policy_id;
    if(key.family==AF_UNSPEC || (key.family==AF_BRIDGE ? !has_mac : !has_ip)) return -EINVAL;
    if(key.family==AF_BRIDGE && link->kind!=MD_LINK_VXLAN) return -EOPNOTSUPP;
    unsigned position;
    const struct entry *match=find(n->neighbors,&key,&position);
    const struct entry *found=match && match->lifetime==key.lifetime ? match : NULL;
    if(h->nlmsg_type==RTM_GETNEIGH) return found ? reply(out,h,port,0,found) : -ENOENT;
    if(m->ndm_flags!=(key.family==AF_BRIDGE ? NTF_SELF : 0) || (m->ndm_type && m->ndm_type!=RTN_UNICAST)) return -EOPNOTSUPP;
    int deleting=h->nlmsg_type==RTM_DELNEIGH;
    if(deleting && (!found || (has_ip && !md_ip_equal(found->ip,key.ip)) || (has_mac && memcmp(found->mac,key.mac,6)))) return -ENOENT;
    if(!deleting) {
        unsigned state=m->ndm_state;
        if(key.family==AF_BRIDGE && (state&NUD_NOARP)) state&=~NUD_NOARP;
        if((state!=NUD_PERMANENT && !(key.family==AF_BRIDGE && (m->ndm_state&NUD_NOARP)
                && (state==NUD_REACHABLE || !state))) || !has_mac || !has_ip) return -EOPNOTSUPP;
        key.state=m->ndm_state;
        if(md_ip_unspecified(key.ip) || md_ip_multicast(key.ip) || (key.mac[0]&1)) return -EINVAL;
        if(key.family!=AF_BRIDGE && !memcmp(key.mac,"\0\0\0\0\0\0",6)) return -EINVAL;
        if(found && (h->nlmsg_flags&NLM_F_EXCL)) return -EEXIST;
        if(!found && !(h->nlmsg_flags&NLM_F_CREATE)) return -ENOENT;
        if(found && !(h->nlmsg_flags&NLM_F_REPLACE)) return -EEXIST;
    }
    if(!deleting && equal(&key,found)) return 0;
    return splice_entries(n,position,match!=NULL,deleting ? NULL : &key);
}
int md_network_neighbor_arp(struct md_network_namespace *n,const struct md_network_interface *l,
        unsigned command,struct md_ip_address ip,unsigned char mac[6],int permanent) {
    struct entry key={.index=l->info.index,.family=AF_INET,.ip=ip,.lifetime=l->policy_id,.state=NUD_PERMANENT};
    unsigned position;
    const struct entry *match=find(n->neighbors,&key,&position);
    const struct entry *found=match && match->lifetime==key.lifetime ? match : NULL;
    if(command==SIOCGARP) {
        if(found) memcpy(mac,found->mac,6);
        return found!=NULL;
    }
    int setting=command==SIOCSARP && permanent;
    if(!setting && !found) return 0;
    if(setting && (md_ip_unspecified(ip) || md_ip_multicast(ip) || (mac[0]&1) || !memcmp(mac,"\0\0\0\0\0\0",6))) return -EINVAL;
    memcpy(key.mac,mac,6);
    if(setting && equal(&key,found)) return 1;
    int notify=!!(md_network_route_groups(n)&RTMGRP_NEIGH);
    struct entry previous;
    int removed=notify && found;
    if(removed) previous=*found;
    int error=splice_entries(n,position,match!=NULL,setting ? &key : NULL);
    if(!error) {
        if(n->stack) md_network_stack_neighbor_forget(n,key.index,ip);
        if(removed) announce(n,&previous,RTM_DELNEIGH);
        if(notify && setting) announce(n,&key,RTM_NEWNEIGH);
    }
    return error ? error : setting || command==SIOCDARP;
}
static unsigned changes(struct md_network_namespace *n,const struct md_network_neighbors *before,int publish) {
    if(before==n->neighbors) return 0;
    unsigned published=0;
    for(unsigned direction=0;direction<2;++direction) {
        const struct md_network_neighbors *from=direction ? n->neighbors : before,*to=direction ? before : n->neighbors;
        unsigned j=0;
        for(unsigned i=0;from && i<from->count;++i) {
            const struct entry *e=&from->entries[i];
            while(to && j<to->count && compare(&to->entries[j],e)<0) ++j;
            const struct entry *other=to && j<to->count && !compare(e,&to->entries[j]) ? &to->entries[j] : NULL;
            if(equal(e,other)) continue;
            if(publish) published+=announce(n,e,direction ? RTM_NEWNEIGH : RTM_DELNEIGH);
            else if((direction || !other) && e->family!=AF_BRIDGE && live(n,e))
                md_network_stack_neighbor_forget(n,e->index,e->ip);
        }
    }
    return published;
}
unsigned md_network_neighbors_notify(struct md_network_namespace *n,const struct md_network_neighbors *before) {
    return changes(n,before,1);
}
void md_network_neighbors_commit(struct md_network_namespace *n,const struct md_network_neighbors *before) {
    if(n->stack) changes(n,before,0);
}
