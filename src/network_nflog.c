#include "network_nflog.h"
#include "network_internal.h"
#include "network_nft_attr.h"
#include "network_flow.h"
#include "guest_identity.h"
#include <linux/netfilter/nfnetlink_log.h>
#include <linux/if_ether.h>
#include <stdlib.h>
#include <time.h>

/* Log subscriptions belong to the control socket. No worker, timer, Android
 * netfilter socket or observer on ordinary application IO is needed. */
static struct md_network_log_subscription *subscription(struct md_network_listener *s,unsigned group) {
    for (unsigned i=0;i<s->log_count;++i) if (s->logs[i].group==group) return &s->logs[i];
    return NULL;
}
long md_network_nflog(struct md_network_namespace *n,const struct md_identity *identity,const void *data,size_t size,
        uint32_t port,int capped,void *reply,size_t capacity,const struct md_network_publication *publication) {
    const struct nlmsghdr *h=data;
    if (size<sizeof(*h) || h->nlmsg_len<NLMSG_LENGTH(sizeof(struct nfgenmsg)) || h->nlmsg_len>size
            || NLMSG_ALIGN(h->nlmsg_len)!=size) return -EINVAL;
    const struct nfgenmsg *nf=NLMSG_DATA(h);
    unsigned group=ntohs(nf->res_id);
    struct md_network_message out={.data=reply,.capacity=capacity};
    pthread_mutex_lock(&n->fabric->lock);
    int error=md_identity_capable_in(identity,n->owner,CAP_NET_ADMIN) ? 0 : -EPERM;
    if (!error && (!(h->nlmsg_flags&NLM_F_REQUEST) || nf->version!=NFNETLINK_V0)) error=-EINVAL;
    if (!error && NFNL_MSG_TYPE(h->nlmsg_type)!=NFULNL_MSG_CONFIG) error=-EOPNOTSUPP;
    struct attribute a[NFULA_CFG_MAX+1];
    if (!error) error=attributes(h,BIT(NFULA_CFG_CMD)|BIT(NFULA_CFG_MODE)|BIT(NFULA_CFG_FLAGS)
        |BIT(NFULA_CFG_NLBUFSIZ)|BIT(NFULA_CFG_TIMEOUT)|BIT(NFULA_CFG_QTHRESH),a,NFULA_CFG_MAX+1);
    unsigned command=NFULNL_CFG_CMD_NONE;
    int copy_mode=-1;
    uint32_t range=0;
    if (!error && a[NFULA_CFG_CMD].data) {
        if (a[NFULA_CFG_CMD].size!=1 || a[NFULA_CFG_CMD].flags) error=-EINVAL;
        else command=*(const unsigned char *)a[NFULA_CFG_CMD].data;
    }
    if (!error && a[NFULA_CFG_MODE].data) {
        struct nfulnl_msg_config_mode mode;
        if (a[NFULA_CFG_MODE].size!=sizeof(mode) || a[NFULA_CFG_MODE].flags) error=-EINVAL;
        else {
            memcpy(&mode,a[NFULA_CFG_MODE].data,sizeof(mode));
            if (mode.copy_mode!=NFULNL_COPY_META && mode.copy_mode!=NFULNL_COPY_NONE
                    && !(mode.copy_mode==NFULNL_COPY_PACKET && n->fabric->packet_mode)) error=-EOPNOTSUPP;
            else { copy_mode=mode.copy_mode; range=ntohl(mode.copy_range); }
        }
    }
    if (!error && a[NFULA_CFG_FLAGS].data) {
        uint16_t flags;
        if (a[NFULA_CFG_FLAGS].size!=2 || (a[NFULA_CFG_FLAGS].flags&~NLA_F_NET_BYTEORDER)) error=-EINVAL;
        else { memcpy(&flags,a[NFULA_CFG_FLAGS].data,2); if (flags) error=-EOPNOTSUPP; }
    }
    for (unsigned k=NFULA_CFG_NLBUFSIZ;!error && k<=NFULA_CFG_QTHRESH;++k) {
        uint64_t value; error=number(&a[k],&value,0);
    }
    struct md_network_listener *self=NULL,*owner=NULL;
    struct md_network_log_subscription *entry=NULL;
    if (!error) {
        for (struct md_network_listener *s=n->listeners;s;s=s->next) if (s->protocol==NETLINK_NETFILTER) {
            if (s->port==port) self=s;
            if (!owner && (entry=subscription(s,group))) owner=s;
            if (self && owner) break;
        }
        if (!self) error=-ENOENT;
    }
    if (!error) switch (command) {
    case NFULNL_CFG_CMD_BIND:
        if (owner) error=-EBUSY;
        else if (self->log_count==sizeof(self->logs)/sizeof(*self->logs)) error=-ENOSPC;
        break;
    case NFULNL_CFG_CMD_UNBIND:
        if (!owner) error=-ENOENT;
        else if (owner!=self) error=-EPERM;
        break;
    case NFULNL_CFG_CMD_NONE: if (owner!=self) error=-ENOENT; break;
    case NFULNL_CFG_CMD_PF_BIND: case NFULNL_CFG_CMD_PF_UNBIND:
        if (nf->nfgen_family!=AF_INET && nf->nfgen_family!=AF_INET6) error=-EAFNOSUPPORT;
        else if (copy_mode>=0) error=-EINVAL;
        break;
    default: error=-EOPNOTSUPP; break;
    }
    int encoded=md_network_message_done(&out,h,port,error,0,capped);
    long result=encoded ? encoded : publication && out.size ? publication->publish(publication->context,out.data,out.size) : (long)out.size;
    if (!error && result>=0) {
        if (command==NFULNL_CFG_CMD_BIND)
            self->logs[self->log_count++]=(struct md_network_log_subscription){.group=group,
                .mode=copy_mode<0 ? NFULNL_COPY_NONE : copy_mode,.range=range};
        else if (command==NFULNL_CFG_CMD_UNBIND)
            *entry=self->logs[--self->log_count];
        else if (command==NFULNL_CFG_CMD_NONE && copy_mode>=0) {
            entry->mode=copy_mode; entry->range=range;
        }
    }
    pthread_mutex_unlock(&n->fabric->lock); return result;
}
void md_network_nflog_emit(struct md_network_namespace *n,const struct md_filter_packet *p,const struct md_filter_log *log) {
    struct md_network_listener *owner=n->listeners;
    unsigned length=0;
    for (;owner;owner=owner->next) {
        struct md_network_log_subscription *entry=subscription(owner,log->group);
        if (!entry) continue;
        if (entry->mode==NFULNL_COPY_NONE) return;
        if (entry->mode==NFULNL_COPY_PACKET && p->wire) {
            length=p->wire->length;
            if (entry->range && length>entry->range) length=entry->range;
            if (log->snaplen && length>log->snaplen) length=log->snaplen;
            if (length>UINT16_MAX-NLA_HDRLEN) length=UINT16_MAX-NLA_HDRLEN;
        }
        break;
    }
    if (!owner) return;
    unsigned char bytes[256];
    size_t capacity=sizeof(bytes)+length;
    struct md_network_message out={.data=length ? malloc(capacity) : bytes,.capacity=capacity};
    if (!out.data) { if (!owner->no_enobufs) owner->overflow=1; return; }
    struct nlmsghdr h={0};
    struct nfgenmsg nf={.nfgen_family=p->destination.family,.version=NFNETLINK_V0,.res_id=htons(log->group)};
    struct nfulnl_msg_packet_hdr packet={.hw_protocol=htons(p->destination.family==AF_INET6 ? ETH_P_IPV6 : ETH_P_IP),.hook=p->hook};
    int error=md_network_message_begin(&out,&h,owner->port,(NFNL_SUBSYS_ULOG<<8)|NFULNL_MSG_PACKET,0,&nf,sizeof(nf));
    if (!error) error=md_network_message_attribute(&out,NFULA_PACKET_HDR,&packet,sizeof(packet));
    if (!error && *log->prefix) error=md_network_message_attribute(&out,NFULA_PREFIX,log->prefix,strlen(log->prefix)+1);
    const unsigned types[]={NFULA_MARK,NFULA_IFINDEX_INDEV,NFULA_IFINDEX_OUTDEV};
    const uint32_t values[]={htonl(p->mark),htonl(p->input),htonl(p->output)};
    for (unsigned i=0;!error && i<3;++i) error=md_network_message_attribute(&out,types[i],values+i,4);
    struct timespec now;
    if (!error && !clock_gettime(CLOCK_REALTIME,&now)) {
        uint64_t stamp[]={htobe64(now.tv_sec),htobe64(now.tv_nsec/1000)};
        error=md_network_message_attribute(&out,NFULA_TIMESTAMP,stamp,sizeof(stamp));
    }
    if (!error && length) {
        unsigned char *copy=out.data+out.size+NLA_HDRLEN;
        error=md_network_message_attribute(&out,NFULA_PAYLOAD,p->wire->data,length);
        if (!error) md_network_wire_coordinates(p,copy,length);
    }
    if (!error) md_network_listener_deliver(owner,NULL,out.data,out.size);
    if (length) free(out.data);
}
