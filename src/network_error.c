#define _GNU_SOURCE
#include "network_error.h"
#include "network_internal.h"
#include "network_raw4.h"
#include "network_raw6.h"
#include "network_reject.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>

struct md_error_node {
    struct md_error_node *next;
    struct md_error_record record;
    unsigned char body[];
};

static union md_error_address address(struct md_ip_address ip,unsigned index) {
    union md_error_address out={0};
    if (ip.family==AF_INET6) {
        out.v6.sin6_family=AF_INET6;
        out.v6.sin6_addr=ip.v6;
        if (md_ip_linklocal(ip)) out.v6.sin6_scope_id=index;
    } else if (ip.family==AF_INET) {
        out.v4.sin_family=AF_INET;
        out.v4.sin_addr.s_addr=ip.v4;
    }
    return out;
}

static void pop(struct md_error_queue *q) {
    struct md_error_node *node=q->head;
    q->bytes-=sizeof(*node)+node->record.size;
    q->head=node->next;
    if (!q->head) q->tail=NULL;
    free(node);
}

void md_error_enable(struct md_error_queue *q,int enabled) {
    q->enabled=!!enabled;
    if (!enabled) {
        while (q->head) pop(q);
        q->pending=0;
    }
}

long md_error_option(struct md_error_queue *q,int family,int writing,void *data,size_t length) {
    int value=q->enabled;
    if (!writing) {
        if (length<sizeof(value)) return -EINVAL;
        memcpy(data,&value,sizeof(value));
        return sizeof(value);
    }
    if (length>=sizeof(value)) memcpy(&value,data,sizeof(value));
    else if (family==AF_INET && length) value=*(unsigned char *)data;
    else return -EINVAL;
    md_error_enable(q,value);
    return 0;
}

static void enqueue(struct md_error_queue *q,struct md_error_record record,const void *data,size_t size) {
    /* No allocation on the ordinary receive path. Bound even tiny quotations. */
    if (size>MD_NETWORK_BUFFER_SIZE || q->bytes+sizeof(struct md_error_node)+size>256*1024) return;
    struct md_error_node *node=malloc(sizeof(*node)+size);
    if (!node) return;
    record.size=(unsigned)size;
    node->record=record;
    node->next=NULL;
    if (size) memcpy(node->body,data,size);
    if (q->tail) q->tail->next=node;
    else q->head=node;
    q->tail=node;
    q->bytes+=sizeof(*node)+size;
    q->pending=(int)record.message.error.ee_errno;
}

long md_error_receive(struct md_error_queue *q,void *data,size_t capacity) {
    if (!q->head) return -EAGAIN;
    if (capacity<sizeof(struct md_error_record)) return -EMSGSIZE;
    struct md_error_node *node=q->head;
    size_t size=node->record.size;
    if (size>capacity-sizeof(node->record)) size=capacity-sizeof(node->record);
    memcpy(data,&node->record,sizeof(node->record));
    memcpy((char *)data+sizeof(node->record),node->body,size);
    pop(q);
    q->pending=q->head ? (int)q->head->record.message.error.ee_errno : 0;
    return (long)(sizeof(node->record)+size);
}

int md_error_mtu(struct md_error_queue *q,struct md_ip_address destination,unsigned index,unsigned mtu) {
    if (q->enabled) {
        struct md_error_record record={.destination=address(destination,index),
            .message.error={.ee_errno=EMSGSIZE,.ee_origin=SO_EE_ORIGIN_LOCAL,.ee_info=mtu}};
        enqueue(q,record,NULL,0);
    }
    return -EMSGSIZE;
}

static int decode(int v6,const unsigned char *icmp,struct sock_extended_err *error) {
    unsigned type=icmp[0],code=icmp[1];
    int status;
    uint32_t info=0;
    if (type==(v6 ? 1U : 3U)) {
        struct md_network_rejection r={.type=v6 ? MD_REJECT_ICMP6 : MD_REJECT_ICMP4,.code=code};
        if (!md_network_reject_valid(r.type,r.code)) return 0;
        status=-md_network_reject_error(r);
        if (!v6 && code==4) info=(unsigned)icmp[6]*256+icmp[7];
    } else if (v6 && type==2 && !code) {
        status=EMSGSIZE;
        memcpy(&info,icmp+4,4);
        info=ntohl(info);
    } else if (type==(v6 ? 3U : 11U) && code<=1) status=EHOSTUNREACH;
    else if (type==(v6 ? 4U : 12U)) {
        status=EPROTO;
        if (v6) { memcpy(&info,icmp+4,4); info=ntohl(info); }
        else info=icmp[4];
    } else return 0;
    *error=(struct sock_extended_err){.ee_errno=(unsigned)status,.ee_origin=v6 ? SO_EE_ORIGIN_ICMP6 : SO_EE_ORIGIN_ICMP,
        .ee_type=type,.ee_code=code,.ee_info=info};
    return 1;
}

int md_network_icmp_error(struct md_network_namespace *n,const struct md_network_interface *link,
        struct md_ip_address reporter,struct md_ip_address recipient,const void *payload,size_t size,
        struct md_filter_packet *tcp,uint32_t *sequence) {
    const unsigned char *icmp=payload;
    int v6=recipient.family==AF_INET6;
    unsigned minimum=v6 ? 40 : 20;
    struct md_error_record record={0};
    if (size<8+minimum || !decode(v6,icmp,&record.message.error)) return 0;
    const unsigned char *ip=icmp+8;
    size-=8;
    if (ip[0]>>4!=(v6 ? 6 : 4)) return 0;
    struct md_ip_address source=md_ip_load(recipient.family,ip+(v6 ? 8 : 12));
    struct md_ip_address destination=md_ip_load(recipient.family,ip+(v6 ? 24 : 16));
    if (!md_ip_equal(source,recipient)) return 0;
    unsigned next=ip[v6 ? 6 : 9],header=v6 ? 40 : (ip[0]&15)*4;
    if (header<minimum || header>size || (!v6 && ((ip[6]&0x1f) || ip[7]))) return 0;
    while (v6 && (next==IPPROTO_HOPOPTS || next==IPPROTO_ROUTING || next==IPPROTO_DSTOPTS || next==IPPROTO_FRAGMENT)) {
        if (size-header<8) return 0;
        const unsigned char *ext=ip+header;
        if (next==IPPROTO_FRAGMENT && (ext[2] || (ext[3]&0xf8))) return 0;
        unsigned length=next==IPPROTO_FRAGMENT ? 8 : ((unsigned)ext[1]+1)*8;
        if (length>size-header) return 0;
        header+=length;
        next=ext[0];
    }
    const unsigned char *body=ip+header;
    record.destination=address(destination,link->info.index);
    record.message.offender=address(reporter,link->info.index);
    if (v6) {
        for (struct md_network_raw6 *s=n->raw6;s;s=s->next) {
            if (!s->errors.enabled || (unsigned)s->protocol!=next || !md_network_device_matches(s->device,link)
                    || !md_network_device_matches(s->local_scope,link)
                    || (!IN6_IS_ADDR_UNSPECIFIED(&s->local) && !IN6_ARE_ADDR_EQUAL(&s->local,&source.v6))
                    || (s->connected && (!md_network_device_matches(s->remote_scope,link)
                        || !IN6_ARE_ADDR_EQUAL(&s->remote,&destination.v6)))) continue;
            enqueue(&s->errors,record,body,size-header);
        }
    } else {
        for (struct md_network_raw4 *s=n->raw4;s;s=s->next) {
            if (!s->errors.enabled || (unsigned)s->protocol!=next || !md_network_device_matches(s->device,link)
                    || (s->local && s->local!=source.v4) || (s->connected && s->remote!=destination.v4)) continue;
            enqueue(&s->errors,record,s->header ? ip : body,s->header ? size : size-header);
        }
    }
    if (!tcp || next!=IPPROTO_TCP || size-header<8 || icmp[0]!=(v6 ? 1 : 3)) return 0;
    *tcp=(struct md_filter_packet){.source=source,.destination=destination};
    memcpy(&tcp->source_port,body,2);
    memcpy(&tcp->destination_port,body+2,2);
    memcpy(sequence,body+4,4);
    *sequence=ntohl(*sequence);
    return -(int)record.message.error.ee_errno;
}
