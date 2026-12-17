#include "network_message.h"
#include <errno.h>
#include <string.h>

/* Reserve the entire record before publishing its header. Padding belongs to
 * the buffer, not the record length, until another field follows it. */
static void *reserve(struct md_network_message *o,size_t length) {
    size_t span=NLMSG_ALIGN(length);
    if (span<length || o->size>o->capacity || span>o->capacity-o->size) return NULL;
    unsigned char *p=o->data+o->size;
    if (span>length) memset(p+length,0,span-length);
    o->size+=span;
    return p;
}
static void *begin(struct md_network_message *o,const struct nlmsghdr *request,
        uint32_t port,unsigned type,unsigned flags,size_t size) {
    if (size>UINT32_MAX-NLMSG_HDRLEN) return NULL;
    struct nlmsghdr *h=reserve(o,NLMSG_LENGTH(size));
    if (!h) return NULL;
    *h=(struct nlmsghdr){.nlmsg_len=NLMSG_LENGTH(size),.nlmsg_type=type,.nlmsg_flags=flags,
        .nlmsg_seq=request->nlmsg_seq,.nlmsg_pid=port};
    o->message=h;
    return NLMSG_DATA(h);
}
int md_network_message_begin(struct md_network_message *o,const struct nlmsghdr *request,
        uint32_t port,unsigned type,int multi,const void *payload,size_t size) {
    void *p=begin(o,request,port,type,multi ? NLM_F_MULTI : 0,size);
    if (!p) return -EMSGSIZE;
    if (size) memcpy(p,payload,size);
    return 0;
}
int md_network_message_attribute(struct md_network_message *o,unsigned type,const void *data,size_t size) {
    if (!o->message || size>UINT16_MAX-NLA_HDRLEN) return -EMSGSIZE;
    size_t used=(o->data+o->size)-(unsigned char *)o->message;
    size_t span=NLA_ALIGN(NLA_HDRLEN+size);
    if (used>UINT32_MAX-span) return -EMSGSIZE;
    struct nlattr *a=reserve(o,NLA_HDRLEN+size);
    if (!a) return -EMSGSIZE;
    *a=(struct nlattr){.nla_type=type,.nla_len=NLA_HDRLEN+size};
    if (size) memcpy((unsigned char *)a+NLA_HDRLEN,data,size);
    o->message->nlmsg_len=used+span;
    return 0;
}
int md_network_message_nest_noflag(struct md_network_message *o,unsigned type,size_t *offset) {
    *offset=o->size;
    return md_network_message_attribute(o,type,NULL,0);
}
int md_network_message_end_nest(struct md_network_message *o,size_t offset) {
    if (offset>o->size || o->size-offset<sizeof(struct nlattr) || o->size-offset>UINT16_MAX) return -EMSGSIZE;
    struct nlattr *a=(void *)(o->data+offset);
    a->nla_len=(uint16_t)(o->size-offset); return 0;
}
int md_network_message_done(struct md_network_message *o,const struct nlmsghdr *request,
        uint32_t port,int error,int dump,int capped) {
    if (dump && !error) {
        int zero=0; return md_network_message_begin(o,request,port,NLMSG_DONE,1,&zero,sizeof(zero));
    }
    if (error || (request->nlmsg_flags&NLM_F_ACK)) {
        size_t echo=(!error || capped) ? sizeof(*request) : request->nlmsg_len;
        if (echo<sizeof(*request)) return -EINVAL;
        size_t offset=offsetof(struct nlmsgerr,msg);
        unsigned char *p=begin(o,request,port,NLMSG_ERROR,(!error || capped) ? NLM_F_CAPPED : 0,offset+echo);
        if (!p) return -EMSGSIZE;
        memcpy(p,&error,sizeof(error));
        memcpy(p+offset,request,echo);
    }
    return 0;
}
