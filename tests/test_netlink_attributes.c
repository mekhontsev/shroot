#include "netlink_attributes.h"
#include "network_generic.h"
#include "network_nft_attr.h"
#include <assert.h>
#include <linux/genetlink.h>
#include <stdint.h>
#include <stdio.h>

static void check_ack(void) {
    struct { struct nlmsghdr h; unsigned char data[4]; } req={
        .h={.nlmsg_len=NLMSG_LENGTH(3),.nlmsg_seq=19,.nlmsg_flags=NLM_F_REQUEST|NLM_F_ACK},
        .data={1,2,3,4}};
    _Alignas(struct nlmsghdr) unsigned char bytes[128];
    struct md_network_message out={.data=bytes,.capacity=sizeof(bytes)};
    assert(!md_network_message_done(&out,&req.h,7,0,0,0));
    const struct nlmsghdr *ack=out.message;
    assert(ack->nlmsg_type==NLMSG_ERROR && ack->nlmsg_flags==NLM_F_CAPPED);
    assert(ack->nlmsg_len==NLMSG_LENGTH(sizeof(struct nlmsgerr)));
    size_t before=out.size;
    out.capacity=before+NLMSG_SPACE(sizeof(struct nlmsgerr)+3)-1;
    memset(bytes+before,0xa5,sizeof(bytes)-before);
    assert(md_network_message_done(&out,&req.h,7,-ENOENT,0,0)==-EMSGSIZE);
    assert(out.message==ack && out.size==before && bytes[before]==0xa5);
    ++out.capacity;
    assert(!md_network_message_done(&out,&req.h,7,-ENOENT,0,0));
    const struct nlmsgerr *error=NLMSG_DATA(out.message);
    assert(out.size==out.capacity && out.message->nlmsg_len==NLMSG_LENGTH(sizeof(*error)+3));
    assert(!out.message->nlmsg_flags && error->error==-ENOENT && !memcmp(&error->msg,&req,req.h.nlmsg_len));
    assert(bytes[out.size-1]==0);
    out.capacity=sizeof(bytes);
    assert(!md_network_message_done(&out,&req.h,7,-EINVAL,0,1));
    assert(out.message->nlmsg_flags==NLM_F_CAPPED && out.message->nlmsg_len==ack->nlmsg_len);
}

static void check_aligned_attributes(void) {
    _Alignas(struct nlmsghdr) unsigned char bytes[128];
    const struct nlmsghdr req={.nlmsg_seq=12};
    for (size_t size=0;size<=4;++size) {
        memset(bytes,0xa5,sizeof(bytes));
        struct md_network_message out={.data=bytes,.capacity=sizeof(bytes)};
        assert(!md_network_message_begin(&out,&req,3,42,0,"body",size));
        assert(out.message->nlmsg_len==NLMSG_LENGTH(size) && out.size==NLMSG_SPACE(size));
        size_t nest;
        assert(!md_network_message_nest(&out,7,&nest));
        assert(!md_network_message_attribute(&out,1,"x",2));
        assert(!md_network_message_end_nest(&out,nest));
        assert(out.message->nlmsg_len==out.size && nest==NLMSG_SPACE(size));
        for (size_t i=NLMSG_LENGTH(size);i<nest;++i) assert(!bytes[i]);
        struct md_netlink_cursor c={bytes+nest,out.size-nest};
        struct md_netlink_attribute a;
        assert(md_netlink_attribute_next(&c,&a)==1 && !c.size && a.type==7 && a.flags==NLA_F_NESTED);
        c=(struct md_netlink_cursor){a.data,a.size};
        assert(md_netlink_attribute_next(&c,&a)==1 && !c.size && a.type==1 && a.size==2 && !memcmp(a.data,"x",2));
    }
}

static void check_generic_dump(void) {
    struct { struct nlmsghdr h; struct genlmsghdr gen; } req={
        .h={.nlmsg_type=GENL_ID_CTRL,.nlmsg_len=sizeof(req),.nlmsg_seq=42,.nlmsg_flags=NLM_F_REQUEST|NLM_F_DUMP},
        .gen={.cmd=CTRL_CMD_GETFAMILY}};
    _Alignas(struct nlmsghdr) unsigned char bytes[256];
    long length=md_network_generic(&req.h,sizeof(req),17,0,bytes,sizeof(bytes));
    const struct nlmsghdr *h=(const void *)bytes;
    assert(length==116+NLMSG_SPACE(sizeof(int)) && h->nlmsg_len==116 && h->nlmsg_type==GENL_ID_CTRL);
    assert(h->nlmsg_pid==17 && h->nlmsg_seq==42 && h->nlmsg_flags==NLM_F_MULTI);
    const struct nlmsghdr *done=(const void *)(bytes+h->nlmsg_len);
    assert(done->nlmsg_type==NLMSG_DONE && done->nlmsg_flags==NLM_F_MULTI);
    struct attribute attrs[CTRL_ATTR_MAX+1],entry[2],pair[3];
    size_t start=NLMSG_LENGTH(GENL_HDRLEN);
    assert(!fields(bytes+start,h->nlmsg_len-start,UINT64_MAX,attrs,CTRL_ATTR_MAX+1));
    assert(attrs[CTRL_ATTR_FAMILY_NAME].size==7 && !memcmp(attrs[CTRL_ATTR_FAMILY_NAME].data,"nlctrl",7));
    const unsigned lists[]={CTRL_ATTR_OPS,CTRL_ATTR_MCAST_GROUPS};
    for (unsigned i=0;i<2;++i) {
        const struct attribute *list=attrs+lists[i];
        assert(!list->flags && !nested(list,BIT(1),entry,2));
        assert(!entry[1].flags && !nested(&entry[1],BIT(1)|BIT(2),pair,3));
        unsigned value=i ? MD_NETWORK_GENERIC_NOTIFY : CTRL_CMD_GETFAMILY;
        const struct attribute *id=pair+(i ? CTRL_ATTR_MCAST_GRP_ID : CTRL_ATTR_OP_ID);
        assert(id->size==sizeof(value) && !memcmp(id->data,&value,sizeof(value)));
        if (i) {
            const struct attribute *name=&pair[CTRL_ATTR_MCAST_GRP_NAME];
            assert(name->size==7 && !memcmp(name->data,"notify",7));
        } else assert(pair[CTRL_ATTR_OP_FLAGS].size==4);
    }
}

int main(void) {
    check_generic_dump();
    check_ack();
    check_aligned_attributes();
    unsigned char bytes[65540]={0};
    struct md_netlink_attribute a;
    struct md_netlink_cursor empty={0};
    assert(!md_netlink_attribute_next(&empty,&a));
    empty.size=4; assert(md_netlink_attribute_next(&empty,&a)==-EINVAL);
    /* Every wire length, including unaligned input and missing padding. */
    for (unsigned length=0;length<=UINT16_MAX;++length) {
        struct nlattr h={.nla_len=(uint16_t)length,.nla_type=17|NLA_F_NESTED|NLA_F_NET_BYTEORDER};
        memcpy(bytes+1,&h,sizeof(h));
        size_t span=NLA_ALIGN(length);
        struct md_netlink_cursor cursor={bytes+1,span};
        int result=md_netlink_attribute_next(&cursor,&a);
        if (!length) assert(!result);
        else if (length<sizeof(h)) assert(result==-EINVAL && cursor.size==span);
        else {
            assert(result==1 && !cursor.size && a.type==17 && a.flags==(NLA_F_NESTED|NLA_F_NET_BYTEORDER));
            assert(a.size==length-sizeof(h) && a.data==bytes+1+sizeof(h));
            assert(!md_netlink_attribute_next(&cursor,&a));
            cursor=(struct md_netlink_cursor){bytes+1,span-1};
            assert(md_netlink_attribute_next(&cursor,&a)==-EINVAL && cursor.data==bytes+1 && cursor.size==span-1);
        }
    }
    struct nlattr h={.nla_len=4,.nla_type=1};
    memcpy(bytes,&h,4); memcpy(bytes+4,&h,4);
    struct attribute map[3];
    assert(fields(bytes,4,BIT(1),map,3)==0 && map[1].data==bytes+4 && !map[1].size);
    assert(fields(bytes,8,BIT(1),map,3)==-EINVAL);
    assert(fields(bytes,4,BIT(2),map,3)==-EOPNOTSUPP);
    h.nla_type=2; memcpy(bytes+4,&h,4);
    assert(!fields(bytes,8,BIT(1)|BIT(2),map,3) && map[2].data==bytes+8);
    assert(fields(bytes,9,BIT(1)|BIT(2),map,3)==-EINVAL);
    uint64_t seen=0;
    for (unsigned type=0;type<=64;++type) {
        h.nla_type=type|NLA_F_NESTED;
        memcpy(bytes+1,&h,sizeof(h));
        struct md_netlink_cursor c={bytes+1,sizeof(h)};
        assert(md_netlink_field_next(&c,&a,&seen)==(type==64 ? -EOPNOTSUPP : 1));
        c=(struct md_netlink_cursor){bytes+1,sizeof(h)};
        assert(md_netlink_field_next(&c,&a,&seen)==(type==64 ? -EOPNOTSUPP : type ? -EINVAL : 1));
    }
    assert(seen==UINT64_MAX-1);
    puts("PASS netlink framing: lengths, padding, flags, duplicate policy, nested groups and ACK boundaries");
}
