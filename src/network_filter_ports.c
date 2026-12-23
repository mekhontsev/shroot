#include "network_filter.h"
#include "network_filter_compare.h"
#include <errno.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/rtnetlink.h>
#include <netinet/in.h>
#include <string.h>

struct candidate_ports {
    uint16_t values[MD_FILTER_ELEMENT_MAX];
    size_t count;
};
static int add_ports(struct candidate_ports *ports,unsigned first,unsigned last) {
    if (first>last) return 0;
    if (last-first>=MD_FILTER_ELEMENT_MAX) return -ENOSPC;
    for (unsigned p=first;p<=last;++p) {
        uint16_t value=htons((uint16_t)p);
        size_t i=0;
        while (i<ports->count && ports->values[i]!=value) ++i;
        if (i<ports->count) continue;
        if (i==MD_FILTER_ELEMENT_MAX) return -ENOSPC;
        ports->values[ports->count++]=value;
    }
    return 0;
}
static int unique_address(struct md_ip_address *values,size_t *count,size_t limit,struct md_ip_address value) {
    for (size_t i=0;i<*count;++i) if (md_ip_equal(values[i],value)) return 0;
    if (*count==limit) return -ENOSPC;
    values[(*count)++]=value; return 0;
}
enum { ADDRESS=1, PORT=2 };
static int all(const unsigned char *bytes,unsigned size,unsigned value) {
    for (unsigned i=0;i<size;++i) if (bytes[i]!=value) return 0;
    return 1;
}
/* Tag only complete destination fields. Candidate collection and the
 * unknown-tuple probe must agree on exactly which lanes are enumerable. */
static void payload_tags(unsigned char *tags,const struct md_filter_expression *e,unsigned address_size,
        int unknown_address,int unknown_port) {
    unsigned offset=address_size==16 ? 24 : 16;
    if (unknown_port && e->key==NFT_PAYLOAD_TRANSPORT_HEADER && e->aux<=2 && e->aux+e->size>=4)
        memset(tags+(2-e->aux),PORT,2);
    if (unknown_address && e->key==NFT_PAYLOAD_NETWORK_HEADER && e->aux<=offset && e->aux+e->size>=offset+address_size)
        memset(tags+(offset-e->aux),ADDRESS,address_size);
}
static unsigned lane_size(const unsigned char *tags,unsigned size,unsigned address_size) {
    unsigned width=*tags==PORT ? 2 : *tags==ADDRESS ? address_size : 0;
    return width && width<=size && all(tags,width,*tags) ? width : 0;
}
static int outside_map(const struct md_filter_set *s,const unsigned char *tags,unsigned address_size) {
    if (s->flags&NFT_SET_INTERVAL) return 0;
    for (unsigned b=0;b<s->key_size;++b)
        if (lane_size(tags+b,s->key_size-b,address_size)) return 1;
    return 0;
}
static int key_possible(const struct md_filter_set *set,const struct md_filter_element *item,
        const unsigned char *value,const unsigned char *known) {
    if (item->end) return 0;
    /* A range can match even when its lower endpoint does not. */
    if (set->flags&NFT_SET_INTERVAL) return 1;
    for (unsigned i=0;i<set->key_size;++i)
        if (known[i] && value[i]!=item->key[i]) return 0;
    return 1;
}
static int negated_key(const struct md_filter_expression *e) {
    switch (e->code) {
    case MD_FILTER_COMPARE: return e->operation==NFT_CMP_NEQ;
    case MD_FILTER_RANGE: return e->operation==NFT_RANGE_NEQ;
    case MD_FILTER_LOOKUP: return !!e->operation;
    case MD_FILTER_TRANSPORT: return !!(e->transport.inversion&MD_FILTER_INVERT_DESTINATION);
    case MD_FILTER_MULTIPORT: return e->multiport.invert;
    default: return 0;
    }
}
struct publication_probe {
    unsigned budget;
    int positive_only;
};
/* Publication reserves a finite superset of possible external destinations.
 * Unknown source/interface/mark predicates must not be sampled with a dummy
 * packet: that would omit valid source-restricted forwards. Actual admission
 * always runs the full evaluator with the real connection coordinates. */
static int may_translate(struct md_network_filter *f,const struct md_filter_chain *chain,
        struct md_ip_address address,uint16_t port,unsigned protocol,int unknown_port,struct publication_probe *probe,unsigned depth) {
    if (depth>MD_FILTER_DEPTH_MAX) return -ELOOP;
    unsigned address_size=md_ip_size(address),destination_offset=address.family==AF_INET6 ? 24 : 16;
    for (size_t i=0;i<f->rule_count;++i) {
        const struct md_filter_rule *r=&f->rules[i];
        if (r->chain!=chain->handle) continue;
        unsigned char values[64]={0},known[64]={0},tags[64]={0};
        int possible=1,uncertain=0;
        for (unsigned j=0;j<r->count && possible;++j) {
            if (!probe->budget) return -E2BIG;
            --probe->budget;
            const struct md_filter_expression *e=&r->expressions[j];
            unsigned char *value=values+e->dst,*k=known+e->dst,*tag=tags+e->dst;
            unsigned size=e->size;
            uint32_t number=0;
            if (e->code==MD_FILTER_IMMEDIATE || e->code==MD_FILTER_META || e->code==MD_FILTER_CT
                    || e->code==MD_FILTER_PAYLOAD || e->code==MD_FILTER_FIB || e->code==MD_FILTER_BYTEORDER) {
                unsigned padded=(size+3)&~3U;
                memset(value,0,padded); memset(k,0,padded); memset(tag,0,padded);
                memset(k+size,1,padded-size);
            }
            /* If exclusions exceeded the candidate bound, an unknown negative
             * match cannot prove that a later rule is unreachable. */
            if (probe->positive_only && negated_key(e)) {
                if (e->code==MD_FILTER_TRANSPORT || e->code==MD_FILTER_MULTIPORT) uncertain|=unknown_port;
                else uncertain|=!all(known+e->src,size,1);
            }
            switch (e->code) {
            case MD_FILTER_BYTEORDER: break; /* Not a finite address/port proof. */
            case MD_FILTER_ICMP_MATCH: possible=protocol==e->key; uncertain=1; break;
            case MD_FILTER_TRANSPORT: {
                const struct md_filter_transport *t=&e->transport;
                int unrestricted=t->destination[0]==0 && t->destination[1]==UINT16_MAX;
                possible=protocol==t->protocol && (unknown_port ? unrestricted!=!!(t->inversion&MD_FILTER_INVERT_DESTINATION)
                    : md_filter_port_matches(ntohs(port),t->destination,t->inversion&MD_FILTER_INVERT_DESTINATION));
                if (t->source[0] || t->source[1]!=UINT16_MAX) uncertain=1;
                else if (t->inversion&MD_FILTER_INVERT_SOURCE) possible=0;
                break;
            }
            case MD_FILTER_MULTIPORT: {
                const struct md_filter_multiport *m=&e->multiport;
                if (m->direction==1) possible=(unknown_port ? 0 : md_filter_multiport_contains(m,ntohs(port)))!=!!m->invert;
                else uncertain=1;
                break;
            }
            case MD_FILTER_IMMEDIATE: memcpy(value,e->value,size); memset(k,1,size); break;
            case MD_FILTER_META:
                if (e->key==NFT_META_NFPROTO || e->key==NFT_META_L4PROTO) {
                    number=e->key==NFT_META_NFPROTO ? (address.family==AF_INET6 ? NFPROTO_IPV6 : NFPROTO_IPV4) : protocol;
                    memcpy(value,&number,4); memset(k,1,4);
                }
                break;
            case MD_FILTER_CT:
                if (e->key==NFT_CT_STATE) { number=8; memcpy(value,&number,4); memset(k,1,4); }
                break;
            case MD_FILTER_STATE_MATCH:
                if (e->aux) uncertain=1;
                else possible=!!(8U&e->key)!=!!e->operation;
                break;
            case MD_FILTER_MARK_MATCH: case MD_FILTER_CONNMARK_MATCH: case MD_FILTER_IPSET: uncertain=1; break;
            case MD_FILTER_PACKET_TYPE: case MD_FILTER_REVERSE_PATH: case MD_FILTER_PHYSDEV: uncertain=1; break;
            case MD_FILTER_ADDRESS_TYPE:
                possible=!e->aux || (!!(e->aux&(1U<<RTN_LOCAL))!=!!(e->operation&MD_FILTER_INVERT_DESTINATION));
                uncertain|=!!e->key;
                break;
            case MD_FILTER_FIB:
                if (e->key==NFT_FIB_RESULT_ADDRTYPE && e->operation==NFTA_FIB_F_DADDR) {
                    number=RTN_LOCAL; memcpy(value,&number,4); memset(k,1,4);
                }
                break;
            case MD_FILTER_PAYLOAD:
                if (e->key==NFT_PAYLOAD_NETWORK_HEADER && !md_filter_ip_header_fits(e,address.family)) {
                    possible=0; break;
                }
                payload_tags(tag,e,address_size,md_ip_unspecified(address),unknown_port);
                for (unsigned b=0;b<size;++b) {
                    unsigned offset=e->aux+b;
                    if (e->key==NFT_PAYLOAD_NETWORK_HEADER && offset==(address.family==AF_INET6 ? 6U : 9U)) { value[b]=protocol; k[b]=1; }
                    else if (e->key==NFT_PAYLOAD_NETWORK_HEADER && offset>=destination_offset && offset<destination_offset+address_size) {
                        if (!md_ip_unspecified(address)) { value[b]=address.bytes[offset-destination_offset]; k[b]=1; }
                    } else if (e->key==NFT_PAYLOAD_TRANSPORT_HEADER && offset>=2 && offset<4) {
                        if (!unknown_port) { value[b]=((unsigned char *)&port)[offset-2]; k[b]=1; }
                    }
                }
                break;
            case MD_FILTER_BITWISE: {
                unsigned char result[16],valid[16];
                for (unsigned b=0;b<size;++b) {
                    result[b]=(values[e->src+b]&e->mask[b])^e->value[b];
                    valid[b]=known[e->src+b] || !e->mask[b];
                }
                memcpy(value,result,size); memcpy(k,valid,size); memset(tag,0,(size+3)&~3U);
                memset(value+size,0,((size+3)&~3U)-size); memset(k+size,1,((size+3)&~3U)-size);
                break;
            }
            case MD_FILTER_COMPARE: {
                if (all(known+e->src,size,1)) {
                    possible=md_filter_compare(e->operation,memcmp(values+e->src,e->value,size));
                    break;
                }
                /* Ordered unknown predicates can select any candidate. Do
                 * not apply equality's finite-exclusion proof to them. */
                if (e->operation!=NFT_CMP_EQ && e->operation!=NFT_CMP_NEQ) { uncertain=1; break; }
                int mismatch=0;
                for (unsigned b=0;b<size;++b) if (known[e->src+b] && values[e->src+b]!=e->value[b]) mismatch=1;
                int excluded=(size==address_size && all(tags+e->src,size,ADDRESS)) || (size==2 && all(tags+e->src,size,PORT));
                if (mismatch || excluded) possible=e->operation==NFT_CMP_NEQ;
                else uncertain=1;
                break;
            }
            case MD_FILTER_RANGE:
                if (size==2 && all(tags+e->src,size,PORT)) possible=e->operation==NFT_RANGE_NEQ;
                else if (all(known+e->src,size,1)) {
                    int inside=memcmp(values+e->src,e->value,size)>=0 && memcmp(values+e->src,e->mask,size)<=0;
                    possible=e->operation==NFT_RANGE_EQ ? inside : !inside;
                } else uncertain=1;
                break;
            case MD_FILTER_LOOKUP: {
                struct md_filter_set *set=md_filter_set_find(f,0,NULL,e->target,0);
                if (!set) return -ENOENT;
                if ((size==2 && all(tags+e->src,size,PORT))
                        || (!(set->flags&NFT_SET_INTERVAL) && size==address_size && all(tags+e->src,size,ADDRESS))) possible=!!e->operation;
                else if (all(known+e->src,size,1)) {
                    int found=md_filter_set_lookup(set,values+e->src)!=NULL;
                    possible=e->operation ? !found : found;
                } else uncertain=1;
                break;
            }
            case MD_FILTER_DATA_MAP: {
                struct md_filter_set *s=md_filter_set_find(f,chain->table,NULL,e->target,0);
                if (!s) return -ENOENT;
                if (outside_map(s,tags+e->src,address_size)) { possible=0; break; }
                const struct md_filter_element *selected=NULL;
                int known_key=all(known+e->src,size,1);
                if (known_key) {
                    selected=md_filter_set_lookup(s,values+e->src);
                    possible=selected!=NULL;
                } else if (!(s->flags&NFT_SET_INTERVAL)) {
                    possible=0;
                    for (size_t b=0;b<s->count && !possible;++b) {
                        if (!probe->budget) return -E2BIG;
                        --probe->budget;
                        possible=key_possible(s,&s->elements[b],values+e->src,known+e->src);
                    }
                } else possible=s->count!=0;
                unsigned padded=(s->data_size+3)&~3U;
                memset(value,0,padded); memset(k,0,padded); memset(tag,0,padded);
                memset(k+s->data_size,1,padded-s->data_size);
                if (selected) { memcpy(value,selected->data,s->data_size); memset(k,1,s->data_size); }
                else uncertain=1;
                break;
            }
            case MD_FILTER_NAT:
                if (e->family && e->family!=address.family) { possible=0; break; }
                if (e->operation==NFT_NAT_DNAT) return 1;
                possible=0; break;
            case MD_FILTER_MASQUERADE: possible=0; break;
            case MD_FILTER_REJECT:
                if (!uncertain) return 0;
                possible=0; break;
            case MD_FILTER_VERDICT_MAP:
            case MD_FILTER_VERDICT: {
                struct md_filter_verdict v={e->operation,e->target};
                if (e->code==MD_FILTER_VERDICT_MAP) {
                    struct md_filter_set *s=md_filter_set_find(f,chain->table,NULL,e->target,0);
                    if (!s) return -ENOENT;
                    if (outside_map(s,tags+e->src,address_size)) { possible=0; break; }
                    if (!all(known+e->src,size,1)) {
                        possible=0;
                        for (size_t b=0;b<s->count;++b) {
                            if (!probe->budget) return -E2BIG;
                            --probe->budget;
                            if (!key_possible(s,&s->elements[b],values+e->src,known+e->src)) continue;
                            v=s->elements[b].verdict;
                            if ((int)v.operation==NFT_CONTINUE || (int)v.operation==NFT_JUMP) possible=1;
                            if ((int)v.operation!=NFT_JUMP && (int)v.operation!=NFT_GOTO) continue;
                            struct md_filter_chain *target=md_filter_chain_find(f,chain->table,NULL,v.target,0);
                            if (!target) return -ENOENT;
                            int found=may_translate(f,target,address,port,protocol,unknown_port,probe,depth+1);
                            if (found) return found;
                        }
                        uncertain=1; break;
                    }
                    const struct md_filter_element *item=md_filter_set_lookup(s,values+e->src);
                    if (!item) { possible=0; break; }
                    v=item->verdict;
                }
                if ((int)v.operation==NFT_JUMP || (int)v.operation==NFT_GOTO) {
                    struct md_filter_chain *target=md_filter_chain_find(f,chain->table,NULL,v.target,0);
                    if (!target) return -ENOENT;
                    int found=may_translate(f,target,address,port,protocol,unknown_port,probe,depth+1);
                    if (found) return found;
                    uncertain=1;
                } else if ((int)v.operation!=NFT_CONTINUE) {
                    if (!uncertain && (int)v.operation!=NFT_BREAK) return 0;
                    possible=0;
                }
                break;
            }
            case MD_FILTER_LIMIT: case MD_FILTER_STATISTIC: uncertain=1; break;
            case MD_FILTER_META_SET: case MD_FILTER_CT_SET: case MD_FILTER_COUNTER: case MD_FILTER_LOG: break;
            }
        }
    }
    return 0;
}
static int publication(struct md_network_filter *f,struct md_ip_address address,uint16_t port,unsigned protocol,
        int unknown_port,struct publication_probe *probe) {
    for (size_t i=0;i<f->chain_count;++i) if (f->chains[i].publication && f->chains[i].hook>=0
            && md_filter_chain_applies(f,&f->chains[i],address.family)) {
        int found=may_translate(f,&f->chains[i],address,port,protocol,unknown_port,probe,0);
        if (found) return found;
    }
    return 0;
}
static int collect_candidates(struct md_network_filter *f,struct md_ip_address uplink,int positive_only,
        struct candidate_ports *candidates,struct md_ip_address *addresses,size_t *address_count) {
    unsigned address_size=md_ip_size(uplink);
    candidates->count=0;
    *address_count=2;
    for (size_t i=0;i<f->rule_count;++i) {
        const struct md_filter_rule *r=&f->rules[i];
        struct md_filter_chain *chain=md_filter_chain_find(f,0,NULL,r->chain,0);
        if (!chain || !chain->publication || !md_filter_chain_applies(f,chain,uplink.family)) continue;
        unsigned char tags[64]={0};
        for (unsigned j=0;j<r->count;++j) {
            const struct md_filter_expression *e=&r->expressions[j];
            unsigned size=e->size;
            /* A negated predicate can terminate evaluation for every tuple
             * except its keys. Those exceptions can reach a later DNAT. */
            if (positive_only && negated_key(e)) continue;
            if (e->code==MD_FILTER_TRANSPORT) {
                if (!e->transport.destination[0] && e->transport.destination[1]==UINT16_MAX) continue;
                int error=add_ports(candidates,e->transport.destination[0],e->transport.destination[1]);
                if (error) return error;
            } else if (e->code==MD_FILTER_MULTIPORT && e->multiport.direction==1) {
                const struct md_filter_multiport *m=&e->multiport;
                for (unsigned k=0;k<m->count;++k) {
                    unsigned first=m->ports[k],last=first;
                    if (m->ranges&(1U<<k)) last=m->ports[++k];
                    int error=add_ports(candidates,first,last);
                    if (error) return error;
                }
            } else if (e->code==MD_FILTER_PAYLOAD) {
                if (e->key==NFT_PAYLOAD_NETWORK_HEADER && !md_filter_ip_header_fits(e,uplink.family)) break;
                memset(tags+e->dst,0,(size+3)&~3U);
                payload_tags(tags+e->dst,e,address_size,1,1);
            } else if ((e->code==MD_FILTER_COMPARE && (e->operation==NFT_CMP_EQ || e->operation==NFT_CMP_NEQ))
                    || e->code==MD_FILTER_RANGE) {
                if (e->code==MD_FILTER_COMPARE && size==address_size && all(tags+e->src,size,ADDRESS)) {
                    struct md_ip_address address=md_ip_load(uplink.family,e->value);
                    int error=unique_address(addresses,address_count,256,address); if (error) return error;
                    continue;
                }
                if (size!=2 || !all(tags+e->src,size,PORT)) continue;
                uint16_t first,last; memcpy(&first,e->value,2);
                if (e->code==MD_FILTER_RANGE) memcpy(&last,e->mask,2); else last=first;
                int error=add_ports(candidates,ntohs(first),ntohs(last));
                if (error) return error;
            } else if (e->code==MD_FILTER_LOOKUP && ((size==2 && all(tags+e->src,size,PORT))
                    || (size==address_size && all(tags+e->src,size,ADDRESS)))) {
                struct md_filter_set *s=md_filter_set_find(f,0,NULL,e->target,0);
                if (!s) return -ENOENT;
                for (size_t k=0;k<s->count;++k) {
                    if (s->elements[k].end) continue;
                    if (size==2) {
                        uint16_t item=0; memcpy(&item,s->elements[k].key,2);
                        unsigned first=ntohs(item),last=first;
                        if (s->flags&NFT_SET_INTERVAL) {
                            last=65535;
                            if (k+1<s->count) { memcpy(&item,s->elements[k+1].key,2); last=ntohs(item)-1; }
                        }
                        int error=add_ports(candidates,first,last);
                        if (error) return error;
                    } else if (!(s->flags&NFT_SET_INTERVAL)) {
                        int error=unique_address(addresses,address_count,256,md_ip_load(uplink.family,s->elements[k].key));
                        if (error) return error;
                    }
                }
            } else if (e->code==MD_FILTER_DATA_MAP || e->code==MD_FILTER_VERDICT_MAP) {
                struct md_filter_set *s=md_filter_set_find(f,0,NULL,e->target,0);
                if (!s) return -ENOENT;
                /* Concatenated keys retain the origin of each register lane;
                 * values are destinations, not new external listener ports. */
                for (unsigned b=0;b<size;) {
                    unsigned width=lane_size(tags+e->src+b,size-b,address_size);
                    if (!width) { ++b; continue; }
                    if (s->flags&NFT_SET_INTERVAL) return -EOPNOTSUPP;
                    for (size_t k=0;k<s->count;++k) {
                        if (s->elements[k].end) continue;
                        int error;
                        if (width==2) {
                            uint16_t port; memcpy(&port,s->elements[k].key+b,2);
                            error=add_ports(candidates,ntohs(port),ntohs(port));
                        } else error=unique_address(addresses,address_count,256,md_ip_load(uplink.family,s->elements[k].key+b));
                        if (error) return error;
                    }
                    b+=width;
                }
                if (e->code==MD_FILTER_DATA_MAP) memset(tags+e->dst,0,(s->data_size+3)&~3U);
            } else if (e->code==MD_FILTER_IMMEDIATE || e->code==MD_FILTER_META || e->code==MD_FILTER_CT
                    || e->code==MD_FILTER_FIB || e->code==MD_FILTER_BITWISE || e->code==MD_FILTER_BYTEORDER)
                memset(tags+e->dst,0,(size+3)&~3U);
        }
    }
    return 0;
}
int md_filter_ports(struct md_network_filter *f,struct md_ip_address uplink,struct md_filter_port *ports,size_t limit,size_t *count) {
    *count=0;
    if (!f || !f->plan[uplink.family==AF_INET6].has_dnat) return 0;
    struct candidate_ports candidates;
    struct md_ip_address addresses[256]={md_ip_any(uplink.family),md_ip_loopback(uplink.family)};
    size_t na;
    struct publication_probe probe={.budget=4000000};
    int error=collect_candidates(f,uplink,0,&candidates,addresses,&na);
    if (error==-ENOSPC) {
        probe.positive_only=1;
        error=collect_candidates(f,uplink,1,&candidates,addresses,&na);
    }
    if (error) return error;
    /* Native publication needs a finite listener set. Unbounded port matching
     * cannot silently claim a host-wide packet interception facility. */
    for (size_t a=0;a<na;++a) for (unsigned protocol=0;protocol<2;++protocol) {
        int found=publication(f,addresses[a],0,protocol ? IPPROTO_UDP : IPPROTO_TCP,1,&probe);
        if (found) return found<0 ? found : -EOPNOTSUPP;
    }
    for (size_t i=0;i<candidates.count;++i) for (unsigned protocol=0;protocol<2;++protocol) {
        uint16_t port=candidates.values[i];
        int wildcard=0;
        for (size_t a=0;a<na && !wildcard;++a) {
            if (!md_ip_unspecified(addresses[a]) && !md_ip_equal(addresses[a],uplink) && !md_ip_is_loopback(addresses[a])) continue;
            unsigned transport=protocol ? IPPROTO_UDP : IPPROTO_TCP;
            int found=publication(f,addresses[a],port,transport,0,&probe);
            if (found<0) return found;
            if (!found) continue;
            if (!port) return -EOPNOTSUPP;
            if (*count==limit) return -ENOSPC;
            ports[(*count)++]=(struct md_filter_port){.address=addresses[a],.port=port,.protocol=transport};
            wildcard=md_ip_unspecified(addresses[a]);
        }
    }
    return 0;
}
