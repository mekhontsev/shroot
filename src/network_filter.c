#include "network_filter.h"
#include <errno.h>
#include <linux/netfilter/nf_tables.h>
#include <stdlib.h>
#include <string.h>

uint32_t md_network_filter_generation(const struct md_network_filter *f) { return f ? f->generation : 1; }
uint32_t md_network_filter_next_generation(const struct md_network_filter *f) {
    uint32_t next=md_network_filter_generation(f)+1;
    return next ? next : 1;
}
struct md_network_filter *md_network_filter_copy(const struct md_network_filter *from) {
    struct md_network_filter *f=calloc(1,sizeof(*f));
    if (!f) return NULL;
    f->generation=md_network_filter_generation(from);
    f->packet_mode=from && from->packet_mode;
    f->next_handle=from ? from->next_handle : 1;
    if (from && from->count) {
        f->tables=malloc(from->count*sizeof(*f->tables));
        if (!f->tables) { free(f); return NULL; }
        f->count=f->capacity=from->count;
        memcpy(f->tables,from->tables,f->count*sizeof(*f->tables));
    }
    if (from) {
        if (md_filter_reserve((void **)&f->chains,&f->chain_capacity,from->chain_count,sizeof(*f->chains),MD_FILTER_OBJECT_MAX)
                || md_filter_reserve((void **)&f->rules,&f->rule_capacity,from->rule_count,sizeof(*f->rules),MD_FILTER_RULE_MAX)
                || md_filter_reserve((void **)&f->sets,&f->set_capacity,from->set_count,sizeof(*f->sets),MD_FILTER_OBJECT_MAX)) goto failed;
        f->chain_count=from->chain_count;
        if (from->chain_count) memcpy(f->chains,from->chains,from->chain_count*sizeof(*f->chains));
        for (size_t i=0;i<from->rule_count;++i) {
            const struct md_filter_rule *src=&from->rules[i];
            struct md_filter_rule *r=&f->rules[i];
            *r=*src;
            r->wire=NULL;
            if (src->wire_size) {
                r->wire=malloc(src->wire_size);
                if (!r->wire) goto failed;
                memcpy(r->wire,src->wire,src->wire_size);
            }
            ++f->rule_count;
        }
        for (size_t i=0;i<from->set_count;++i) {
            struct md_filter_set s=from->sets[i];
            s.elements=NULL; s.capacity=0;
            if (md_filter_reserve((void **)&s.elements,&s.capacity,s.count,sizeof(*s.elements),MD_FILTER_ELEMENT_MAX)) goto failed;
            if (s.count) memcpy(s.elements,from->sets[i].elements,s.count*sizeof(*s.elements));
            f->sets[f->set_count++]=s;
        }
    }
    return f;
failed:
    md_network_filter_free(f); return NULL;
}
void md_network_filter_free(struct md_network_filter *f) {
    if (f) {
        for (size_t i=0;i<f->rule_count;++i) free(f->rules[i].wire);
        for (size_t i=0;i<f->set_count;++i) free(f->sets[i].elements);
        free(f->rules); free(f->chains); free(f->sets); free(f->tables); free(f);
    }
}
struct md_network_filter_table *md_network_filter_find(struct md_network_filter *f,unsigned family,
        const char *name,uint64_t handle) {
    if (f) for (size_t i=0;i<f->count;++i)
        if (f->tables[i].family==family && (name ? !strcmp(name,f->tables[i].name) : f->tables[i].handle==handle))
            return &f->tables[i];
    return NULL;
}
int md_network_filter_add(struct md_network_filter *f,unsigned family,const char *name,const void *userdata,size_t size) {
    if (!name || !*name || strlen(name)>=sizeof(f->tables[0].name) || size>sizeof(f->tables[0].userdata)) return -EINVAL;
    if (md_network_filter_find(f,family,name,0)) return -EEXIST;
    if (f->next_handle==UINT64_MAX) return -ENOSPC;
    int error=md_filter_reserve((void **)&f->tables,&f->capacity,f->count+1,sizeof(*f->tables),MD_FILTER_OBJECT_MAX);
    if (error) return error;
    struct md_network_filter_table *t=&f->tables[f->count++];
    *t=(struct md_network_filter_table){.family=family,.handle=f->next_handle++,.userdata_size=size};
    memcpy(t->name,name,strlen(name)+1);
    if (size) memcpy(t->userdata,userdata,size);
    return 0;
}
static int selected(const struct md_filter_selection *s,size_t i) {
    return (s->bits[i/64]>>(i%64))&1;
}
/* Walk holes, not records. A single deletion still moves just one suffix. */
static size_t compact(void *data,size_t count,size_t size,const struct md_filter_selection *s,
        void (*release)(void *)) {
    unsigned char *base=data;
    size_t first=0,removed=0;
    for (size_t offset=0;offset<count;offset+=64) {
        uint64_t bits=s->bits[offset/64];
        while (bits) {
            size_t i=offset+__builtin_ctzll(bits);
            if (removed && i>first) memmove(base+(first-removed)*size,base+first*size,(i-first)*size);
            if (release) release(base+i*size);
            first=i+1; ++removed;
            bits&=bits-1;
        }
    }
    if (removed && first<count) memmove(base+(first-removed)*size,base+first*size,(count-first)*size);
    return count-removed;
}
static void release_rule(void *p) { free(((struct md_filter_rule *)p)->wire); }
static void release_set(void *p) { free(((struct md_filter_set *)p)->elements); }
void md_filter_rules_delete(struct md_network_filter *f,const struct md_filter_selection *s) {
    f->rule_count=compact(f->rules,f->rule_count,sizeof(*f->rules),s,release_rule);
}
void md_filter_sets_delete(struct md_network_filter *f,const struct md_filter_selection *s) {
    f->set_count=compact(f->sets,f->set_count,sizeof(*f->sets),s,release_set);
}
void md_filter_elements_delete(struct md_filter_set *set,const struct md_filter_selection *s) {
    set->count=compact(set->elements,set->count,sizeof(*set->elements),s,NULL);
}
void md_filter_chains_delete(struct md_network_filter *f,const struct md_filter_selection *s) {
    struct md_filter_selection rules={0};
    for (size_t i=0;i<f->chain_count;++i) if (selected(s,i)) {
        uint64_t chain=f->chains[i].handle;
        for (size_t j=0;j<f->rule_count;++j) if (f->rules[j].chain==chain) md_filter_select(&rules,j);
    }
    md_filter_rules_delete(f,&rules);
    f->chain_count=compact(f->chains,f->chain_count,sizeof(*f->chains),s,NULL);
}
void md_filter_tables_delete(struct md_network_filter *f,const struct md_filter_selection *s) {
    struct md_filter_selection chains={0},sets={0};
    for (size_t i=0;i<f->count;++i) if (selected(s,i)) {
        uint64_t table=f->tables[i].handle;
        for (size_t j=0;j<f->chain_count;++j) if (f->chains[j].table==table) md_filter_select(&chains,j);
        for (size_t j=0;j<f->set_count;++j) if (f->sets[j].table==table) md_filter_select(&sets,j);
    }
    md_filter_chains_delete(f,&chains);
    md_filter_sets_delete(f,&sets);
    f->count=compact(f->tables,f->count,sizeof(*f->tables),s,NULL);
}
int md_filter_reserve(void **data,size_t *capacity,size_t count,size_t size,size_t limit) {
    if (count>limit) return -ENOSPC;
    if (count<=*capacity) return 0;
    size_t next=*capacity ? *capacity*2 : 4;
    if (next<count) next=count;
    if (next>limit) next=limit;
    void *memory=realloc(*data,next*size);
    if (!memory) return -ENOMEM;
    *data=memory; *capacity=next; return 0;
}
struct md_filter_chain *md_filter_chain_find(struct md_network_filter *f,uint64_t table,const char *name,uint64_t handle,uint32_t id) {
    if (f) for (size_t i=0;i<f->chain_count;++i) {
        struct md_filter_chain *c=&f->chains[i];
        if ((!table || c->table==table) && (name ? !strcmp(name,c->name) : handle ? handle==c->handle : id && id==c->id)) return c;
    }
    return NULL;
}
struct md_filter_set *md_filter_set_find(struct md_network_filter *f,uint64_t table,const char *name,uint64_t handle,uint32_t id) {
    if (f) for (size_t i=0;i<f->set_count;++i) {
        struct md_filter_set *s=&f->sets[i];
        if ((!table || s->table==table) && (name ? !strcmp(name,s->name) : handle ? handle==s->handle : id && id==s->id)) return s;
    }
    return NULL;
}
int md_filter_set_referenced(const struct md_network_filter *f,uint64_t handle) {
    for (size_t i=0;i<f->rule_count;++i) for (unsigned j=0;j<f->rules[i].count;++j) {
        const struct md_filter_expression *e=&f->rules[i].expressions[j];
        if (md_filter_set_expression(e) && e->target==handle) return 1;
    }
    return 0;
}
static size_t position(const struct md_filter_set *s,const void *key,unsigned end) {
    size_t low=0,high=s->count;
    while (low<high) {
        size_t mid=low+(high-low)/2;
        int order=memcmp(s->elements[mid].key,key,s->key_size);
        /* At a shared boundary the old interval ends before the new starts. */
        if (order<0 || (!order && s->elements[mid].end>end)) low=mid+1;
        else high=mid;
    }
    return low;
}
static int matches(const struct md_filter_set *s,size_t at,const void *key,unsigned end) {
    return at<s->count && s->elements[at].end==end && !memcmp(s->elements[at].key,key,s->key_size);
}
int md_filter_element_select(const struct md_filter_set *s,const struct md_filter_element *e,struct md_filter_selection *removed) {
    size_t at=position(s,e->key,e->end);
    if (!matches(s,at,e->key,e->end) || selected(removed,at)) return -ENOENT;
    md_filter_select(removed,at);
    return 0;
}
int md_filter_set_put(struct md_filter_set *s,const struct md_filter_element *e,int replace) {
    size_t at=position(s,e->key,e->end);
    if (matches(s,at,e->key,e->end)) {
        if (!replace) return -EEXIST;
    } else {
        size_t limit=s->ipset_max && s->ipset_max<MD_FILTER_ELEMENT_MAX ? s->ipset_max : MD_FILTER_ELEMENT_MAX;
        int error=md_filter_reserve((void **)&s->elements,&s->capacity,s->count+1,sizeof(*e),limit);
        if (error) return error;
        if (at<s->count) memmove(s->elements+at+1,s->elements+at,(s->count-at)*sizeof(*e));
        ++s->count;
    }
    s->elements[at]=*e;
    return 0;
}
const struct md_filter_element *md_filter_set_lookup(const struct md_filter_set *s,const void *key) {
    size_t at=position(s,key,0);
    if (matches(s,at,key,0)) return s->elements+at;
    return (s->flags&NFT_SET_INTERVAL) && at && !s->elements[at-1].end ? s->elements+at-1 : NULL;
}
void md_filter_account(struct md_filter_accounting *a,size_t bytes) {
    for (size_t i=0;i<a->count;++i) { ++a->cells[i]->packets; a->cells[i]->bytes+=bytes; }
}
