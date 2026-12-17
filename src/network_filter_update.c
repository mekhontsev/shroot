#include "network_filter_update.h"
#include "network_filter.h"
#include "network_internal.h"
#include "network_endpoint.h"
#include "network_forward.h"

int md_network_filter_prepare(struct md_network_namespace *n,struct md_network_filter *next,
        struct md_network_forward_update **update,struct md_filter_port *failed) {
    int error=md_filter_compile(next);
    if (!error) error=md_network_endpoint_policy_update(n,next);
    if (!error) error=md_network_forward_prepare(n,next,update,failed);
    return error;
}
void md_network_filter_finish(struct md_network_namespace *n,struct md_network_filter *next,
        struct md_network_forward_update *update,int commit) {
    if (!commit) {
        md_network_forward_abort(update);
        md_network_filter_free(next);
        return;
    }
    for (size_t i=0;i<next->chain_count;++i) next->chains[i].id=0;
    for (size_t i=0;i<next->rule_count;++i) next->rules[i].id=0;
    for (size_t i=0;i<next->set_count;++i) next->sets[i].id=0;
    struct md_network_filter *old=n->filter;
    n->filter=next;
    md_network_forward_commit(n,update);
    md_network_filter_free(old);
}
