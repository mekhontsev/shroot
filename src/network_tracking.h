#ifndef MD_NETWORK_TRACKING_H
#define MD_NETWORK_TRACKING_H
#include "network_flow.h"
struct md_network_tracking_entry { uint64_t space,id; uint32_t mark; };
/* Both transports invalidate cached verdicts through revision. TCP also
 * tracks lifetime per namespace; UDP retains marks in the route itself. */
struct md_network_tracking {
    struct md_network_tracking_entry entries[MD_NETWORK_FLOW_STEPS];
    unsigned count, missing, half_closed;
    uint64_t revision;
    int64_t activity;
    uint32_t minimum_timeout[2];
};
void md_network_tracking_init(struct md_network_tracking *,struct md_network_fabric *,const struct md_network_flow_path *,uint64_t *,int64_t);
struct md_network_tracking_entry *md_network_tracking_find(struct md_network_tracking *,uint64_t);
void md_network_tracking_touch(struct md_network_tracking *,struct md_network_fabric *,uint64_t *,int64_t);
void md_network_tracking_forget(struct md_network_tracking *,struct md_network_fabric *,struct md_network_tracking_entry *);
void md_network_tracking_limits(struct md_network_tracking *,struct md_network_fabric *);
int64_t md_network_tracking_next(const struct md_network_tracking *);
int64_t md_network_tracking_deadline(const struct md_network_tracking *,const struct md_network_namespace *);
int64_t md_network_tracking_expire(struct md_network_tracking *,struct md_network_fabric *,int64_t);
#endif
