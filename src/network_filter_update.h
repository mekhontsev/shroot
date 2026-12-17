#ifndef MD_NETWORK_FILTER_UPDATE_H
#define MD_NETWORK_FILTER_UPDATE_H
struct md_network_namespace;
struct md_network_filter;
struct md_network_forward_update;
struct md_filter_port;
/* Fabric lock held. Preparation reserves backing ports without publishing a
 * ruleset. The caller can still fail its reply and abort the prepared update.
 * Finish consumes the candidate catalogue and reservations on either
 * outcome, including a failure before or during preparation. */
int md_network_filter_prepare(struct md_network_namespace *,struct md_network_filter *,struct md_network_forward_update **,struct md_filter_port *failed);
void md_network_filter_finish(struct md_network_namespace *,struct md_network_filter *,
    struct md_network_forward_update *,int commit);
#endif
