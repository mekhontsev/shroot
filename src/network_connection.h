#ifndef MD_NETWORK_CONNECTION_H
#define MD_NETWORK_CONNECTION_H
#include "control_file.h"
#include "control_event.h"

/* Connect completion overlays native readiness without retaining the data OFD
 * or mediating reads/writes. The endpoint owns this for its entire lifetime. */
struct md_network_connection;
struct md_network_connection *md_network_connection_new(int);
void md_network_connection_free(struct md_network_connection *);
int md_network_connection_begin(struct md_network_connection *);
void md_network_connection_complete(struct md_network_connection *,int);
void md_network_connection_reset(struct md_network_connection *);
int md_network_connection_result(struct md_network_connection *,int *);
/* An interrupted caller drops only its own observer. A later connect on the
 * same socket must not satisfy this wait or lose its SO_ERROR. */
int md_network_connection_finish(struct md_network_connection *,struct md_control_observer *);
void md_network_connection_unwatch(struct md_network_connection *,struct md_control_observer *);
int md_network_connection_error(struct md_network_connection *,int *);
struct md_control_file md_network_connection_readiness(struct md_network_connection *);
#endif
