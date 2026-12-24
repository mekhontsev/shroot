#ifndef MD_DEVICE_PROVIDER_H
#define MD_DEVICE_PROVIDER_H
#include "control_file.h"
struct md_device_provider;
struct md_device_publisher {
    void *context;
    /* Both arguments are borrowed; retain the node while it is published. */
    int (*add)(void *,struct md_control_file node,int probe,void **publication);
    void (*remove)(void *publication);
};
/* Startup completes after the initial snapshot. Stop withdraws every
 * publication and joins the monitor before returning the publisher. */
int md_device_provider_start(const char *endpoint,const struct md_device_publisher *,
    struct md_device_provider **);
void md_device_provider_stop(struct md_device_provider *);
#endif
