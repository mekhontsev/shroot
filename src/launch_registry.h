#ifndef MD_LAUNCH_REGISTRY_H
#define MD_LAUNCH_REGISTRY_H
#include <stdint.h>
#include <sys/types.h>

enum { MD_LAUNCH_BASIC=1, MD_LAUNCH_OBSERVABLE=2 };
struct md_launch_info {
    uint32_t version, executor_uid, guest_uid;
    int32_t pid, descriptor;
    char program[4096], cwd[4096], label[1024];
};
struct md_launch_registration { int directory, record; char id[33]; };
int md_launch_register(struct md_launch_registration *, const char *store,
    const char *program, const char *cwd, uint32_t guest_uid, unsigned version);
void md_launch_unregister(struct md_launch_registration *);
/* Worker-side lookup relative to the retained launch directory, not a store
 * pathname. Returns an owned pidfd after validating the live record and owner.
 * Discovery alone does not establish ownership of an application connection. */
int md_launch_acquire(const struct md_launch_registration *, const char *id, struct md_launch_info *);
typedef int (*md_launch_visitor)(const char *, const struct md_launch_info *, void *);
int md_launch_list(const char *store, md_launch_visitor, void *);
/* Same validated owners as md_launch_list, or a negative error if unknown. */
int md_launch_count(const char *store);
int md_launch_open(const char *store, const char *id, struct md_launch_info *);
int md_launch_stop(const char *store, const char *id);
#endif
