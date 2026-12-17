#ifndef MD_IDENTITY_TRANSFER_H
#define MD_IDENTITY_TRANSFER_H
#include <linux/capability.h>
#include <stdint.h>
#include <sys/resource.h>
#include <sys/syscall.h>

enum { MD_IDENTITY_TRANSFER_WORDS=1024 };
/* A bounded view of an existing adapter buffer. Larger group lists are
 * captured in chunks and committed only after every input copy succeeds. */
union md_identity_transfer {
    uint32_t words[MD_IDENTITY_TRANSFER_WORDS];
    struct __user_cap_data_struct caps[2];
    struct rlimit limit;
};
static inline unsigned md_identity_cap_words(uint32_t version) {
    switch (version) {
    case _LINUX_CAPABILITY_VERSION_1: return 1;
    case _LINUX_CAPABILITY_VERSION_2: case _LINUX_CAPABILITY_VERSION_3: return 2;
    default: return 0;
    }
}
static inline unsigned md_identity_group_chunk(unsigned remaining) {
    return remaining<MD_IDENTITY_TRANSFER_WORDS ? remaining : MD_IDENTITY_TRANSFER_WORDS;
}
static inline int md_identity_limit_call(long nr) {
    return nr==SYS_getrlimit || nr==SYS_setrlimit || nr==SYS_prlimit64;
}
static inline int md_identity_limit_write(long nr,unsigned long new_limit) {
    return nr==SYS_setrlimit || (nr==SYS_prlimit64 && new_limit);
}
static inline int md_identity_transfer_call(long nr) {
    return nr==SYS_getresuid || nr==SYS_getresgid || nr==SYS_getgroups || nr==SYS_setgroups
        || nr==SYS_capget || nr==SYS_capset || md_identity_limit_call(nr);
}
long md_identity_dispatch(long,const unsigned long *);
#endif
