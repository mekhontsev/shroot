#ifndef MD_TEST_DIRECTORY_RECORD_H
#define MD_TEST_DIRECTORY_RECORD_H
#include "../src/directory_record.h"
#include <limits.h>

static inline const char *md_test_directory_record(const void *data,size_t size,struct md_directory_entry *entry) {
    if (!md_directory_record_read(data,size,entry)) return NULL;
    return (const char *)data+offsetof(struct md_directory_entry,name);
}

/* Fixture names have a fixed number of decimal digits, including padding. */
static inline unsigned md_test_directory_index(const char *name,const char *prefix,unsigned width) {
    while (*prefix) if (*name++!=*prefix++) return UINT_MAX;
    unsigned value=0;
    for (unsigned i=0;i<width;++i) {
        unsigned digit=(unsigned)(name[i]-'0');
        if (digit>9 || value>(UINT_MAX-digit)/10) return UINT_MAX;
        value=value*10+digit;
    }
    return name[width] ? UINT_MAX : value;
}

/* Both the engine and the intercepted syscall enumerate 512 hard links,
 * their original name and the two directory entries in a single batch. */
static inline int md_test_directory_aliases(const void *data,size_t size,const char *original,uint64_t inode) {
    unsigned char seen[515]={0};
    unsigned count=0;
    for (size_t at=0;at<size;) {
        struct md_directory_entry entry;
        const char *name=md_test_directory_record((const char *)data+at,size-at,&entry);
        if (!name) return 0;
        unsigned index;
        if (!strcmp(name,".")) index=513;
        else if (!strcmp(name,"..")) index=514;
        else {
            if (entry.inode!=inode) return 0;
            if (!strcmp(name,original)) index=512;
            else {
                index=md_test_directory_index(name,"",90);
                if (index>=512) return 0;
            }
        }
        if (seen[index]) return 0;
        seen[index]=1; ++count; at+=entry.size;
    }
    return count==sizeof(seen);
}
#endif
