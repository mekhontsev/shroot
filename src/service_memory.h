#ifndef MD_SERVICE_MEMORY_H
#define MD_SERVICE_MEMORY_H
#include <stdint.h>
#if defined(__BIONIC__)
#include <malloc.h>
#endif

/* Dedicated processes only. Reuse short-lived SQLite statement buffers
 * between transactions. Bionic chooses the purge interval; never disable it. */
static inline void md_service_memory(void) {
#if defined(__BIONIC__) && defined(M_DECAY_TIME) && __ANDROID_API__ >= 27
    (void)mallopt(M_DECAY_TIME,1);
#endif
}
#endif
