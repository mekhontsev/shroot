#ifndef MD_STARTUP_PROGRESS_H
#define MD_STARTUP_PROGRESS_H

/* Cold preparation only. Report a new phase after the preceding work succeeds;
 * retries and polling are not progress. Phase names have static lifetime. */
struct md_startup_progress {
    void *context;
    void (*enter)(void *,const char *);
};
static inline void md_startup_enter(const struct md_startup_progress *p,const char *phase) {
    if (p) p->enter(p->context,phase);
}
#endif
