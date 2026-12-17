#ifndef MD_SHM_RESIDENCY_H
#define MD_SHM_RESIDENCY_H

/* Each private packet carries the rounded mapping size and these rights.
 * The one-shot reply is a signed errno (zero after successful mlock). */
enum { MD_PIN_BODY, MD_PIN_LEASE, MD_PIN_REPLY, MD_PIN_RIGHTS };

/* One active reader until the last pin retires. The runner retains the
 * queue, not the reply sockets, so a later request can start a new reader. */
int md_shm_resident_start(int channel);

#endif
