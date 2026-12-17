#ifndef MD_SEALED_MANIFEST_H
#define MD_SEALED_MANIFEST_H
#include "fd_identity.h"
#include <stddef.h>

/* Empty immutable backing for a logical file. Optional stat belongs to the
 * returned descriptor. Ordinary duplicates share the OFD; O_PATH does not. */
int md_sealed_carrier(const char *name,struct stat *);
int md_sealed_carrier_descriptor(int backing,int flags);
/* Sparse, immutable zeroes. A writable MAP_PRIVATE needs no shared writer. */
int md_sealed_zero_backing(const char *name,size_t size);

/* Immutable, bounded metadata on an authenticated private transport. Seals
 * preserve bytes/identity, not their meaning or the sender's authority. */
int md_sealed_manifest_create(const char *name,const void *,size_t);
int md_sealed_manifest_read(int fd,void *,size_t capacity,size_t *size,struct md_fd_identity *);
/* For variable-length payloads. Validate before allocation; the caller owns
 * data only on success. Identity belongs to the exact file read. */
struct md_sealed_payload { void *data; size_t size; struct md_fd_identity identity; };
int md_sealed_manifest_load(int fd,size_t minimum,size_t maximum,struct md_sealed_payload *);
#endif
