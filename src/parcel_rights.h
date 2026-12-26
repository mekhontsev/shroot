#ifndef MD_PARCEL_RIGHTS_H
#define MD_PARCEL_RIGHTS_H
#include "fd_identity.h"

/* A bounded, private vector of owned descriptors. Validate before taking
 * individual entries. Consumed slots are negative; even a malformed parcel
 * must close each remaining descriptor number exactly once. */
int md_parcel_rights_check(const int *fds,unsigned count,int flag_error);
void md_parcel_rights_close(int *fds,unsigned count);
int md_parcel_path(int fd,struct md_fd_identity expected,struct stat *,int mismatch);
/* A directory origin may retain a readable OFD when a second O_PATH pin is observable. */
int md_parcel_origin(int fd,struct md_fd_identity expected,struct stat *,int mismatch);
#endif
