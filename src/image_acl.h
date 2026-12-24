#pragma once

#include "posix_acl.h"
struct md_inode_store;
struct archive_entry;

int md_image_acl_record(struct md_inode_store *, struct archive_entry *, const char *);
int md_image_acl_xattr(struct md_inode_store *, const char *, int, const void *, size_t);
int md_image_acls_finish(struct md_inode_store *);
