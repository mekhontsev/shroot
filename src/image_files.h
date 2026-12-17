#pragma once
#include <stdio.h>

struct md_inode_store;
struct md_image_directory {
    size_t at, size;
    const char *name;
    unsigned type;
    char buffer[8192];
};
/* Positive name length, zero at EOF or negative errno. The current name
 * belongs to the cursor and remains valid until the next call. */
int md_image_directory_next(struct md_inode_store *, int fd, struct md_image_directory *);
int md_image_read_text(struct md_inode_store *, const char *path, size_t limit, char **text);
int md_image_hex(FILE *, const unsigned char *data, size_t size);
int md_image_files(FILE *output,const char *store,const char *kind,const char *bound,int argc,char **argv);
