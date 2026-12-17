#ifndef MD_IMAGE_PUBLISH_H
#define MD_IMAGE_PUBLISH_H
#include <limits.h>
#include <sys/stat.h>
struct md_image_publish {
    int parent, stage;
    struct stat identity;
    char name[NAME_MAX+1], temporary[NAME_MAX+1], path[PATH_MAX];
};
int md_image_publish_begin(const char *, struct md_image_publish *);
int md_image_publish_data(struct md_image_publish *);
int md_image_publish_store(struct md_image_publish *);
int md_image_publish_recover(const char *directory);
int md_image_stage_name(const char *name);
void md_image_publish_close(struct md_image_publish *);
#endif
