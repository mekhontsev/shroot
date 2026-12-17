#define _GNU_SOURCE
#include "host_open.h"
#include "image_publish.h"
#include "image_maintenance.h"
#include "storage_paths.h"
#include "inode_internal.h"
#include "private_tree.h"
#include "private_stage.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

void md_image_publish_close(struct md_image_publish *p) {
    if (p->stage >= 0) { md_private_tree_retire(p->parent,p->temporary,p->stage,&p->identity); close(p->stage); }
    if (p->parent >= 0) close(p->parent);
    p->stage = p->parent = -1;
}

static const char prefix[] = ".md-image-";
int md_image_stage_name(const char *name) {
    return md_stage_name(name,prefix);
}
int md_image_publish_recover(const char *directory) {
    int fd = open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    /* EVENT_WAIT: kernel publication-lock release; caller cancellation/process
     * exit interrupts ownership. No timeout is interpreted as successful recovery. */
    int r = flock(fd, LOCK_EX) ? -errno : md_stage_collect(fd,prefix);
    close(fd); return r;
}
int md_image_publish_begin(const char *destination, struct md_image_publish *p) {
    memset(p, 0, sizeof(*p)); p->stage = p->parent = -1;
    if (!destination || !*destination) return -EINVAL;
    if (strlen(destination) >= PATH_MAX) return -ENAMETOOLONG;
    char directory[PATH_MAX]; strcpy(directory, destination);
    char *slash = strrchr(directory, '/');
    const char *leaf = slash ? slash + 1 : directory;
    if (!*leaf || !strcmp(leaf, ".") || !strcmp(leaf, "..") || md_image_stage_name(leaf)) return -EINVAL;
    if (strlen(leaf) > NAME_MAX) return -ENAMETOOLONG;
    strcpy(p->name, leaf);
    if (slash) *slash = 0;
    p->parent = open(!slash ? "." : slash == directory ? "/" : directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (p->parent < 0) return -errno;
    struct stat st;
    /* EVENT_WAIT: another publisher finishes its staging handoff; operation
     * cancellation releases this kernel wait and every owned descriptor. */
    int r = flock(p->parent, LOCK_EX) ? -errno : md_stage_collect(p->parent,prefix);
    if (!r) {
        if (!fstatat(p->parent, p->name, &st, AT_SYMLINK_NOFOLLOW)) r = -EEXIST;
        else if (errno != ENOENT) r = -errno;
    }
    if (!r && (p->stage=md_stage_create(p->parent,prefix,LOCK_EX,p->temporary,&p->identity))<0) r=p->stage;
    flock(p->parent, LOCK_UN);
    if (!r) {
        char proc[64]; md_descriptor_path(proc,0,p->stage);
        if (!realpath(proc, directory)) r = -errno;
        else if (snprintf(p->path, sizeof(p->path), "%s/store", directory) >= (int)sizeof(p->path)) r = -ENAMETOOLONG;
    }
    if (r) md_image_publish_close(p);
    return r;
}
int md_image_rebase_sources(const char *directory,const char *destination) {
    struct md_inode_store *store=NULL;
    int r=md_inode_store_open_exclusive(directory,&store);
    char previous[PATH_MAX];
    if (!r) r=md_storage_directory_path(store->lifetime->root,previous,sizeof(previous));
    if (!r) r=mdi_runtime_begin(store);
    if (!r) {
        r=md_storage_sources_rebase(store->db,previous,destination,NULL);
        store->sync_requested=1;
        r=mdi_commit(store,r);
    }
    md_inode_store_close(store);
    return r;
}

int md_image_publish_store(struct md_image_publish *p) {
    char parent[PATH_MAX],destination[PATH_MAX];
    int r=md_storage_directory_path(p->parent,parent,sizeof(parent));
    if (!r && snprintf(destination,sizeof(destination),"%s/%s",parent,p->name)>=(int)sizeof(destination))
        r=-ENAMETOOLONG;
    if (!r) r=md_image_rebase_sources(p->path,destination);
    return r ? r : md_image_publish_data(p);
}

int md_image_publish_data(struct md_image_publish *p) {
    if (fsync(p->stage)) return -errno;
    int r=(int)md_host_rename(p->stage,"store",p->parent,p->name,RENAME_NOREPLACE);
    if (r) return r;
    /* A post-rename sync error is an uncertain durable outcome, not permission
     * to remove or repeat publication. The destination stays for inspection. */
    return fsync(p->parent) ? -errno : 0;
}
