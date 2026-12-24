#define _GNU_SOURCE
#include "host_fs_view.h"
#include "provider_tree.h"
#include "sysfs_view.h"
#include "device_tree.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <unistd.h>

static const struct md_provider_tree_ops sys_ops={.filesystem=SYSFS_MAGIC,
    .lower_visible=md_sysfs_host_visible,.readonly=1};
static const struct md_provider_tree_ops dev_ops={.filesystem=TMPFS_MAGIC};
enum md_host_fs_view md_host_fs_kind(const struct md_provider_tree *tree) {
    return md_provider_tree_matches(tree,&sys_ops) ? MD_HOST_FS_SYS
        : md_provider_tree_matches(tree,&dev_ops) ? MD_HOST_FS_DEV
        : md_device_tree_matches(tree) ? MD_HOST_FS_DEVICES
        : md_device_attributes_match(tree) ? MD_HOST_FS_LIVE_SYS : MD_HOST_FS_NONE;
}
int md_host_fs_stat(struct md_provider_tree *tree,int fd,const struct stat *selected,struct stat *st) {
    if (!S_ISDIR(selected->st_mode) && !S_ISLNK(selected->st_mode)) return 0;
    enum md_host_fs_view kind=md_host_fs_kind(tree);
    if (kind==MD_HOST_FS_NONE) return 0;
    int private=md_provider_tree_upper(tree,fd,selected,NULL,0);
    if (private<=0) return private;
    /* Upper directories and links are guest nodes, not Android-owned files.
     * Read-through lower objects and typed devices retain their own metadata. */
    *st=*selected;
    st->st_uid=st->st_gid=0;
    if (S_ISDIR(st->st_mode)) st->st_mode=S_IFDIR|(kind==MD_HOST_FS_SYS || kind==MD_HOST_FS_LIVE_SYS ? 0555 : 0755);
    return 1;
}
static struct md_provider_tree *create(int parent,int upper,enum md_host_fs_view kind) {
    if (kind!=MD_HOST_FS_SYS && kind!=MD_HOST_FS_DEV && !(kind==MD_HOST_FS_LIVE_SYS && upper<0)) {
        errno=EINVAL; return NULL;
    }
    int lower=open(kind==MD_HOST_FS_DEV ? "/dev" : "/sys",O_PATH|O_DIRECTORY|O_CLOEXEC);
    const struct md_provider_tree_ops *ops=kind==MD_HOST_FS_SYS ? &sys_ops : &dev_ops;
    struct md_provider_tree *tree=upper>=0 ? md_provider_tree_import(upper,lower,ops)
        : kind==MD_HOST_FS_LIVE_SYS ? md_device_attributes_new(parent,lower)
        : md_provider_tree_new(parent,lower,NULL,0,ops,NULL);
    int saved=errno; if (lower>=0) close(lower); errno=saved;
    return tree;
}
struct md_provider_tree *md_host_fs_import(int upper,enum md_host_fs_view kind) {
    if (kind==MD_HOST_FS_DEVICES) return md_device_tree_import(upper);
    return create(-1,upper,kind);
}
struct md_provider_tree *md_host_fs_new(int parent,enum md_host_fs_view kind) {
    struct md_provider_tree *tree=create(parent,-1,kind);
    if (!tree) return NULL;
    const char *sys[]={"block","bus","class","devices","dev","dev/block","dev/char","fs","fs/cgroup"};
    /* Stable guest mountpoints avoid exporting restricted Android directory
     * handles. The provider still merges native pts children until covered. */
    int upper=md_provider_tree_root(tree);
    int error=0;
    if (kind==MD_HOST_FS_DEV) error=md_device_tree_layout(upper);
    else for (unsigned i=0;i<sizeof(sys)/sizeof(*sys);++i)
        if (mkdirat(upper,sys[i],0755)) { error=-errno; break; }
    if (error) { md_provider_tree_release(tree); errno=-error; return NULL; }
    return tree;
}
