#define _GNU_SOURCE
#include "test_mount_api.h"
#include "test_fd_count.h"
#include <linux/openat2.h>
#include <sys/prctl.h>

struct extended_attr {
    struct mount_attr attr;
    uint64_t tail;
};

static void invalid_attr(struct mount_attr attr,int error) {
    assert(syscall(SYS_mount_setattr,AT_FDCWD,"root",0,&attr,sizeof(attr))==-1 && errno==error);
}

static void attribute_abi(void) {
    struct mount_attr zero={0};
    struct extended_attr extra={.tail=1};
    size_t size=sizeof(zero);
    long page=sysconf(_SC_PAGESIZE); assert(page>0);
    /* A valid no-op skips lookup, but not structure or flag validation. */
    assert(!syscall(SYS_mount_setattr,-1,NULL,0,&zero,size));
    assert(syscall(SYS_mount_setattr,AT_FDCWD,"root",0,NULL,size-1)==-1 && errno==EINVAL);
    assert(syscall(SYS_mount_setattr,AT_FDCWD,"root",0,NULL,page+1)==-1 && errno==E2BIG);
    assert(syscall(SYS_mount_setattr,AT_FDCWD,"root",0,(void *)1,size)==-1 && errno==EFAULT);
    assert(syscall(SYS_mount_setattr,AT_FDCWD,"root",1,&zero,size)==-1 && errno==EINVAL);
    assert(syscall(SYS_mount_setattr,AT_FDCWD,"root",0,&extra,sizeof(extra))==-1 && errno==E2BIG);
    invalid_attr((struct mount_attr){.attr_set=UINT64_C(1)<<63},EINVAL);
    invalid_attr((struct mount_attr){.attr_set=MOUNT_ATTR_STRICTATIME},EINVAL);
    invalid_attr((struct mount_attr){.attr_clr=MOUNT_ATTR_NOATIME},EINVAL);
    invalid_attr((struct mount_attr){.attr_set=MOUNT_ATTR_STRICTATIME|MOUNT_ATTR_NOATIME,
                                     .attr_clr=MOUNT_ATTR__ATIME},EINVAL);
    invalid_attr((struct mount_attr){.attr_set=MOUNT_ATTR_IDMAP},EOPNOTSUPP);
    invalid_attr((struct mount_attr){.attr_set=MOUNT_ATTR_NOSYMFOLLOW},EINVAL);
    invalid_attr((struct mount_attr){.propagation=MS_PRIVATE|MS_SLAVE},EINVAL);
    invalid_attr((struct mount_attr){.propagation=MS_SHARED},EINVAL);
}

static void tree_policy(int tree,struct mount_attr attr) {
    assert(!syscall(SYS_mount_setattr,tree,"",AT_EMPTY_PATH,&attr,sizeof(attr)));
}

static void mount_tmpfs(const char *target) {
    int tree=detached_tmpfs(0);
    attach(tree,target);
    assert(!close(tree));
}

static void check_authority(void) {
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) {
        assert(!prctl(PR_SET_DUMPABLE,0,0,0,0));
        change_attributes("root",MOUNT_ATTR_NOEXEC,0);
        assert(view_flags("root")&ST_NOEXEC);
        change_attributes("root",0,MOUNT_ATTR_NOEXEC);
        assert(!setresuid(1,1,1));
        struct mount_attr zero={0};
        assert(syscall(SYS_mount_setattr,-1,NULL,0,&zero,sizeof(zero))==-1 && errno==EPERM);
        _exit(0);
    }
    wait_success(pid);
    pid=fork(); assert(pid>=0);
    if (!pid) {
        private_user_mounts();
        struct mount_attr attr={.attr_set=MOUNT_ATTR_NOSUID,.attr_clr=MOUNT_ATTR_RDONLY};
        assert(syscall(SYS_mount_setattr,AT_FDCWD,"root",AT_RECURSIVE,&attr,sizeof(attr))==-1
               && errno==EPERM);
        assert(!(view_flags("root")&ST_NOSUID));
        assert((view_flags("root/child")&(ST_RDONLY|ST_NOSUID))==ST_RDONLY);
        create("root/parent-still-writable","kept");
        _exit(0);
    }
    wait_success(pid);
}

static void recursive_policy(void) {
    int tree=detached_tmpfs(0);
    struct extended_attr ro={.attr.attr_set=MOUNT_ATTR_RDONLY};
    assert(syscall(SYS_mount_setattr,tree,"",0,&ro.attr,sizeof(ro.attr))==-1 && errno==ENOENT);
    assert(!syscall(SYS_mount_setattr,tree,"",AT_EMPTY_PATH,&ro,sizeof(ro)));
    tree_policy(tree,(struct mount_attr){.propagation=MS_SHARED});
    tree_policy(tree,(struct mount_attr){.propagation=MS_PRIVATE});
    assert(openat(tree,"blocked",O_CREAT|O_WRONLY,0600)==-1 && errno==EROFS);
    tree_policy(tree,(struct mount_attr){.attr_clr=MOUNT_ATTR_RDONLY});
    attach(tree,"root");
    assert(!mkdir("root/child",0700) && !mkdir("root/ordinary",0700));
    assert(syscall(SYS_mount_setattr,AT_FDCWD,"root/ordinary",0,&ro.attr,sizeof(ro.attr))==-1
           && errno==EINVAL);
    mount_tmpfs("root/child");
    create("root/child/value","child");
    create("root/value","root");
    char *child=realpath("root/child",NULL);
    assert(child && !symlink(child,"root/link"));
    free(child);
    assert(syscall(SYS_mount_setattr,AT_FDCWD,"root/link",AT_SYMLINK_NOFOLLOW,&ro.attr,
                   sizeof(ro.attr))==-1 && errno==EINVAL);
    change_attributes("root/link",MOUNT_ATTR_RDONLY,0);
    write_denied("root/child/blocked");
    change_attributes("root",MOUNT_ATTR_NOSUID,0);
    assert(view_flags("root")&ST_NOSUID);
    assert(!(view_flags("root/child")&ST_NOSUID));
    change_attributes("root",0,MOUNT_ATTR_NOSUID);
    check_authority();

    const unsigned restrict_all=MOUNT_ATTR_RDONLY|MOUNT_ATTR_NOSUID|MOUNT_ATTR_NODEV|MOUNT_ATTR_NOEXEC;
    const unsigned all_flags=ST_RDONLY|ST_NOSUID|ST_NODEV|ST_NOEXEC;
    struct mount_attr attr={.attr_set=restrict_all};
    assert(!syscall(SYS_mount_setattr,AT_FDCWD,"root",AT_RECURSIVE,&attr,sizeof(attr)));
    write_denied("root/blocked");
    write_denied("root/child/blocked");
    assert((view_flags("root")&all_flags)==all_flags);
    assert((view_flags("root/child")&all_flags)==all_flags);
    attr=(struct mount_attr){.attr_set=MOUNT_ATTR_STRICTATIME,
        .attr_clr=restrict_all|MOUNT_ATTR__ATIME,.propagation=MS_PRIVATE};
    assert(!syscall(SYS_mount_setattr,AT_FDCWD,"root",AT_RECURSIVE,&attr,sizeof(attr)));
    write_file("root/value","writable");
    write_file("root/child/value","writable");
    tree_policy(tree,(struct mount_attr){.attr_set=MOUNT_ATTR_RDONLY,.attr_clr=MOUNT_ATTR_RDONLY});
    write_denied("root/blocked");
    tree_policy(tree,(struct mount_attr){.attr_clr=MOUNT_ATTR_RDONLY});
    assert(!umount2("root",MNT_DETACH));
    assert(syscall(SYS_mount_setattr,tree,"",AT_EMPTY_PATH,&ro.attr,sizeof(ro.attr))==-1
           && errno==EINVAL);
    assert(!close(tree));
    puts("PASS mount_setattr: ABI, detached FD, recursive policy, locked rollback and retained origins");
}

static void check_inode(int fd,const char *path) {
    struct stat a,b;
    assert(fd>=0 && !fstat(fd,&a) && !stat(path,&b) && a.st_ino==b.st_ino);
}

static const char source[]="root/source",destination[]="root/destination";
static const unsigned clone_flags=OPEN_TREE_CLONE|OPEN_TREE_CLOEXEC;

static void clone_mounts(void) {
    assert(!mkdir(source,0700) && !mkdir(destination,0700));
    create("root/source/value","source");
    assert(syscall(SYS_open_tree,AT_FDCWD,source,2)==-1 && errno==EINVAL);
    assert(syscall(SYS_open_tree,AT_FDCWD,source,AT_RECURSIVE)==-1 && errno==EINVAL);
    int opened=syscall(SYS_open_tree,AT_FDCWD,source,OPEN_TREE_CLOEXEC);
    assert(opened>=0 && fcntl(opened,F_GETFD)==FD_CLOEXEC);
    int copy=syscall(SYS_open_tree,opened,"",AT_EMPTY_PATH);
    assert(copy>=0 && fcntl(copy,F_GETFD)==0);
    check_inode(copy,source);
    assert(!close(copy));
    int tree=syscall(SYS_open_tree,opened,"",clone_flags|AT_EMPTY_PATH);
    assert(tree>=0 && !close(opened));
    tree_policy(tree,(struct mount_attr){.attr_set=MOUNT_ATTR_RDONLY});
    attach(tree,destination);
    assert(!close(tree));
    check_value("root/destination/value","source");
    write_denied("root/destination/value");
    write_file("root/source/value","shared");
    check_value("root/destination/value","shared");
    assert(!umount2(destination,MNT_DETACH));

    assert(!mkdir("root/source/child",0700));
    mount_tmpfs("root/source/child");
    create("root/source/child/nested","nested");
    tree=syscall(SYS_open_tree,AT_FDCWD,source,clone_flags|AT_RECURSIVE); assert(tree>=0);
    attach(tree,destination);
    assert(!close(tree));
    check_value("root/destination/child/nested","nested");
    assert(!umount2("root/source/child",MNT_DETACH));
    check_value("root/destination/child/nested","nested");
    assert(!umount2(destination,MNT_DETACH));
    create("root/device","");
    tree=syscall(SYS_open_tree,AT_FDCWD,"/dev/null",clone_flags); assert(tree>=0);
    attach(tree,"root/device");
    assert(!close(tree));
    int device=open("root/device",O_RDONLY);
    char byte;
    assert(device>=0 && read(device,&byte,1)==0 && !close(device));
    assert(!umount2("root/device",MNT_DETACH));
    unsigned before=md_test_open_fds();
    for (unsigned i=0;i<96;i++) {
        int abandoned=syscall(SYS_open_tree,AT_FDCWD,source,clone_flags);
        assert(abandoned>=0 && !close(abandoned));
    }
    assert(md_test_open_fds()==before);
    puts("PASS open_tree: retained roots, recursive clones, native files, policy and cleanup");
}

static void combined_tree(void) {
    struct extended_attr attr={.attr.attr_set=MOUNT_ATTR_RDONLY|MOUNT_ATTR_NOSUID};
    size_t size=sizeof(attr.attr);
    assert(syscall(SYS_open_tree_attr,AT_FDCWD,source,OPEN_TREE_CLONE,NULL,size)==-1 && errno==EINVAL);
    assert(syscall(SYS_open_tree_attr,AT_FDCWD,source,OPEN_TREE_CLONE,&attr,size-1)==-1 && errno==EINVAL);
    assert(syscall(SYS_open_tree_attr,AT_FDCWD,source,OPEN_TREE_CLONE,(void *)1,size)==-1 && errno==EFAULT);
    attr.tail=1;
    assert(syscall(SYS_open_tree_attr,AT_FDCWD,source,OPEN_TREE_CLONE,&attr,sizeof(attr))==-1 && errno==E2BIG);
    attr.tail=0;
    mount_tmpfs("root/source/child");
    create("root/source/child/value","child");
    int tree=syscall(SYS_open_tree_attr,AT_FDCWD,source,clone_flags|AT_RECURSIVE,&attr,sizeof(attr));
    assert(tree>=0 && fcntl(tree,F_GETFD)==FD_CLOEXEC);
    unsigned flags=ST_RDONLY|ST_NOSUID;
    assert((retained_flags(tree)&flags)==flags);
    attach(tree,destination);
    assert(!close(tree));
    write_denied("root/destination/value");
    write_file("root/source/value","source writable");
    check_value("root/destination/value","source writable");
    write_denied("root/destination/child/value");
    write_file("root/source/child/value","source writable");
    check_value("root/destination/child/value","source writable");

    attr.attr.attr_set=MOUNT_ATTR_NOEXEC;
    int opened=syscall(SYS_open_tree_attr,AT_FDCWD,destination,OPEN_TREE_CLOEXEC,&attr,size);
    flags|=ST_NOEXEC;
    assert(opened>=0 && (view_flags(destination)&flags)==flags && (retained_flags(opened)&flags)==flags);
    attr.attr=(struct mount_attr){.attr_clr=MOUNT_ATTR_RDONLY|MOUNT_ATTR_NOSUID|MOUNT_ATTR_NOEXEC};
    int copy=syscall(SYS_open_tree_attr,opened,"",AT_EMPTY_PATH,&attr,size);
    assert(copy>=0 && !(retained_flags(copy)&flags) && !close(copy) && !close(opened));
    attr.attr.attr_clr=0;
    opened=syscall(SYS_open_tree_attr,AT_FDCWD,"root/source/value",0,&attr,size);
    check_inode(opened,"root/source/value");
    assert(!close(opened));
    opened=syscall(SYS_open_tree_attr,AT_FDCWD,source,0,NULL,0);
    assert(opened>=0 && !close(opened));
    unsigned before=md_test_open_fds();
    attr.attr.attr_set=UINT64_C(1)<<63;
    for (unsigned i=0;i<16;i++)
        assert(syscall(SYS_open_tree_attr,AT_FDCWD,source,clone_flags,&attr,size)==-1 && errno==EINVAL);
    assert(md_test_open_fds()==before && !(view_flags(source)&(ST_RDONLY|ST_NOSUID)));
    assert(!umount2(destination,MNT_DETACH) && !umount2("root/source/child",MNT_DETACH));
    puts("PASS open_tree_attr: atomic policy, recursive clone, attached FD, ABI validation and cleanup");
}

static void openat2_abi(void) {
    struct { struct open_how how; uint64_t tail; } extended={.how.flags=O_PATH};
    int fd=syscall(SYS_openat2,AT_FDCWD,"root",&extended,sizeof(extended));
    assert(fd>=0 && !close(fd));
    extended.tail=1;
    assert(syscall(SYS_openat2,AT_FDCWD,"root",&extended,sizeof(extended))==-1 && errno==E2BIG);
    assert(syscall(SYS_openat2,AT_FDCWD,"root",&extended,sizeof(extended.how)-1)==-1 && errno==EINVAL);
    assert(syscall(SYS_openat2,AT_FDCWD,"root",(void *)1,sizeof(extended.how))==-1 && errno==EFAULT);
    puts("PASS shared structure reader: openat2 zero extension and invalid buffers");
}

void test_mount_trees(void) {
    attribute_abi();
    recursive_policy();
    clone_mounts();
    combined_tree();
    openat2_abi();
}
