#define _GNU_SOURCE
#include "test_mount_api.h"
#include "test_fd_flags.h"
#include <sys/mman.h>

static void context_state(void) {
    assert(syscall(SYS_fsopen,"unknown",0)==-1 && errno==ENODEV);
    assert(syscall(SYS_fsopen,"tmpfs",2)==-1 && errno==EINVAL);
    assert(syscall(SYS_fsconfig,123456,FSCONFIG_CMD_CREATE,NULL,NULL,0)==-1 && errno==EBADF);
    int ordinary=open("/dev/null",O_RDONLY); assert(ordinary>=0);
    assert(syscall(SYS_fsconfig,ordinary,FSCONFIG_CMD_CREATE,NULL,NULL,0)==-1 && errno==EINVAL);
    assert(!close(ordinary));
    int fd=syscall(SYS_fsopen,"tmpfs",0);
    assert(fd>=0 && fcntl(fd,F_GETFD)==0);
    char bytes[10];
    assert(read(fd,bytes,sizeof(bytes))==-1 && errno==ENODATA);
    assert(lseek(fd,0,SEEK_SET)==-1 && errno==ESPIPE);
    assert(pread(fd,bytes,sizeof(bytes),0)==-1 && errno==ESPIPE);
    assert(syscall(SYS_fsmount,fd,FSMOUNT_CLOEXEC,0)==-1 && errno==EINVAL);
    assert(syscall(SYS_fsconfig,fd,FSCONFIG_SET_FLAG,"unsupported",NULL,0)==-1 && errno==EINVAL);
    assert(!syscall(SYS_fsconfig,fd,FSCONFIG_SET_FLAG,"noswap",NULL,0));
    assert(syscall(SYS_fsconfig,fd,FSCONFIG_SET_STRING,"noswap","1",0)==-1 && errno==EINVAL);
    assert(syscall(SYS_fsconfig,fd,FSCONFIG_SET_FLAG,"size",NULL,0)==-1 && errno==EINVAL);
    assert(!syscall(SYS_fsconfig,fd,FSCONFIG_SET_STRING,"mode","0700",0));
    assert(!syscall(SYS_fsconfig,fd,FSCONFIG_SET_STRING,"size","1",0));
    assert(!syscall(SYS_fsconfig,fd,FSCONFIG_SET_STRING,"nr_blocks","1",0));
    assert(!syscall(SYS_fsconfig,fd,FSCONFIG_SET_STRING,"nr_inodes","1",0));
    int copy=dup(fd); assert(copy>=0 && !close(fd));
    assert(!syscall(SYS_fsconfig,copy,FSCONFIG_CMD_CREATE,NULL,NULL,0));
    assert(syscall(SYS_fsconfig,copy,FSCONFIG_CMD_CREATE,NULL,NULL,0)==-1 && errno==EBUSY);
    assert(syscall(SYS_fsmount,copy,FSMOUNT_CLOEXEC,MOUNT_ATTR_NOATIME|MOUNT_ATTR_STRICTATIME)==-1
           && errno==EINVAL);
    int tree=syscall(SYS_fsmount,copy,FSMOUNT_CLOEXEC,MOUNT_ATTR_STRICTATIME);
    assert(tree>=0 && fcntl(tree,F_GETFD)==FD_CLOEXEC && (md_test_status_flags(tree)&O_PATH));
    assert(!close(copy));
    struct stat st;
    assert(!fstat(tree,&st) && (st.st_mode&0777)==0700);
    int data=openat(tree,"before-attach",O_CREAT|O_RDWR,0600);
    assert(data>=0 && write(data,"kept",4)==4 && !ftruncate(data,16384));
    assert(pwrite(data,"beyond",6,8192)==6 && !ftruncate(data,4) && !close(data));
    assert(stat("root/before-attach",&st)==-1 && errno==ENOENT);
    attach(tree,"root");
    check_value("root/before-attach","kept");
    assert(!mkdir("root/moved",0700));
    assert(syscall(SYS_move_mount,tree,"",AT_FDCWD,"root/moved",MOVE_MOUNT_F_EMPTY_PATH)==-1
           && errno==EINVAL);
    assert(!umount2("root",MNT_DETACH));
    assert(stat("root/before-attach",&st)==-1 && errno==ENOENT);
    assert(syscall(SYS_move_mount,tree,"",AT_FDCWD,"root",MOVE_MOUNT_F_EMPTY_PATH)==-1
           && errno==EINVAL);
    assert(!close(tree));
    puts("PASS fscontext state, dup, detached IO, attach and unmount");
}

static void expect_busy(int context) {
    assert(syscall(SYS_fsconfig,context,FSCONFIG_CMD_RECONFIGURE,NULL,NULL,0)==-1 && errno==EBUSY);
}

static void superblock_writers(void) {
    int context=tmpfs_context("0755");
    int tree=syscall(SYS_fsmount,context,FSMOUNT_CLOEXEC,0); assert(tree>=0);
    int data=openat(tree,"data",O_CREAT|O_RDWR,0600);
    long page=sysconf(_SC_PAGESIZE);
    assert(data>=0 && page>0 && !ftruncate(data,page));
    assert(!syscall(SYS_fsconfig,context,FSCONFIG_SET_FLAG,"ro",NULL,0));
    expect_busy(context);
    void *mapping=mmap(NULL,(size_t)page,PROT_READ|PROT_WRITE,MAP_SHARED,data,0);
    assert(mapping!=MAP_FAILED && !close(data));
    /* No writable FD remains: the mapping alone is a writer. */
    expect_busy(context);
    assert(!munmap(mapping,(size_t)page));
    attach(tree,"root");
    assert(!mkdir("root/alias",0700) && !mount("root","root/alias",NULL,MS_BIND,NULL));
    data=open("root/unlinked",O_CREAT|O_RDWR,0600);
    assert(data>=0 && !unlink("root/unlinked"));
    expect_busy(context);
    assert(!close(data));
    int replaced=open("root/replaced",O_CREAT|O_RDWR,0600); assert(replaced>=0);
    create("root/replacement","new");
    assert(!rename("root/replacement","root/replaced"));
    struct stat st;
    assert(!fstat(replaced,&st) && !st.st_nlink);
    expect_busy(context);
    assert(!close(replaced));
    assert(!syscall(SYS_fsconfig,context,FSCONFIG_CMD_RECONFIGURE,NULL,NULL,0));
    write_denied("root/blocked"); write_denied("root/data");
    write_denied("root/alias/blocked"); write_denied("root/alias/data");
    assert(view_flags("root")&ST_RDONLY);
    assert(view_flags("root/alias")&ST_RDONLY);
    assert(retained_flags(tree)&ST_RDONLY);
    struct mount_row alias=mount_row("root/alias");
    assert(!strcmp(alias.super,"ro"));
    free(alias.line);
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) {
        assert(!unshare(CLONE_NEWNS));
        write_denied("root/alias/child-blocked");
        _exit(0);
    }
    wait_success(pid);
    change_attributes("root/alias",MOUNT_ATTR_RDONLY,0);
    reconfigure(context,"rw",0);
    assert(!(view_flags("root")&ST_RDONLY));
    write_file("root/data","writable");
    write_denied("root/alias/data");
    assert(!umount2("root/alias",MNT_DETACH) && !rmdir("root/alias"));
    assert(!umount2("root",MNT_DETACH) && !close(tree) && !close(context));
    puts("PASS fsconfig reconfigure: writers, unlinked files, mmap, aliases, namespace and per-mount policy");
}

static void picked_root(void) {
    assert(!mount("tmpfs","root","tmpfs",0,NULL) && !mkdir("root/subdir",0700));
    create("root/value","kept");
    char *path=realpath("root",NULL);
    assert(path && !symlink(path,"root/root-link"));
    free(path);
    assert(syscall(SYS_fspick,AT_FDCWD,"root",16)==-1 && errno==EINVAL);
    assert(syscall(SYS_fspick,AT_FDCWD,"root/subdir",0)==-1 && errno==EINVAL);
    assert(syscall(SYS_fspick,AT_FDCWD,"root/root-link",FSPICK_SYMLINK_NOFOLLOW)==-1 && errno==EINVAL);
    int picked=syscall(SYS_fspick,AT_FDCWD,"root/root-link",FSPICK_CLOEXEC);
    assert(picked>=0 && fcntl(picked,F_GETFD)==FD_CLOEXEC);
    assert(syscall(SYS_fsconfig,picked,FSCONFIG_CMD_CREATE,NULL,NULL,0)==-1 && errno==EBUSY);
    int root=open("root",O_PATH); assert(root>=0);
    assert(syscall(SYS_fspick,root,"",0)==-1 && errno==ENOENT);
    int retained=syscall(SYS_fspick,root,"",FSPICK_EMPTY_PATH|FSPICK_NO_AUTOMOUNT);
    assert(retained>=0 && fcntl(retained,F_GETFD)==0);
    reconfigure(picked,"ro",0);
    write_denied("root/value");
    assert(retained_flags(root)&ST_RDONLY);
    reconfigure(retained,"rw",0);
    write_file("root/value","new");
    assert(!umount2("root",MNT_DETACH));
    reconfigure(retained,"ro",0);
    assert(retained_flags(root)&ST_RDONLY);
    assert(!close(root) && !close(picked) && !close(retained));
    puts("PASS fspick: mount root, symlinks, EMPTY_PATH, context lifetime and superblock policy");
}

static void picked_proc(void) {
    const char *path="root/sys/kernel/domainname";
    assert(!mount("proc","root","proc",0,NULL));
    int picked=syscall(SYS_fspick,AT_FDCWD,"root",FSPICK_CLOEXEC); assert(picked>=0);
    char *previous=read_text(path);
    size_t size=strlen(previous);
    int control=open(path,O_WRONLY); assert(control>=0);
    reconfigure(picked,"ro",0);
    write_denied(path);
    assert(write(control,previous,size)==-1 && errno==EROFS);
    assert(view_flags("root")&ST_RDONLY);
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) {
        assert(!unshare(CLONE_NEWNS));
        write_denied(path);
        private_user_mounts();
        int restricted=syscall(SYS_fspick,AT_FDCWD,"root",FSPICK_CLOEXEC); assert(restricted>=0);
        reconfigure(restricted,"rw",EPERM);
        reconfigure(picked,"rw",EPERM);
        assert(!close(restricted));
        _exit(0);
    }
    wait_success(pid);
    reconfigure(picked,"rw",0);
    assert(write(control,previous,size)==(ssize_t)size);
    free(previous);
    assert(!close(control) && !close(picked) && !umount2("root",MNT_DETACH));
    puts("PASS fspick provider: live controls, readonly and namespace copies");
}

static void shared_context(void) {
    int received=transfer_fd(tmpfs_context("0751"),1);
    int tree=syscall(SYS_fsmount,received,0,MOUNT_ATTR_RDONLY);
    assert(tree>=0 && !close(received) && fcntl(tree,F_GETFD)==0);
    attach(tree,"root");
    assert(!close(tree));
    struct stat st;
    assert(!stat("root",&st) && (st.st_mode&0777)==0751);
    write_denied("root/readonly");
    assert(!umount2("root",MNT_DETACH));
    puts("PASS SCM_RIGHTS filesystem context and readonly policy");
    int context=tmpfs_context("0750");
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) {
        int inherited=syscall(SYS_fsmount,context,FSMOUNT_CLOEXEC,0); assert(inherited>=0);
        attach(inherited,"root");
        assert(!close(inherited));
        _exit(0);
    }
    wait_success(pid);
    assert(!close(context) && !stat("root",&st) && (st.st_mode&0777)==0750);
    assert(!umount2("root",MNT_DETACH));
    puts("PASS inherited fscontext and shared mount publication");
}

void test_mount_contexts(void) {
    context_state();
    superblock_writers();
    picked_root();
    picked_proc();
    shared_context();
}

void test_overlay_context(void) {
    int context=syscall(SYS_fsopen,"overlay",FSOPEN_CLOEXEC); assert(context>=0);
    const char *keys[]={"lowerdir","upperdir","workdir"};
    const char *paths[]={"root/lower","root/upper","root/work"};
    for (unsigned i=0;i<3;i++) {
        assert(!mkdir(paths[i],0700));
        char *path=realpath(paths[i],NULL);
        assert(path && !syscall(SYS_fsconfig,context,FSCONFIG_SET_STRING,keys[i],path,0));
        free(path);
    }
    create("root/lower/value","lower");
    assert(!mkdir("root/merged",0700));
    assert(!syscall(SYS_fsconfig,context,FSCONFIG_CMD_CREATE,NULL,NULL,0));
    int tree=syscall(SYS_fsmount,context,FSMOUNT_CLOEXEC,0);
    assert(tree>=0 && !close(context));
    attach(tree,"root/merged");
    assert(!close(tree));
    check_value("root/merged/value","lower");
    write_file("root/merged/value","upper");
    check_value("root/lower/value","lower");
    check_value("root/upper/value","upper");
    assert(!umount2("root/merged",MNT_DETACH));
    puts("PASS overlay through the common filesystem provider");
}
