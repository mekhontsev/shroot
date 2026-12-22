#define _GNU_SOURCE
#include "test_mount_api.h"
#include "test_fd_rights.h"
#include "../src/statx_abi.h"
#include <sys/wait.h>

void wait_success(pid_t pid) {
    int status;
    /* EVENT_WAIT: supervised fixture deadline bounds child completion. */
    assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && WEXITSTATUS(status)==0);
}

void private_user_mounts(void) {
    assert(!unshare(CLONE_NEWUSER|CLONE_NEWNS));
    write_file("/proc/self/uid_map","0 0 1\n");
    write_file("/proc/self/setgroups","deny\n");
    write_file("/proc/self/gid_map","0 0 1\n");
}

static void put(const char *path,const char *value,int mode) {
    int fd=open(path,O_WRONLY|O_CLOEXEC|mode,0600);
    assert(fd>=0);
    size_t size=strlen(value);
    assert(write(fd,value,size)==(ssize_t)size && !close(fd));
}

void create(const char *name,const char *value) {
    put(name,value,O_CREAT|O_EXCL);
}

void write_file(const char *path,const char *value) {
    put(path,value,O_TRUNC);
}

char *read_text(const char *path) {
    FILE *stream=fopen(path,"re");
    char *text=NULL;
    size_t capacity=0;
    assert(stream && getdelim(&text,&capacity,0,stream)>0 && feof(stream) && !ferror(stream));
    assert(!fclose(stream));
    return text;
}

void check_value(const char *path,const char *value) {
    char *text=read_text(path);
    assert(!strcmp(text,value));
    free(text);
}

void write_denied(const char *path) {
    assert(open(path,O_CREAT|O_TRUNC|O_WRONLY,0600)==-1 && errno==EROFS);
}

int transfer_fd(int fd,int close_sender) {
    int pair[2];
    assert(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair));
    md_test_send_fd(pair[0],fd,0);
    if (close_sender) assert(!close(fd));
    int received=md_test_receive_fd(pair[1],0);
    assert(!close(pair[0]) && !close(pair[1]));
    return received;
}

int tmpfs_context(const char *mode) {
    int config=syscall(SYS_fsopen,"tmpfs",FSOPEN_CLOEXEC);
    assert(config>=0);
    if (mode) assert(!syscall(SYS_fsconfig,config,FSCONFIG_SET_STRING,"mode",mode,0));
    assert(!syscall(SYS_fsconfig,config,FSCONFIG_CMD_CREATE,NULL,NULL,0));
    return config;
}

int detached_tmpfs(unsigned attributes) {
    int config=tmpfs_context("0700");
    int tree=syscall(SYS_fsmount,config,FSMOUNT_CLOEXEC,attributes);
    assert(tree>=0 && !close(config));
    return tree;
}

void attach(int tree,const char *target) {
    assert(!syscall(SYS_move_mount,tree,"",AT_FDCWD,target,MOVE_MOUNT_F_EMPTY_PATH));
}

void reconfigure(int context,const char *option,int error) {
    assert(!syscall(SYS_fsconfig,context,FSCONFIG_SET_FLAG,option,NULL,0));
    int result=syscall(SYS_fsconfig,context,FSCONFIG_CMD_RECONFIGURE,NULL,NULL,0);
    assert(error ? result==-1 && errno==error : result==0);
}

void change_attributes(const char *path,unsigned set,unsigned clear) {
    struct mount_attr attr={.attr_set=set,.attr_clr=clear};
    assert(!syscall(SYS_mount_setattr,AT_FDCWD,path,0,&attr,sizeof(attr)));
}

unsigned long view_flags(const char *path) {
    struct statvfs fs;
    assert(!statvfs(path,&fs));
    return fs.f_flag;
}

unsigned long retained_flags(int fd) {
    struct statvfs fs;
    assert(!fstatvfs(fd,&fs));
    return fs.f_flag;
}

uint64_t check_mount_root(int fd,const char *path,int expected) {
    struct md_statx st={0};
    assert(!syscall(SYS_statx,fd,path,*path ? 0 : AT_EMPTY_PATH,STATX_BASIC_STATS|STATX_MNT_ID,&st));
    assert(st.stx_mask&STATX_MNT_ID);
    assert(st.stx_attributes_mask&STATX_ATTR_MOUNT_ROOT);
    assert(!!(st.stx_attributes&STATX_ATTR_MOUNT_ROOT)==expected);
    return st.stx_mnt_id;
}

struct mount_row mount_row(const char *path) {
    char *target=realpath(path,NULL);
    FILE *stream=fopen("/proc/self/mountinfo","re");
    assert(target && stream);
    struct mount_row row={0};
    size_t capacity=0;
    while (getline(&row.line,&capacity,stream)>=0) {
        int at=0;
        sscanf(row.line,"%*u %*u %*s %*s %n",&at);
        assert(at>0);
        char *fields=row.line+at;
        if (strcmp(strsep(&fields," "),target)) continue;
        row.options=strsep(&fields," ");
        /* Optional fields have no fixed count before the separator. */
        while (fields && strcmp(strsep(&fields," "),"-")) {}
        assert(fields);
        row.type=strsep(&fields," ");
        row.source=strsep(&fields," ");
        row.super=strsep(&fields,"\n");
        assert(row.options && row.source && row.super && *row.super);
        break;
    }
    assert(row.type && !ferror(stream) && !fclose(stream));
    free(target);
    return row;
}

int has_option(const char *list,const char *option) {
    size_t len=strlen(option);
    while (*list) {
        size_t n=strcspn(list,",");
        if (n==len && !memcmp(list,option,len)) return 1;
        list+=n;
        if (*list) list++;
    }
    return 0;
}
