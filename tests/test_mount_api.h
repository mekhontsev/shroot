#ifndef SHROOT_TEST_MOUNT_API_H
#define SHROOT_TEST_MOUNT_API_H

#include "../src/linux_abi.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/mount.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

int test_mount_root_guest(void);
void test_mount_providers(const char *native);
void test_mount_contexts(void);
void test_mount_trees(void);
void test_stock_mounts(void);
void test_overlay_context(void);

void wait_success(pid_t pid);
void private_user_mounts(void);
void create(const char *name,const char *value);
void write_file(const char *path,const char *value);
char *read_text(const char *path);
void check_value(const char *path,const char *value);
void write_denied(const char *path);
int transfer_fd(int fd,int close_sender);
int tmpfs_context(const char *mode);
int detached_tmpfs(unsigned attributes);
void attach(int tree,const char *target);
void reconfigure(int context,const char *option,int error);
void change_attributes(const char *path,unsigned set,unsigned clear);
unsigned long view_flags(const char *path);
unsigned long retained_flags(int fd);
uint64_t check_mount_root(int fd,const char *path,int expected);

struct mount_row {
    char *line;
    const char *options,*type,*source,*super;
};
struct mount_row mount_row(const char *path);
int has_option(const char *list,const char *option);
#endif
