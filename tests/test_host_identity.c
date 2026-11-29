#define _GNU_SOURCE
#include "host_identity.h"
#include "fs_mounts.h"
#include "fs_storage.h"
#include "inode_internal.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void put(struct md_inode_store *s,const char *path,const char *text) {
    int fd=md_inode_open(s,-1,path,O_CREAT|O_WRONLY|O_TRUNC,0644);
    assert(fd>=0 && write(fd,text,strlen(text))==(ssize_t)strlen(text)); close(fd);
}
static void hosts(struct md_inode_store *s,const char *expected) {
    int fd=md_inode_open(s,-1,"/etc/hosts",O_RDONLY,0); assert(fd>=0);
    char text[256]; ssize_t n=read(fd,text,sizeof(text)-1); assert(n>=0); text[n]=0;
    assert(strstr(text,expected)); close(fd);
}
void test_host_identity(const char *base) {
    char path[4096],name[MD_HOSTNAME_SIZE],fallback[MD_HOSTNAME_SIZE];
    snprintf(path,sizeof(path),"%s/launch-hostname",base);
    struct md_inode_store *s=NULL; assert(!md_inode_store_open(path,1,&s));
    struct md_fs_storage_cache storage={0};
    struct md_filesystem fs={.store=s,.storage=&storage}; assert(!md_fs_mounts_open(&fs,NULL,0));
    assert(!md_guest_hostname_prepare(&fs,NULL,fallback) && md_hostname_valid(fallback));
    assert(!md_inode_mkdir(s,-1,"/etc",0755));
    put(s,"/etc/hostname","# guest configuration\n  guest-name\r\n");
    assert(!md_guest_hostname_prepare(&fs,NULL,name) && !strcmp(name,"guest-name"));
    hosts(s,"127.0.1.1 guest-name\n");
    put(s,"/etc/hosts","192.0.2.12 site-policy\n");
    put(s,"/etc/hostname","renamed\n");
    assert(!md_guest_hostname_prepare(&fs,"explicit",name) && !strcmp(name,"explicit"));
    assert(!md_guest_hostname_prepare(&fs,NULL,name) && !strcmp(name,"renamed"));
    hosts(s,"192.0.2.12 site-policy\n");
    assert(!md_inode_unlink(s,-1,"/etc/hosts",0));
    assert(!md_inode_symlink(s,"pending-hosts",-1,"/etc/hosts"));
    put(s,"/etc/hostname","bad name\n");
    assert(!md_guest_hostname_prepare(&fs,NULL,name) && !strcmp(name,fallback));
    struct stat st;
    assert(!md_inode_stat(s,-1,"/etc/hosts",AT_SYMLINK_NOFOLLOW,&st) && S_ISLNK(st.st_mode));
    md_fs_mounts_close(&fs); md_fs_storage_close(&storage); md_inode_store_close(s);
    puts("PASS launch hostname: guest configuration, explicit override, stable fallback and guest-owned hosts");
}
