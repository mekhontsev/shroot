#define _GNU_SOURCE
#include "host_identity.h"
#include "fs_mount_internal.h"
#include "inode_internal.h"
#include "file_open.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int configured(struct md_filesystem *fs,char name[MD_HOSTNAME_SIZE]) {
    struct md_view_location source;
    int r=md_view_walk(fs,MD_INODE_ROOT,NULL,"/etc/hostname",1,0,0,&source);
    if (r) return r==-ENOENT || r==-ENOTDIR || r==-ELOOP ? 0 : r;
    struct stat st;
    if (fstat(source.fd,&st)) r=-errno;
    else if (S_ISREG(st.st_mode) && st.st_size>0 && st.st_size<=4096) {
        struct md_open_completion completion;
        int fd=md_reopen_file(source.fd,O_RDONLY|O_CLOEXEC,&completion);
        if (fd<0) r=fd;
        else {
            char text[4097]; ssize_t n;
            do { n=pread(fd,text,sizeof(text)-1,0); } while (n<0 && errno==EINTR);
            if (n<0) r=-errno;
            else if (!memchr(text,0,n)) {
                text[n]=0;
                char *cursor=text,*line;
                while ((line=strsep(&cursor,"\n"))) {
                    line+=strspn(line," \t\r");
                    if (!*line || *line=='#') continue;
                    char *end=line+strlen(line);
                    while (end>line && strchr(" \t\r",end[-1])) --end;
                    *end=0;
                    if (md_hostname_valid(line)) strcpy(name,line);
                    break;
                }
            }
            close(fd);
        }
    }
    md_view_location_close(&source); return r;
}
/* Seed a missing file, not an existing resolver policy. A concurrent guest
 * or launch that publishes its own hosts file always wins. */
static int seed_hosts(struct md_filesystem *fs,const char *name) {
    struct md_view_location dst;
    int r=md_view_walk(fs,MD_INODE_ROOT,NULL,"/etc/hosts",0,1,0,&dst);
    if (r) return r==-ENOENT || r==-ENOTDIR ? 0 : r;
    if (dst.fd<0 && dst.parent>=0 && md_view_base(fs->mounts,dst.mount) && !md_view_readonly(dst.mount)) {
        char temp[sizeof(".shroot-hosts-")+32]=".shroot-hosts-",text[192];
        int n=snprintf(text,sizeof(text),"127.0.0.1 localhost\n::1 localhost ip6-localhost\n127.0.1.1 %s\n",name);
        r=mdi_random_id(temp+sizeof(".shroot-hosts-")-1);
        const struct md_identity *previous=fs->store->identity;
        struct md_identity root=md_identity_new(0,0);
        fs->store->identity=&root;
        int fd=r ? r : md_inode_create(fs->store,dst.parent,temp,0644);
        if (fd<0) r=fd;
        else {
            ssize_t written;
            do { written=pwrite(fd,text,(size_t)n,0); } while (written<0 && errno==EINTR);
            r=written==n ? 0 : written<0 ? -errno : -EIO;
            close(fd);
            if (!r) r=md_inode_rename(fs->store,dst.parent,temp,dst.parent,dst.name,RENAME_NOREPLACE);
            if (r) {
                int cleanup=md_inode_unlink(fs->store,dst.parent,temp,0);
                if (r==-EEXIST) r=cleanup;
            }
        }
        fs->store->identity=previous; md_identity_release(&root);
    }
    md_view_location_close(&dst); return r;
}
int md_guest_hostname_prepare(struct md_filesystem *fs,const char *override,char name[MD_HOSTNAME_SIZE]) {
    struct md_inode_lifetime *instance=md_inode_store_lifetime(fs->store);
    snprintf(name,MD_HOSTNAME_SIZE,"md-%llx-%llx",(unsigned long long)instance->device,(unsigned long long)instance->inode);
    int r=configured(fs,name);
    if (!r) r=seed_hosts(fs,name);
    if (!r && override) strcpy(name,override);
    return r;
}
