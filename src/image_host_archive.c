#define _GNU_SOURCE
#include "image_backup.h"
#include "image_io.h"
#include "image_publish.h"
#include "image_tar_reader.h"
#include <archive_entry.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

/* Both ends run in a dedicated offline image worker. Walk physical links
 * and unpack relative to a new private directory, never into a live home. */
static int failure(struct archive *ar) {
    return archive_errno(ar)>0 ? -archive_errno(ar) : -EIO;
}

static int transfer(struct archive *reader,struct archive *writer,
        const struct stat *staging,struct archive_entry_linkresolver *links) {
    uint64_t bytes=0,entries=0;
    char buffer[65536];
    for (;;) {
        struct archive_entry *e;
        int status=archive_read_next_header(reader,&e);
        if (status==ARCHIVE_EOF) return 0;
        if (status!=ARCHIVE_OK) return failure(reader);
        if (++entries>MD_IMAGE_MAX_ENTRIES) return -EFBIG;
        mode_t type=archive_entry_filetype(e);
        if (staging) {
            if (type==AE_IFDIR) {
                if (archive_entry_dev(e)==staging->st_dev && archive_entry_ino64(e)==(int64_t)staging->st_ino)
                    return -EINVAL;
                if (archive_read_disk_descend(reader)!=ARCHIVE_OK) return failure(reader);
            }
            if (type==AE_IFSOCK) continue;
            if (type!=AE_IFREG) archive_entry_set_size(e,0);
            if (type==AE_IFREG && archive_entry_nlink(e)>1) {
                struct archive_entry *unused=NULL;
                archive_entry_linkify(links,&e,&unused);
            }
            archive_entry_set_uid(e,0);
            archive_entry_set_gid(e,0);
        }
        if (type!=AE_IFREG && type!=AE_IFDIR && type!=AE_IFLNK && !archive_entry_hardlink(e))
            return -EINVAL;
        const char *path=archive_entry_pathname(e);
        if (!path || !*path) return -EINVAL;
        if (type==AE_IFDIR && (!strcmp(path,".") || !strcmp(path,"./"))) continue;
        uint64_t size=archive_entry_size(e);
        if (size>MD_IMAGE_MAX_BYTES-bytes) return -EFBIG;
        if (size && (type!=AE_IFREG || archive_entry_hardlink(e))) return -EINVAL;
        bytes+=size;
        /* No host ownership, set-ID bits, ACLs or capabilities are imported. */
        archive_entry_set_perm(e,archive_entry_perm(e)&0777);
        if (archive_write_header(writer,e)!=ARCHIVE_OK) return failure(writer);
        while (size) {
            ssize_t n=archive_read_data(reader,buffer,size>sizeof(buffer) ? sizeof(buffer) : (size_t)size);
            if (n<=0) return failure(reader);
            if (archive_write_data(writer,buffer,n)!=n) return failure(writer);
            size-=(size_t)n;
        }
        if (archive_write_finish_entry(writer)!=ARCHIVE_OK) return failure(writer);
    }
}

static int pack(int fd,const struct stat *staging) {
    struct archive *disk=archive_read_disk_new(), *tar=archive_write_new();
    struct archive_entry_linkresolver *links=archive_entry_linkresolver_new();
    int r=disk && tar && links ? 0 : -ENOMEM;
    if (!r) {
        archive_entry_linkresolver_set_strategy(links,ARCHIVE_FORMAT_TAR_PAX_INTERCHANGE);
        if (archive_read_disk_set_symlink_physical(disk)!=ARCHIVE_OK ||
                archive_read_disk_set_behavior(disk,ARCHIVE_READDISK_NO_XATTR|ARCHIVE_READDISK_NO_ACL|
                    ARCHIVE_READDISK_NO_FFLAGS|ARCHIVE_READDISK_NO_SPARSE)!=ARCHIVE_OK ||
                archive_read_disk_open(disk,".")!=ARCHIVE_OK) r=failure(disk);
    }
    if (!r && (archive_write_set_format_pax(tar)!=ARCHIVE_OK ||
            archive_write_set_options(tar,"hdrcharset=BINARY")!=ARCHIVE_OK ||
            archive_write_add_filter_zstd(tar)!=ARCHIVE_OK ||
            archive_write_open_fd(tar,fd)!=ARCHIVE_OK)) r=failure(tar);
    if (!r) r=transfer(disk,tar,staging,links);
    if (tar && archive_write_close(tar)!=ARCHIVE_OK && !r) r=failure(tar);
    if (links) archive_entry_linkresolver_free(links);
    archive_read_free(disk);
    archive_write_free(tar);
    return r;
}

static int unpack(int fd) {
    struct archive *tar=archive_read_new(), *disk=archive_write_disk_new();
    struct md_image_xz *xz=NULL;
    int r=tar && disk ? md_image_tar_open(tar,fd,0,&xz) : -ENOMEM;
    int flags=ARCHIVE_EXTRACT_TIME|ARCHIVE_EXTRACT_NO_OVERWRITE|ARCHIVE_EXTRACT_NO_AUTODIR|
        ARCHIVE_EXTRACT_SECURE_NODOTDOT|ARCHIVE_EXTRACT_SECURE_SYMLINKS|ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS;
    if (!r && archive_write_disk_set_options(disk,flags)!=ARCHIVE_OK) r=failure(disk);
    if (!r) r=transfer(tar,disk,NULL,NULL);
    if (disk && archive_write_close(disk)!=ARCHIVE_OK && !r) r=failure(disk);
    archive_write_free(disk);
    if (tar) {
        int end=md_image_tar_close(tar,xz,!r);
        if (!r) r=end;
    }
    return r;
}

int md_image_host_backup(const char *directory,const char *destination) {
    struct md_image_publish publication;
    int r=md_image_publish_begin(destination,&publication);
    if (r) return r;
    int root=open(directory,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if (root<0 || fchdir(root)) r=-errno;
    if (root>=0) close(root);
    if (!r) {
        int fd=openat(publication.stage,"store",O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);
        r=fd<0 ? -errno : md_image_finish_file(fd,pack(fd,&publication.identity));
    }
    if (!r) r=md_image_publish_data(&publication);
    md_image_publish_close(&publication);
    return r;
}

int md_image_host_restore(const char *archive,const char *destination) {
    struct md_image_publish publication;
    int r=md_image_publish_begin(destination,&publication);
    if (r) return r;
    int fd=open(archive,O_RDONLY|O_CLOEXEC|O_NONBLOCK);
    struct stat st;
    if (fd<0 || fstat(fd,&st)) r=-errno;
    else if (!S_ISREG(st.st_mode)) r=-EINVAL;
    else if (mkdirat(publication.stage,"store",0700) || chdir(publication.path)) r=-errno;
    else r=unpack(fd);
    if (fd>=0) close(fd);
    if (!r) r=md_image_publish_data(&publication);
    md_image_publish_close(&publication);
    return r;
}
