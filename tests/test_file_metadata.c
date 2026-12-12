#define _GNU_SOURCE
#include "file_metadata.h"
#include "pinned_mount.h"
#include <assert.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static void pinned_mount(int fd,struct md_statx st) {
    char path[64],line[128];
    snprintf(path,sizeof(path),"/proc/self/fdinfo/%d",fd);
    FILE *info=fopen(path,"re"); assert(info);
    uint64_t expected=0,id=0;
    unsigned fields=0;
    while (fgets(line,sizeof(line),info))
        if (sscanf(line,"mnt_id: %" SCNu64,&expected)==1) ++fields;
    assert(!ferror(info) && !fclose(info) && fields==1 && expected);
    if (st.stx_mask&STATX_MNT_ID) assert(st.stx_mnt_id==expected);
    assert(!md_pinned_mount_id(fd,&st,&id) && id==expected);

    /* Exercise a 5.4 result even when running on a newer kernel. */
    st.stx_mask&=~STATX_MNT_ID;
    st.stx_mnt_id=UINT64_MAX;
    id=0;
    assert(!md_pinned_mount_id(fd,&st,&id) && id==expected);
    int closed=dup(fd); assert(closed>=0 && !close(closed));
    assert(md_pinned_mount_id(closed,&st,&id)<0);
    st.stx_mask|=STATX_MNT_ID;
    st.stx_mnt_id=0;
    assert(!md_pinned_mount_id(fd,&st,&id) && !id);
}

int main(void) {
    struct { uint64_t before; struct md_statx value; uint64_t after; } wire={
        .before=UINT64_C(0xabcdef0123456789),.after=UINT64_C(0x9876543210fedcba)};
    struct stat host;
    assert(!stat(".",&host));
    assert(!syscall(SYS_statx,AT_FDCWD,".",0,STATX_BASIC_STATS|STATX_MNT_ID,&wire.value));
    assert(wire.before==UINT64_C(0xabcdef0123456789) && wire.after==UINT64_C(0x9876543210fedcba));
    assert(wire.value.stx_ino==host.st_ino && wire.value.stx_mode==host.st_mode);
    assert(wire.value.stx_uid==host.st_uid && wire.value.stx_gid==host.st_gid);
    assert(wire.value.stx_dev_major==major(host.st_dev) && wire.value.stx_dev_minor==minor(host.st_dev));
    int dir=open(".",O_PATH|O_CLOEXEC|O_DIRECTORY); assert(dir>=0);
    pinned_mount(dir,wire.value);
    assert(!close(dir));
    int proc=open("/proc",O_PATH|O_CLOEXEC|O_DIRECTORY); assert(proc>=0);
    struct md_statx root;
    assert(!syscall(SYS_statx,proc,"",AT_EMPTY_PATH,STATX_MNT_ID,&root));
    pinned_mount(proc,root);
    assert(!close(proc));
    uint64_t id;
    assert(!md_fdinfo_mount_value("\t4294967297\n",&id) && id==UINT64_C(4294967297));
    const char *invalid[]={"\n","-1\n","17","17x\n","18446744073709551616\n"};
    for (unsigned i=0;i<sizeof(invalid)/sizeof(*invalid);++i)
        assert(md_fdinfo_mount_value(invalid[i],&id)==-EPROTO);
    const struct stat original={.st_dev=makedev(511,70001),.st_ino=UINT64_C(0x123456789abcdef),
        .st_nlink=37,.st_rdev=makedev(123,456789),.st_size=INT64_C(0x123456789),
        .st_blocks=INT64_C(0xabcdef),.st_mode=S_IFCHR|06751,.st_uid=12345,.st_gid=67890,
        .st_blksize=16384,.st_atim={-123,456},.st_mtim={INT64_C(0x123456789),999999999},
        .st_ctim={789,123456789}};
    struct md_fs_info info, roundtrip;
    struct stat restored;
    md_fs_stat_info(&original,&info);
    assert(!info.mount_id && !info.reserved);
    md_fs_info_stat(&info,&restored);
    md_fs_stat_info(&restored,&roundtrip);
    assert(!memcmp(&info,&roundtrip,sizeof(info)));
    struct md_statx native, logical;
    md_stat_statx(&original,&native);
    md_fs_info_statx(&info,&logical);
    assert(!memcmp(&native,&logical,sizeof(native)));
    assert(native.stx_mask==STATX_BASIC_STATS && !native.stx_mnt_id);
    assert(native.stx_dev_major==511 && native.stx_dev_minor==70001);
    assert(native.stx_rdev_major==123 && native.stx_rdev_minor==456789);
    assert(native.stx_blocks==(uint64_t)original.st_blocks);
    assert(native.stx_size==(uint64_t)original.st_size && native.stx_ino==original.st_ino);
    assert(native.stx_uid==original.st_uid && native.stx_gid==original.st_gid);
    assert(native.stx_nlink==original.st_nlink && native.stx_mode==original.st_mode);
    assert(original.st_blksize>=0 && native.stx_blksize==(uint64_t)original.st_blksize);
    assert(native.stx_atime.tv_sec==-123 && native.stx_atime.tv_nsec==456);
    assert(native.stx_mtime.tv_sec==original.st_mtim.tv_sec && native.stx_mtime.tv_nsec==999999999);
    assert(native.stx_ctime.tv_sec==789 && native.stx_ctime.tv_nsec==123456789);
    assert(!native.stx_btime.tv_sec && !native.stx_btime.tv_nsec && !native.stx_attributes_mask);
    info.mount_id=UINT64_C(0x123456789);
    md_fs_info_statx(&info,&logical);
    assert(logical.stx_mask==(STATX_BASIC_STATS|STATX_MNT_ID) && logical.stx_mnt_id==info.mount_id);
    puts("PASS file metadata: kernel ABI and native/namespace stat and statx share complete fields");
    return 0;
}
