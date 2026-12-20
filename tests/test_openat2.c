#define _GNU_SOURCE
#include "file_calls.h"
#include "raw.h"
#include "test_guest_copy.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static long open_how(const struct md_fs *fs, void *how, size_t size) {
    unsigned long args[6] = {(unsigned long)AT_FDCWD, (unsigned long)"/fixture",
        (unsigned long)how, size};
    return md_file_call(fs, "/fixture", SYS_openat2, args);
}

static void relative_entries(const struct md_fs *fs) {
    /* Each lookup fits. Only the reconstructed absolute spelling is too long. */
    char name[NAME_MAX+1];
    memset(name,'x',NAME_MAX); name[NAME_MAX]=0;
    enum { depth=PATH_MAX/(NAME_MAX+1)-1 };
    int parents[depth+1];
    parents[0]=open(fs->root,O_DIRECTORY|O_RDONLY|O_CLOEXEC);
    assert(parents[0]>=0);
    for (unsigned i=0;i<depth;++i) {
        assert(!mkdirat(parents[i],name,0700));
        parents[i+1]=openat(parents[i],name,O_DIRECTORY|O_RDONLY|O_CLOEXEC);
        assert(parents[i+1]>=0);
    }
    int dir=parents[depth];
    struct open_how how={.flags=O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,.mode=0600};
    long fd=md_file_call(fs,"",SYS_openat2,(unsigned long[6]){dir,(uintptr_t)name,(uintptr_t)&how,sizeof(how)});
    assert(fd>=0);
    struct stat created,found;
    assert(!fstat(fd,&created) && !close(fd));
    /* A new directory under the same name must not receive the operation. */
    char moved[sizeof(name)]; memcpy(moved,name,sizeof(name)); moved[0]='y';
    assert(!renameat(parents[0],name,parents[0],moved));
    assert(!mkdirat(parents[0],name,0700));
    assert(!md_file_call(fs,"",SYS_newfstatat,(unsigned long[6]){dir,(uintptr_t)name,(uintptr_t)&found,AT_SYMLINK_NOFOLLOW}));
    assert(found.st_dev==created.st_dev && found.st_ino==created.st_ino);
    fd=md_file_call(fs,"",SYS_openat,(unsigned long[6]){dir,(uintptr_t)name,O_RDONLY|O_NOFOLLOW});
    assert(fd>=0 && !close(fd));
    assert(!md_file_call(fs,"",SYS_renameat,(unsigned long[6]){dir,(uintptr_t)name,parents[0],(uintptr_t)"short"}));
    assert(!fstatat(parents[0],"short",&found,0) && found.st_ino==created.st_ino);
    assert(!md_file_call(fs,"",SYS_renameat2,(unsigned long[6]){parents[0],(uintptr_t)"short",dir,(uintptr_t)name,0}));
    assert(!md_file_call(fs,"",SYS_unlinkat,(unsigned long[6]){dir,(uintptr_t)name}));
    assert(!md_file_call(fs,"",SYS_symlinkat,(unsigned long[6]){(uintptr_t)"/fixture",dir,(uintptr_t)name}));
    char target[16];
    assert(md_file_call(fs,"",SYS_readlinkat,(unsigned long[6]){dir,(uintptr_t)name,(uintptr_t)target,sizeof(target)})==8);
    assert(!memcmp(target,"/fixture",8));
    assert(md_file_call(fs,"",SYS_openat,(unsigned long[6]){dir,(uintptr_t)name,O_NOFOLLOW})==-ELOOP);
    assert(!md_file_call(fs,"",SYS_unlinkat,(unsigned long[6]){dir,(uintptr_t)name}));
    assert(!symlinkat("/fixture",dir,"link"));
    fd=md_file_call(fs,"",SYS_openat,(unsigned long[6]){dir,(uintptr_t)"link",O_RDONLY});
    assert(fd>=0 && !close(fd) && !unlinkat(dir,"link",0));
    int outside=open("/",O_DIRECTORY|O_RDONLY|O_CLOEXEC);
    assert(outside>=0);
    assert(md_file_call(fs,"",SYS_openat,(unsigned long[6]){outside,(uintptr_t)"fixture",O_NOFOLLOW})==-EXDEV);
    assert(!close(outside));
    assert(!unlinkat(parents[0],name,AT_REMOVEDIR));
    assert(!renameat(parents[0],moved,parents[0],name));
    for (int i=depth;i>0;--i) {
        assert(!close(parents[i]));
        assert(!unlinkat(parents[i-1],name,AT_REMOVEDIR));
    }
    assert(!close(parents[0]));
    puts("PASS direct dirfd: long entry, rename, nofollow, absolute guest link and outside descriptor");
}

int main(int argc, char **argv) {
    assert(argc == 2);
    md_test_guest_copy_init();
    struct md_fs fs = {0};
    assert(realpath(argv[1], fs.root));
    char path[PATH_MAX];
    assert(snprintf(path, sizeof(path), "%s/fixture", argv[1]) < (int)sizeof(path));
    int file = open(path, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
    assert(file >= 0); close(file);
    unsigned char *bytes = calloc(1, 16384);
    assert(bytes);
    struct open_how *how = (void *)bytes;
    how->flags = O_RDONLY | O_CLOEXEC;
    const size_t pages[] = {4096, 16384};
    for (unsigned p = 0; p < sizeof(pages) / sizeof(*pages); ++p) {
        // Argument-validation bounds only, not kernel page-size emulation.
        md_page_size = pages[p];
        long fd = open_how(&fs, bytes, md_page_size);
        assert(fd >= 0 && fcntl(fd, F_GETFD) == FD_CLOEXEC);
        close((int)fd);
        bytes[md_page_size - 1] = 1;
        assert(open_how(&fs, bytes, md_page_size) == -E2BIG);
        bytes[md_page_size - 1] = 0;
        assert(open_how(&fs, bytes, md_page_size + 1) == -E2BIG);
        assert(open_how(&fs, bytes, sizeof(*how) - 1) == -EINVAL);
        assert(open_how(&fs, (void *)1, sizeof(*how)) == -EFAULT);
        how->flags |= 1ULL << 63;
        assert(open_how(&fs, bytes, sizeof(*how)) == -EINVAL);
        how->flags &= ~(1ULL << 63);
    }
    free(bytes);
    relative_entries(&fs);
    assert(unlink(path) == 0);
    puts("PASS openat2 extensible arguments: zero tail, unknown bytes/flags, bad pointers and 4/16 KiB bounds");
    return 0;
}
