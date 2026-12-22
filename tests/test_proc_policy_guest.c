#define _GNU_SOURCE
#include "statx_abi.h"
#include "test_directory_entries.h"
#include <assert.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <linux/mount.h>
#include <linux/openat2.h>
#include <sched.h>
#include <stdbool.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#define COUNT(a) (sizeof(a)/sizeof((a)[0]))
#define FORMAT(buf,...) do { int n_=snprintf(buf,sizeof(buf),__VA_ARGS__); \
    assert(n_>0 && (size_t)n_<sizeof(buf)); } while (0)
#define SCOPE (RESOLVE_NO_XDEV|RESOLVE_NO_MAGICLINKS|RESOLVE_BENEATH)
#define PIN (O_PATH|O_NOFOLLOW|O_CLOEXEC)
#define LEAF (O_RDONLY|O_NOFOLLOW|O_NOCTTY|O_CLOEXEC)

static int opened(int root,const char *name,int flags) {
    int fd=openat(root,name,flags|O_CLOEXEC);
    if (fd<0) perror(name);
    assert(fd>=0);
    return fd;
}

static struct stat metadata(int fd) {
    struct stat st;
    assert(!fstat(fd,&st));
    return st;
}

static struct stat named(int root,const char *name,int flags) {
    struct stat st;
    assert(!fstatat(root,name,&st,flags));
    return st;
}

static void link_text(int root,const char *name,char *text,size_t capacity) {
    ssize_t n=readlinkat(root,name,text,capacity);
    assert(n>0 && (size_t)n<capacity);
    text[n]=0;
}

static void expect_link(int root,const char *name,const char *expected) {
    char text[PATH_MAX];
    link_text(root,name,text,sizeof(text));
    if (strcmp(text,expected)) fprintf(stderr,"link %s: %s != %s\n",name,text,expected);
    assert(!strcmp(text,expected));
}

static DIR *directory(int root,const char *path) {
    DIR *dir=fdopendir(opened(root,path,O_RDONLY|O_DIRECTORY));
    assert(dir);
    return dir;
}

static bool listed(int root,const char *name) {
    DIR *dir=directory(root,".");
    unsigned matches=0;
    for (struct dirent *entry;(entry=md_test_directory_next(dir));)
        if (!strcmp(entry->d_name,name)) ++matches;
    assert(!closedir(dir) && matches<=1);
    return matches!=0;
}

static size_t read_text(int root,const char *name,char *buf,size_t capacity) {
    int fd=opened(root,name,O_RDONLY);
    size_t bytes=0;
    for (;;) {
        ssize_t n=read(fd,buf+bytes,capacity-bytes);
        assert(n>=0);
        if (!n) break;
        bytes+=n;
        assert(bytes<capacity);
    }
    assert(!close(fd) && !memchr(buf,0,bytes));
    buf[bytes]=0;
    return bytes;
}

static void write_text(int root,const char *path,const char *text,int error) {
    int fd=openat(root,path,O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC,0666);
    assert(fd>=0);
    ssize_t n=write(fd,text,strlen(text));
    assert(error ? n==-1 && errno==error : n==(ssize_t)strlen(text));
    assert(!close(fd));
}

static void kernel_arguments(int root,bool present) {
    if (!present) {
        struct stat st;
        assert(fstatat(root,"cmdline",&st,0)==-1 && errno==ENOENT);
        return;
    }
    int fd=opened(root,"cmdline",O_RDONLY);
    struct stat st=metadata(fd);
    assert(st.st_mode==(S_IFREG|0444));
    char buf[4096];
    assert(read(fd,buf,sizeof(buf))==1 && buf[0]=='\n' && !read(fd,buf,1));
    assert(pread(fd,buf,sizeof(buf),0)==1 && buf[0]=='\n');
    assert(!lseek(fd,0,SEEK_SET) && read(fd,buf,sizeof(buf))==1 && buf[0]=='\n');
    int pin=opened(root,"cmdline",PIN);
    assert(metadata(pin).st_ino==st.st_ino && named(root,"cmdline",0).st_ino==st.st_ino);
    DIR *dir=directory(root,".");
    unsigned cmdline=0,devices=0;
    for (struct dirent *e;(e=md_test_directory_next(dir));) {
        if (!strcmp(e->d_name,"cmdline")) { assert(e->d_ino==st.st_ino); ++cmdline; }
        if (!strcmp(e->d_name,"devices")) { assert(e->d_ino==named(root,"devices",0).st_ino); ++devices; }
    }
    assert(cmdline==1 && devices==1 && !closedir(dir));
    assert(openat(root,"cmdline/invalid",O_RDONLY)==-1 && errno==ENOTDIR);
    assert(openat(root,"cmdline",O_WRONLY|O_TRUNC)==-1 && errno==EACCES);
    assert(!close(pin) && !close(fd));
}

int test_proc_pressure_probe(void) {
    const char *names[]={"/proc/pressure/cpu","/proc/pressure/memory","/proc/pressure/io"};
    for (size_t i=0;i<COUNT(names);++i) {
        int fd=open(names[i],O_RDONLY|O_CLOEXEC);
        char data[4096];
        ssize_t size=fd<0 ? -1 : read(fd,data,sizeof(data));
        int error=errno;
        if (fd>=0) assert(!close(fd));
        if (size<0) {
            assert(error==ENOENT || error==EACCES || error==EPERM || error==EOPNOTSUPP || error==ENOSYS);
            fprintf(stderr,"%s: %s\n",names[i],strerror(error));
            return 77;
        }
        assert(size>0 && memmem(data,size,"some avg10=",11));
    }
    return 0;
}

static void pressure(int root,bool present) {
    const char *names[]={"pressure","./pressure","pressure/cpu","pressure/memory","pressure/io"};
    assert(listed(root,"pressure")==present);
    for (size_t i=0;i<COUNT(names);++i) {
        for (int pin=1;pin>=0;--pin) {
            int fd=openat(root,names[i],pin ? PIN : O_RDONLY);
            if (!present) { assert(fd==-1 && errno==ENOENT); continue; }
            assert(fd>=0);
            if (!pin && i>=2) {
                char buf[4096];
                ssize_t n=read(fd,buf,sizeof(buf));
                assert(n>0 && memmem(buf,n,"some avg10=",11));
            }
            assert(!close(fd));
        }
        struct stat st;
        int r=fstatat(root,names[i],&st,AT_SYMLINK_NOFOLLOW);
        assert(present ? !r : r==-1 && errno==ENOENT);
    }
}

static void pinned_links(int root) {
    const char *names[]={"self","thread-self","mounts","net","device-tree"};
    for (size_t i=0;i<COUNT(names);++i) {
        struct stat st;
        if (fstatat(root,names[i],&st,AT_SYMLINK_NOFOLLOW)) {
            assert(errno==ENOENT && !strcmp(names[i],"device-tree"));
            continue;
        }
        assert(S_ISLNK(st.st_mode) && !syscall(SYS_faccessat2,root,names[i],F_OK,AT_SYMLINK_NOFOLLOW));
        int pin=opened(root,names[i],PIN);
        struct stat held=metadata(pin);
        assert(held.st_mode==st.st_mode && held.st_ino==st.st_ino);
        char target[PATH_MAX];
        link_text(root,names[i],target,sizeof(target));
        expect_link(pin,"",target);
        assert(!close(pin));
    }
    int target=opened(AT_FDCWD,"os-release",O_RDONLY);
    int dir=opened(root,"self/fd",O_PATH|O_DIRECTORY);
    char path[PATH_MAX],number[32];
    assert(getcwd(path,sizeof(path)));
    assert(strlen(path)+sizeof("/release")<=sizeof(path));
    strcat(path,"/release");
    FORMAT(number,"%d",target);
    expect_link(dir,number,path);
    int pin=opened(dir,number,PIN);
    assert(S_ISLNK(metadata(pin).st_mode));
    expect_link(pin,"",path);
    int alias=dup(pin); assert(alias>=0);
    expect_link(alias,"",path);
    assert(!close(alias) && !close(pin) && !close(dir) && !close(target));
}

static int scoped(int root,const char *path,unsigned flags,unsigned resolve,int error) {
    struct open_how how={.flags=flags,.resolve=resolve};
    int fd=syscall(SYS_openat2,root,path,&how,sizeof(how));
    if (error ? fd!=-1 || errno!=error : fd<0) {
        fprintf(stderr,"openat2 %s: resolve=%x fd=%d errno=%d expected=%d\n",path,resolve,fd,errno,error);
        abort();
    }
    return fd;
}

static void escapes(int root,unsigned flags) {
    scoped(root,"thread-self/fd/0",flags,SCOPE,ELOOP);
    scoped(root,"thread-self/root/",flags,SCOPE,ELOOP);
    scoped(root,"../",flags,SCOPE,EXDEV);
    scoped(root,"thread-self/fd/",flags,SCOPE|RESOLVE_NO_SYMLINKS,ELOOP);
}

static void scoped_directories(int root) {
    const unsigned flags[]={O_PATH|O_DIRECTORY|O_CLOEXEC,PIN};
    const unsigned resolve[]={SCOPE,RESOLVE_IN_ROOT|RESOLVE_NO_MAGICLINKS|RESOLVE_NO_XDEV};
    const char *names[]={"thread-self/fd/","self/fd/","thread-self/fdinfo/","self/ns/"};
    for (size_t i=0;i<COUNT(flags);++i)
        for (size_t j=0;j<COUNT(resolve);++j)
            for (size_t k=0;k<COUNT(names);++k)
                assert(!close(scoped(root,names[k],flags[i],resolve[j],0)));
    escapes(root,O_PATH|O_CLOEXEC);
}

static uint64_t mount_id(int fd,const char *name) {
    struct md_statx st={0};
    assert(!syscall(SYS_statx,fd,name,*name ? AT_SYMLINK_NOFOLLOW : AT_EMPTY_PATH,
                    STATX_BASIC_STATS|STATX_MNT_ID,&st));
    assert(st.stx_mask&STATX_MNT_ID);
    return st.stx_mnt_id;
}

static uint64_t fdinfo_mount(int root,const char *prefix,int fd) {
    char path[96],data[4097];
    FORMAT(path,"%s/fdinfo/%d",prefix,fd);
    int info=scoped(root,path,LEAF,SCOPE,0);
    ssize_t n=read(info,data,sizeof(data)-1);
    assert(n>0 && !close(info));
    data[n]=0;
    char *line=strstr(data,"mnt_id:");
    unsigned long long id;
    assert(line && (line==data || line[-1]=='\n') && sscanf(line,"mnt_id: %llu",&id)==1);
    return id;
}

static void namespace_links(int root,uint64_t id) {
    const char *names[]={"user","mnt","uts","ipc","pid","pid_for_children","net","cgroup"};
    const char *pending[COUNT(names)+3]={".",".."};
    memcpy(pending+2,names,sizeof(names));
    DIR *dir=directory(root,"self/ns");
    assert(md_test_directory_exact(dir,pending) && !closedir(dir));
    for (size_t i=0;i<COUNT(names);++i) {
        char path[80],label[128],prefix[64];
        FORMAT(path,"self/ns/%s",names[i]);
        assert(S_ISLNK(named(root,path,AT_SYMLINK_NOFOLLOW).st_mode) && mount_id(root,path)==id);
        link_text(root,path,label,sizeof(label));
        FORMAT(prefix,"%s:[",!strcmp(names[i],"pid_for_children") ? "pid" : names[i]);
        assert(!strncmp(label,prefix,strlen(prefix)));
        int pin=scoped(root,path,PIN,SCOPE,0);
        assert(S_ISLNK(metadata(pin).st_mode));
        FORMAT(path,"/proc/self/fd/%d",pin);
        expect_link(AT_FDCWD,path,label);
        assert(!close(pin));
    }
}

static void task_files(int root,uint64_t id) {
    const char *names[]={"setgroups","uid_map","gid_map","status","stat","limits","cgroup"};
    for (size_t i=0;i<COUNT(names);++i) {
        char path[96],expected[96];
        FORMAT(path,"self/%s",names[i]);
        int fd=scoped(root,path,LEAF,SCOPE,0);
        assert(fdinfo_mount(root,"./thread-self",fd)==id && mount_id(fd,"")==id);
        FORMAT(path,"/proc/self/fd/%d",fd);
        FORMAT(expected,"/%d/%s",getpid(),names[i]);
        expect_link(AT_FDCWD,path,expected);
        int alias=dup(fd);
        assert(alias>=0 && mount_id(alias,"")==id && metadata(alias).st_ino==metadata(fd).st_ino);
        FORMAT(path,"/proc/self/fd/%d",alias);
        expect_link(AT_FDCWD,path,expected);
        assert(named(AT_FDCWD,path,0).st_ino==metadata(fd).st_ino);
        assert(fchdir(alias)==-1 && errno==ENOTDIR);
        assert(!close(alias) && !close(fd));
    }
    assert(fdinfo_mount(root,"./thread-self",root)==id && fdinfo_mount(root,"self",root)==id);
}

/* Metadata queries on the magic link itself must not require following it. */
static void protected_directory(int root,int dir,uint64_t id) {
    char name[32],path[64];
    FORMAT(name,"%d",root);
    int dump=prctl(PR_GET_DUMPABLE,0,0,0,0);
    assert(dump>=0);
    for (int protected=0;protected<=1;++protected) {
        if (protected) assert(!prctl(PR_SET_DUMPABLE,0,0,0,0));
        assert(mount_id(dir,name)==id && S_ISLNK(named(dir,name,AT_SYMLINK_NOFOLLOW).st_mode));
        int pin=opened(dir,name,PIN);
        assert(mount_id(pin,"")==id && !close(pin));
        pin=scoped(dir,name,PIN,SCOPE,0);
        assert(mount_id(pin,"")==id && !close(pin));
        FORMAT(path,"/proc/self/fd/%d",dir);
        DIR *reopened=directory(AT_FDCWD,path);
        assert(mount_id(dirfd(reopened),"")==id);
        bool seen=false;
        for (struct dirent *e;(e=md_test_directory_next(reopened));)
            if (!strcmp(e->d_name,name)) seen=true;
        assert(seen && !closedir(reopened));
        assert(prctl(PR_GET_DUMPABLE,0,0,0,0)==(protected ? 0 : dump));
    }
    assert(!prctl(PR_SET_DUMPABLE,dump,0,0,0));
}

static int create_proc(int ctx) {
    assert(!syscall(SYS_fsconfig,ctx,FSCONFIG_CMD_CREATE,NULL,NULL,0));
    int tree=syscall(SYS_fsmount,ctx,FSMOUNT_CLOEXEC,0);
    assert(tree>=0 && !close(ctx));
    return tree;
}

static void detached_proc(bool psi) {
    for (int recursive=0;recursive<=1;++recursive) {
        int clone=syscall(SYS_open_tree,AT_FDCWD,"/proc",OPEN_TREE_CLONE|O_CLOEXEC|(recursive ? AT_RECURSIVE : 0));
        assert(clone>=0);
        scoped_directories(clone);
        assert(!close(clone));
    }
    int ctx=syscall(SYS_fsopen,"proc",FSOPEN_CLOEXEC);
    assert(ctx>=0);
    int root=create_proc(ctx);
    scoped_directories(root);
    kernel_arguments(root,true);
    pressure(root,psi);
    pinned_links(root);
    char path[96];
    FORMAT(path,"/proc/self/fd/%d",root);
    expect_link(AT_FDCWD,path,"/");
    uint64_t id=mount_id(root,"");
    namespace_links(root,id);
    task_files(root,id);
    unsigned flags=O_PATH|O_DIRECTORY|O_CLOEXEC;
    const char *names[]={"thread-self/fd/","self/fd","thread-self/fdinfo/","self/ns/"};
    for (size_t i=0;i<COUNT(names);++i) {
        int dir=scoped(root,names[i],flags,SCOPE,0);
        assert(mount_id(dir,"")==id);
        if (i<2) {
            /* The leader also has a distinct /task/<tid> directory. */
            char expected[96],number[32];
            if (!i) FORMAT(expected,"/%d/task/%ld/fd",getpid(),syscall(SYS_gettid));
            else FORMAT(expected,"/%d/fd",getpid());
            FORMAT(path,"/proc/self/fd/%d",dir);
            expect_link(AT_FDCWD,path,expected);
            FORMAT(number,"%d",dir);
            int pin=opened(dir,number,PIN);
            expect_link(pin,"",expected);
            assert(!close(pin));
            protected_directory(root,dir,id);
        }
        assert(!close(dir));
    }
    escapes(root,flags);
    scoped(root,"thread-self/cwd/",flags,SCOPE,ELOOP);
    scoped(root,"thread-self/ns/mnt",flags,SCOPE,ELOOP);
    assert(!close(root));
    puts("PASS detached proc: scoped directories, mount identity and magic links");
    fflush(stdout);
}

static void devices(const char *path) {
    int root=opened(AT_FDCWD,path,O_PATH|O_DIRECTORY);
    char text[4097],copy[4097];
    assert(!read_text(root,"diskstats",text,sizeof(text)));
    assert(openat(root,"diskstats",O_WRONLY)==-1 && errno==EACCES);
    assert(openat(root,"diskstats/invalid",O_RDONLY)==-1 && errno==ENOTDIR);
    read_text(root,"swaps",text,sizeof(text));
    int end=0;
    sscanf(text,"Filename Type Size Used Priority%n",&end);
    assert(end>0 && (!strcmp(text+end,"\n") || !text[end]));
    assert(openat(root,"swaps",O_WRONLY)==-1 && errno==EACCES);
    const char *policy="sys/kernel/panic";
    read_text(root,policy,text,sizeof(text));
    assert(!strcmp(text,"10\n"));
    if (!geteuid()) {
        write_text(root,policy,"11\n",0);
        read_text(AT_FDCWD,"/proc/sys/kernel/panic",text,sizeof(text));
        assert(!strcmp(text,"11\n"));
        write_text(root,policy,"10\n",0);
        write_text(root,policy,"-1",EINVAL);
        write_text(root,"sys/vm/overcommit_memory","2",EOPNOTSUPP);
    } else assert(openat(root,policy,O_WRONLY)==-1 && errno==EACCES);

    ssize_t size=read_text(root,"devices",text,sizeof(text));
    assert(!strncmp(text,"Character devices:\n",19) && strstr(text,"\nBlock devices:\n"));
    int pts=-1,mem=-1;
    for (const char *p=text;*p;) {
        char driver[64]; int major_number;
        if (sscanf(p,"%d %63s",&major_number,driver)==2) {
            if (!strcmp(driver,"pts")) pts=major_number;
            if (!strcmp(driver,"mem")) mem=major_number;
        }
        p=strchr(p,'\n');
        if (!p) break;
        ++p;
    }
    assert(pts==136 && mem==1);
    assert(openat(root,"devices",O_RDWR)==-1 && errno==EACCES);
    assert(openat(root,"devices/invalid",O_RDONLY)==-1 && errno==ENOTDIR);
    int fd=opened(root,"devices",O_RDONLY),alias=dup(fd);
    assert(alias>=0 && read(fd,copy,9)==9 && read(alias,copy+9,sizeof(copy)-9)==size-9);
    assert(!memcmp(copy,text,size) && pread(fd,copy,sizeof(copy),0)==size);
    assert(!memcmp(copy,text,size) && !read(fd,copy,1) && !lseek(alias,0,SEEK_SET));
    assert(read(fd,copy,sizeof(copy))==size && !memcmp(copy,text,size));
    struct stat st=metadata(fd),entry=named(root,"devices",0);
    assert(st.st_mode==(S_IFREG|0444) && st.st_dev==entry.st_dev && st.st_ino==entry.st_ino);
    int pin=opened(root,"devices",O_PATH);
    assert(metadata(pin).st_ino==st.st_ino && !close(pin));
    assert(!close(alias) && !close(fd) && !close(root));
}

static const char *const task_paths[]={"","/stat","/status","/uid_map","/cgroup"};

static void noatime(bool protected) {
    for (size_t i=0;i<COUNT(task_paths);++i) {
        char path[80];
        FORMAT(path,"/proc/self%s",task_paths[i]);
        int fd=open(path,O_RDONLY|O_NOATIME);
        if (protected && i) {
            assert(fd==-1 && errno==EPERM);
            assert(named(AT_FDCWD,path,0).st_uid==0);
            continue;
        }
        assert(fd>=0);
        int flags=fcntl(fd,F_GETFL);
        assert(flags>=0 && (flags&O_NOATIME));
        FORMAT(path,"/proc/self/fd/%d",fd);
        assert(!close(opened(AT_FDCWD,path,O_RDONLY|O_NOATIME)));
        assert(!fcntl(fd,F_SETFL,0));
        flags=fcntl(fd,F_GETFL);
        assert(flags>=0 && !(flags&O_NOATIME));
        assert(!fcntl(fd,F_SETFL,O_NOATIME));
        flags=fcntl(fd,F_GETFL);
        assert(flags>=0 && (flags&O_NOATIME));
        char data[4096];
        if (!i && protected) assert(openat(fd,"stat",O_RDONLY|O_NOATIME)==-1 && errno==EPERM);
        else if (!i) {
            int relative=opened(fd,"stat",O_RDONLY|O_NOATIME);
            assert(read(relative,data,sizeof(data))>0 && !close(relative));
        } else assert(read(fd,data,sizeof(data))>0);
        assert(!close(fd));
    }
}

static void covers(void) {
    const char *files[]={"sys/kernel/random/boot_id","sys/kernel/hostname","cmdline"};
    const char replacement[]="private-proc-cover\n";
    write_text(AT_FDCWD,"replacement",replacement,0);
    for (size_t i=0;i<COUNT(files);++i) {
        char target[96],other[96],prior[4096],sibling[4096],text[4096];
        FORMAT(target,"off/%s",files[i]);
        FORMAT(other,"two/%s",files[i]);
        read_text(AT_FDCWD,target,prior,sizeof(prior));
        read_text(AT_FDCWD,other,sibling,sizeof(sibling));
        for (int modern=0;modern<=1;++modern) {
            if (modern) {
                int tree=syscall(SYS_open_tree,AT_FDCWD,"replacement",OPEN_TREE_CLONE|O_CLOEXEC);
                assert(tree>=0 && !syscall(SYS_move_mount,tree,"",AT_FDCWD,target,MOVE_MOUNT_F_EMPTY_PATH));
                assert(!close(tree));
            } else assert(!mount("replacement",target,NULL,MS_BIND,NULL));
            read_text(AT_FDCWD,target,text,sizeof(text));
            assert(!strcmp(text,replacement));
            read_text(AT_FDCWD,other,text,sizeof(text));
            assert(!strcmp(text,sibling));
            assert(named(AT_FDCWD,target,0).st_ino==named(AT_FDCWD,"replacement",0).st_ino);
            assert(!umount2(target,MNT_DETACH));
            read_text(AT_FDCWD,target,text,sizeof(text));
            assert(!strcmp(text,prior));
        }
    }
    assert(!unlink("replacement"));
}

static void masked_covers(void) {
    const char *fifo="fifo-dir/log-fifo";
    assert(!mkdir("fifo-dir",0700) && !mount("tmpfs","fifo-dir","tmpfs",0,"mode=0700"));
    assert(!mkfifo(fifo,0666));
    assert(!mount("fifo-dir","fifo-dir",NULL,MS_BIND,NULL));
    assert(!mount("none","fifo-dir",NULL,MS_BIND|MS_REMOUNT|MS_RDONLY,NULL));
    const char *names[]={"kmsg","sysrq-trigger","kcore","keys","kallsyms"};
    int root=opened(AT_FDCWD,"off",O_PATH|O_DIRECTORY);
    int other=opened(AT_FDCWD,"two",O_PATH|O_DIRECTORY);
    for (size_t i=0;i<COUNT(names);++i) {
        const char *name=names[i];
        char path[96],link[64];
        FORMAT(path,"off/%s",name);
        struct stat st=named(root,name,0);
        assert(st.st_mode==S_IFREG && listed(root,name));
        assert(open(path,O_RDONLY)==-1 && errno==EACCES);
        assert(chmod(path,0600)==-1 && errno==EROFS);
        assert(access(path,R_OK)==-1 && access(path,W_OK)==-1);
        int pin=opened(root,name,PIN);
        int tree=syscall(SYS_open_tree,AT_FDCWD,fifo,OPEN_TREE_CLONE|O_CLOEXEC);
        assert(tree>=0);
        FORMAT(link,"/proc/self/fd/%d",pin);
        assert(open(link,O_RDONLY)==-1 && errno==EACCES);
        assert(!syscall(SYS_move_mount,tree,"",pin,"",MOVE_MOUNT_F_EMPTY_PATH|MOVE_MOUNT_T_EMPTY_PATH));
        assert(S_ISFIFO(named(root,name,0).st_mode) && listed(root,name));
        assert(openat(other,name,O_RDONLY)==-1 && errno==EACCES);
        assert(S_ISREG(metadata(pin).st_mode));
        int fd=opened(root,name,O_RDWR|O_NONBLOCK);
        char data[9];
        assert(!access(path,W_OK) && write(fd,"guest-log",9)==9);
        assert(read(fd,data,sizeof(data))==9 && !memcmp(data,"guest-log",9));
        assert(!close(fd) && !close(tree) && !close(pin) && !umount2(path,MNT_DETACH));
        assert(named(root,name,0).st_ino==st.st_ino);
        assert(open(path,O_RDONLY)==-1 && errno==EACCES);
    }
    assert(named(root,"asound",0).st_mode==S_IFDIR);
    assert(openat(root,"asound",O_RDONLY|O_DIRECTORY)==-1 && errno==EACCES);
    assert(openat(root,"asound/cards",O_RDONLY)==-1 && errno==EACCES);
    assert(mount(fifo,"subset/kmsg",NULL,MS_BIND,NULL)==-1 && errno==ENOENT);
    assert(!close(other) && !close(root));
    assert(!umount2("fifo-dir",MNT_DETACH) && !umount2("fifo-dir",MNT_DETACH) && !rmdir("fifo-dir"));
}

static void configured_mount(void) {
    const char *invalid[]={"hidepid=3","hidepid=-1","gid=-1","gid=4294967295","subset=bad","unknown=1"};
    assert(!mkdir("api",0755));
    for (size_t i=0;i<COUNT(invalid);++i)
        assert(mount("none","api","proc",0,invalid[i])==-1 && errno==EINVAL);
    int ctx=syscall(SYS_fsopen,"proc",FSOPEN_CLOEXEC);
    assert(ctx>=0);
    const char *keys[]={"adefinitelynotexistingmountoption","ro","hidepid","source"};
    for (size_t i=0;i<COUNT(keys);++i)
        assert(syscall(SYS_fsconfig,ctx,FSCONFIG_SET_FD,keys[i],NULL,ctx)==-1 && errno==EINVAL);
    assert(syscall(SYS_fsconfig,ctx,FSCONFIG_SET_FD,"unknown",NULL,-1)==-1 && errno==EBADF);
    int missing=dup(ctx);
    assert(missing>=0 && !close(missing));
    assert(syscall(SYS_fsconfig,ctx,FSCONFIG_SET_FD,"unknown",NULL,missing)==-1 && errno==EBADF);
    assert(syscall(SYS_fsconfig,ctx,FSCONFIG_SET_FD,"unknown","invalid",ctx)==-1 && errno==EINVAL);
    assert(!syscall(SYS_fsconfig,ctx,FSCONFIG_SET_STRING,"hidepid","2",0));
    assert(!syscall(SYS_fsconfig,ctx,FSCONFIG_SET_STRING,"subset","pid",0));
    int tree=create_proc(ctx);
    assert(!syscall(SYS_move_mount,tree,"",AT_FDCWD,"api",MOVE_MOUNT_F_EMPTY_PATH) && !close(tree));
}

enum visibility { VISIBLE, DENIED, HIDDEN };
static const struct {
    const char *path,*options;
    enum visibility visibility;
} mounts[]={
    {"off","hidepid=off",VISIBLE},{"one","hidepid=1",DENIED},
    {"two","hidepid=invisible",HIDDEN},{"four","hidepid=ptraceable",HIDDEN},
    {"group","hidepid=2,gid=1000",VISIBLE},{"strict","hidepid=4,gid=1000",HIDDEN},
    {"subset","subset=pid",VISIBLE},{"api",NULL,HIDDEN}
};

static void check_mounts(bool psi) {
    for (size_t i=0;i<COUNT(mounts);++i) {
        const char *name=mounts[i].path;
        if (!mounts[i].options) configured_mount();
        else {
            assert(!mkdir(name,0755));
            assert(!mount("none",name,"proc",0,mounts[i].options));
        }
        bool full=strcmp(name,"subset") && strcmp(name,"api");
        int root=opened(AT_FDCWD,name,O_PATH|O_DIRECTORY);
        kernel_arguments(root,full);
        pressure(root,full && psi);
        if (!full) assert(openat(root,"devices",O_RDONLY)==-1 && errno==ENOENT);
        else devices(name);
        assert(!close(root));
    }
    covers();
    masked_covers();
}

static void subset(void) {
    assert(mount(NULL,"two",NULL,MS_REMOUNT,"hidepid=off")==-1 && errno==EOPNOTSUPP);
    DIR *dir=directory(AT_FDCWD,"subset");
    for (struct dirent *e;(e=md_test_directory_next(dir));) {
        const char *name=e->d_name;
        assert(!strcmp(name,".") || !strcmp(name,"..") || !strcmp(name,"self") ||
               !strcmp(name,"thread-self") || (*name && strspn(name,"0123456789")==strlen(name)));
    }
    const char *names[]={"sys","meminfo","uptime","net","cgroups"};
    struct stat st;
    for (size_t i=0;i<COUNT(names);++i)
        assert(fstatat(dirfd(dir),names[i],&st,0)==-1 && errno==ENOENT);
    char text[65536];
    assert(read_text(dirfd(dir),"self/status",text,sizeof(text)) && !closedir(dir));
    read_text(AT_FDCWD,"/proc/self/mountinfo",text,sizeof(text));
    assert(strstr(text,"hidepid=2") && strstr(text,"subset=pid") && strstr(text,"gid=1000"));
}

static pid_t child(void) {
    pid_t pid=fork();
    assert(pid>=0);
    return pid;
}

static void reap(pid_t pid) {
    int status;
    assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && !WEXITSTATUS(status));
}

static void user(void) {
    assert(!setgroups(0,NULL) && !setgid(1000) && !setuid(1000));
    assert(!prctl(PR_GET_DUMPABLE,0,0,0,0));
}

static void readable(const char *path) {
    char text[16384];
    assert(read_text(AT_FDCWD,path,text,sizeof(text)));
}

static void restricted(pid_t parent,const int *held,int inherited) {
    user();
    /* setuid clears dumpability. A normal user program after exec is dumpable;
     * test both states without losing the inherited descriptions. */
    noatime(true);
    assert(!prctl(PR_SET_DUMPABLE,1,0,0,0));
    noatime(false);
    devices("/proc");
    devices("off");
    char path[96],me[32],other[32];
    FORMAT(me,"%d",getpid());
    FORMAT(other,"%d",parent);
    for (size_t i=0;i<COUNT(task_paths);++i) {
        FORMAT(path,"off/%d%s",parent,task_paths[i]);
        assert(open(path,O_RDONLY|O_NOATIME)==-1 && errno==EPERM);
    }
    assert(fcntl(inherited,F_SETFL,O_NOATIME)==-1 && errno==EPERM);
    int flags=fcntl(inherited,F_GETFL);
    assert(flags>=0 && !(flags&O_NOATIME));
    for (size_t i=0;i<COUNT(mounts);++i) {
        int root=opened(AT_FDCWD,mounts[i].path,O_PATH|O_DIRECTORY);
        assert(listed(root,me) && listed(root,other)==(mounts[i].visibility!=HIDDEN));
        FORMAT(path,"%s/self/status",mounts[i].path);
        readable(path);
        struct stat st;
        int r=fstatat(root,other,&st,0);
        assert(mounts[i].visibility==HIDDEN ? r==-1 && errno==ENOENT : !r);
        FORMAT(path,"%s/%d/status",mounts[i].path,parent);
        switch (mounts[i].visibility) {
        case HIDDEN: assert(open(path,O_RDONLY)==-1 && errno==ENOENT); break;
        case DENIED: assert(open(path,O_RDONLY)==-1 && errno==EPERM); break;
        case VISIBLE: readable(path); break;
        }
        /* readdir may turn ENOENT into an empty listing. Check the kernel ABI
         * both on the first read and with a page buffered by another user. */
        char entries[4096];
        long result=syscall(SYS_getdents64,held[i],entries,sizeof(entries));
        int error=mounts[i].visibility==HIDDEN ? ENOENT : mounts[i].visibility==DENIED ? EPERM : 0;
        if (error ? result!=-1 || errno!=error : result<=0) {
            fprintf(stderr,"inherited %s: getdents64=%ld errno=%d expected=%d\n",
                    mounts[i].path,result,result<0 ? errno : 0,error);
            abort();
        }
        if (error) assert(openat(held[i],"status",O_RDONLY)==-1 && errno==error);
        assert(!close(root));
    }
}

static void credentials(pid_t parent) {
    char path[96];
    int held[COUNT(mounts)];
    off_t position[COUNT(mounts)];
    char page[64];
    for (size_t i=0;i<COUNT(mounts);++i) {
        FORMAT(path,"%s/%d",mounts[i].path,parent);
        held[i]=opened(AT_FDCWD,path,O_RDONLY|O_DIRECTORY);
        bool warm=!strcmp(mounts[i].path,"two") || !strcmp(mounts[i].path,"group");
        if (warm) assert(syscall(SYS_getdents64,held[i],page,sizeof(page))>0);
        position[i]=lseek(held[i],0,SEEK_CUR);
        assert(warm ? position[i]>0 : !position[i]);
    }
    FORMAT(path,"off/%d/stat",parent);
    int inherited=opened(AT_FDCWD,path,O_RDONLY);
    pid_t pid=child();
    if (!pid) { restricted(parent,held,inherited); _exit(0); }
    reap(pid);
    for (size_t i=0;i<COUNT(mounts);++i) {
        off_t now=lseek(held[i],0,SEEK_CUR);
        if (mounts[i].visibility==VISIBLE) assert(now>position[i]);
        else assert(now==position[i] && syscall(SYS_getdents64,held[i],page,sizeof(page))>0);
        assert(!close(held[i]));
    }
    assert(!close(inherited));
    for (int group=0;group<=1;++group) {
        pid=child();
        if (!pid) {
            gid_t gid=1000;
            if (group) assert(!setgroups(1,&gid) && !setgid(1001));
            else assert(!setgroups(0,NULL));
            assert(!setuid(1001));
            FORMAT(path,"%s/%d/status",group ? "group" : "two",parent);
            readable(path);
            FORMAT(path,"%s/%d",group ? "strict" : "four",parent);
            struct stat st;
            assert(stat(path,&st)==-1 && errno==ENOENT);
            _exit(0);
        }
        reap(pid);
    }
}

static void receive(int fd,char expected) {
    char value;
    assert(read(fd,&value,1)==1 && value==expected);
}

static void observe(pid_t target,bool hidden,bool change_fsuid) {
    pid_t pid=child();
    if (!pid) {
        if (change_fsuid) {
            assert(!setgroups(0,NULL) && !setgid(1000) && !setresuid(1000,1000,1001));
            assert(syscall(SYS_setfsuid,1001)==1000);
        } else user();
        char path[96];
        if (hidden) {
            FORMAT(path,"four/%d",target);
            struct stat st;
            assert(stat(path,&st)==-1 && errno==ENOENT);
        } else {
            FORMAT(path,"four/%d/status",target);
            readable(path);
        }
        _exit(0);
    }
    reap(pid);
}

static void peers(void) {
    int pair[2];
    assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    /* EVENT_WAIT: commands delimit peer state. Missing acknowledgments fail. */
    struct timeval limit={.tv_sec=15};
    for (int i=0;i<2;++i)
        assert(!setsockopt(pair[i],SOL_SOCKET,SO_RCVTIMEO,&limit,sizeof(limit)));
    pid_t target=child();
    if (!target) {
        assert(!close(pair[0]));
        user();
        assert(!prctl(PR_SET_DUMPABLE,1,0,0,0));
        assert(write(pair[1],"R",1)==1);
        receive(pair[1],'D');
        assert(!prctl(PR_SET_DUMPABLE,0,0,0,0));
        assert(write(pair[1],"D",1)==1);
        receive(pair[1],'Q');
        _exit(0);
    }
    assert(!close(pair[1]));
    receive(pair[0],'R');
    observe(target,false,false);
    observe(target,true,true);
    assert(write(pair[0],"D",1)==1);
    receive(pair[0],'D');
    observe(target,true,false);
    assert(write(pair[0],"Q",1)==1);
    /* EVENT_WAIT: retain the zombie until the final observation; the launch
     * deadline bounds a missing exit notification. */
    siginfo_t info;
    assert(!waitid(P_PID,target,&info,WEXITED|WNOWAIT) && info.si_pid==target);
    observe(target,false,false);
    reap(target);
    assert(!close(pair[0]));
}

static void copy_alias(pid_t parent,bool psi) {
    assert(!mkdir("alias",0755) && !mount("two","alias",NULL,MS_BIND,NULL));
    pid_t pid=child();
    if (!pid) {
        assert(!unshare(CLONE_NEWNS));
        int fd=opened(AT_FDCWD,"alias",O_PATH|O_DIRECTORY);
        kernel_arguments(fd,true);
        pressure(fd,psi);
        assert(!close(fd));
        user();
        char path[64];
        FORMAT(path,"alias/%d",parent);
        struct stat st;
        assert(stat(path,&st)==-1 && errno==ENOENT);
        _exit(0);
    }
    reap(pid);
    assert(!umount2("alias",MNT_DETACH) && !rmdir("alias"));
}

static void policy(const char *work,bool psi) {
    assert(getpid()==1 && !chdir(work ? work : "/tmp"));
    /* The minimal fixture imports a private root. Installed guests supply
     * their own working directory and retain their original permissions. */
    mode_t mode=0;
    if (!work) {
        mode=named(AT_FDCWD,"/",0).st_mode&07777;
        assert(!chmod("/",mode|0111));
    }
    assert(!mkdir("proc-policy",0755) && !chdir("proc-policy") && !chmod(".",0755));
    write_text(AT_FDCWD,"release","fixture\n",0);
    assert(!symlink("release","os-release"));
    int root=opened(AT_FDCWD,"/proc",O_PATH|O_DIRECTORY);
    scoped_directories(root);
    kernel_arguments(root,true);
    pinned_links(root);
    fdinfo_mount(root,"self",root);
    assert(!close(root));
    detached_proc(psi);
    assert(!unlink("os-release") && !unlink("release"));
    pid_t pid=child();
    if (!pid) {
        user();
        int fd=opened(AT_FDCWD,"/proc",O_PATH|O_DIRECTORY);
        scoped_directories(fd);
        kernel_arguments(fd,true);
        assert(!close(fd));
        _exit(0);
    }
    reap(pid);
    write_text(AT_FDCWD,"/proc/sys/kernel/panic","10\n",0);
    devices("/proc");
    noatime(false);
    assert(!unshare(CLONE_NEWNS));
    check_mounts(psi);
    credentials(getpid());
    subset();
    peers();
    copy_alias(getpid(),psi);
    for (size_t i=COUNT(mounts);i>0;--i) {
        const char *path=mounts[i-1].path;
        assert(!umount2(path,MNT_DETACH) && !rmdir(path));
    }
    assert(!chdir("..") && !rmdir("proc-policy"));
    if (!work) assert(!chmod("/",mode));
}

int test_proc_policy_guest(const char *work,const char *pressure_available) {
    assert(!strcmp(pressure_available,"0") || !strcmp(pressure_available,"1"));
    int pair[2];
    assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    pid_t pid=child();
    if (!pid) {
        assert(!close(pair[0]) && !unshare(CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWPID));
        assert(write(pair[1],"R",1)==1);
        /* EVENT_WAIT: parent publishes both maps; launch deadline bounds loss. */
        receive(pair[1],'G');
        assert(!close(pair[1]));
        pid_t init=child();
        if (!init) { policy(work,*pressure_available=='1'); _exit(0); }
        reap(init);
        _exit(0);
    }
    assert(!close(pair[1]));
    receive(pair[0],'R');
    /* Guest root owns both maps. Do not depend on distro-specific subuid files. */
    char path[64];
    FORMAT(path,"/proc/%d/uid_map",pid);
    write_text(AT_FDCWD,path,"0 0 65536\n",0);
    FORMAT(path,"/proc/%d/gid_map",pid);
    write_text(AT_FDCWD,path,"0 0 65536\n",0);
    assert(write(pair[0],"G",1)==1 && !close(pair[0]));
    reap(pid);
    puts("PASS proc policy: O_NOATIME, hidepid, retained FD, credentials, dumpability, subset and mount copies");
    return 0;
}
