#define _GNU_SOURCE
#include "test_mount_api.h"
#include <limits.h>
#include <pthread.h>
#include <sys/mman.h>

/* A failed attempt followed by legacy mount(2) is not a descriptor API pass. */
static int check_trace(int fd,int remount) {
    FILE *stream=fdopen(fd,"r"); assert(stream);
    char *line=NULL;
    size_t capacity=0;
    int context=-1,tree=-1,done=0;
    while (getline(&line,&capacity,stream)>=0) {
        fputs(line,stderr);
        const char *result=strrchr(line,'=');
        int input,output;
        if (!result || sscanf(result,"= %d",&output)!=1 || output<0) continue;
        if (remount) {
            if (!strncmp(line,"fspick(",7)) context=output;
            if (context>=0 && sscanf(line,"fsconfig(%d,",&input)==1 && input==context &&
                strstr(line,"FSCONFIG_CMD_RECONFIGURE") && !output) done=1;
        } else {
            if (!strncmp(line,"fsopen(",7)) { context=output; tree=-1; }
            if (context>=0 && sscanf(line,"fsmount(%d,",&input)==1 && input==context) tree=output;
            if (tree>=0 && sscanf(line,"move_mount(%d,",&input)==1 && input==tree && !output) done=1;
        }
    }
    free(line);
    assert(feof(stream) && !ferror(stream) && !fclose(stream));
    return done;
}

static void stock_mount(const char *target,const char *type,const char *options) {
    int pair[2]; assert(!pipe(pair));
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) {
        assert(!close(pair[0]) && dup2(pair[1],STDERR_FILENO)==STDERR_FILENO && !close(pair[1]));
        char *args[13]={"strace","-e",
            "trace=fsopen,fspick,fsconfig,fsmount,move_mount,mount_setattr,open_tree,mount","mount"};
        int n=4;
        if (type) { args[n++]="-t"; args[n++]=(char *)type; }
        if (options) { args[n++]="-o"; args[n++]=(char *)options; }
        if (type) args[n++]="none";
        args[n++]=(char *)target;
        args[n]=NULL;
        execvp(args[0],args);
        perror("strace mount"); _exit(127);
    }
    assert(!close(pair[1]));
    int done=check_trace(pair[0],!type);
    wait_success(pid);
    assert(done);
}

int test_mount_root_guest(void) {
    int context=syscall(SYS_fspick,AT_FDCWD,"/",FSPICK_CLOEXEC);
    assert(context>=0);
    reconfigure(context,"rw",0);
    assert(!(view_flags("/")&ST_RDONLY));
    assert(syscall(SYS_fsconfig,context,FSCONFIG_SET_FLAG,"mode",NULL,0)==-1 && errno==EINVAL);
    stock_mount("/",NULL,"remount,rw");

    char directory[]="/md-readonly-XXXXXX";
    assert(mkdtemp(directory));
    char path[PATH_MAX];
    assert(snprintf(path,sizeof(path),"%s/data",directory)<(int)sizeof(path));
    int file=open(path,O_CREAT|O_RDWR|O_CLOEXEC,0600); assert(file>=0);
    long page=sysconf(_SC_PAGESIZE); assert(page>0);
    assert(!ftruncate(file,page));
    void *mapping=mmap(NULL,(size_t)page,PROT_READ|PROT_WRITE,MAP_SHARED,file,0);
    assert(mapping!=MAP_FAILED);

    reconfigure(context,"ro",0);
    assert(view_flags("/")&ST_RDONLY);
    assert(open(path,O_WRONLY|O_CLOEXEC)==-1 && errno==EROFS);
    assert(unlink(path)==-1 && errno==EROFS);
    char blocked[PATH_MAX];
    assert(snprintf(blocked,sizeof(blocked),"%s/blocked",directory)<(int)sizeof(blocked));
    assert(mkdir(blocked,0700)==-1 && errno==EROFS);
    assert(pwrite(file,"fd",2,0)==2);
    memcpy((char *)mapping+2,"mmap",4);
    int reader=open(path,O_RDONLY|O_CLOEXEC); assert(reader>=0);
    char content[6]; assert(read(reader,content,sizeof(content))==(ssize_t)sizeof(content));
    assert(!memcmp(content,"fdmmap",sizeof(content)) && !close(reader));
    reconfigure(context,"rw",0);
    assert(!munmap(mapping,(size_t)page) && !close(file));
    write_file(path,"write-restored");
    assert(!unlink(path) && !rmdir(directory));

    assert(!mount(NULL,"/",NULL,MS_BIND|MS_REMOUNT|MS_RDONLY,NULL));
    reconfigure(context,"rw",0);
    assert(view_flags("/")&ST_RDONLY);
    assert(!mount(NULL,"/",NULL,MS_BIND|MS_REMOUNT,NULL));
    assert(!(view_flags("/")&ST_RDONLY));

    pid_t child=fork(); assert(child>=0);
    if (!child) {
        private_user_mounts();
        int selected=syscall(SYS_fspick,AT_FDCWD,"/",FSPICK_CLOEXEC);
        assert(selected>=0);
        reconfigure(context,"rw",EPERM);
        reconfigure(selected,"rw",EPERM);
        _exit(0);
    }
    wait_success(child);
    assert(!close(context));
    puts("PASS fspick persistent root: stock remount, mount policy and namespace authority");
    return 0;
}

struct mounted_link {
    const char *path;
    int fd;
};

static void *check_link(void *arg) {
    const struct mounted_link *ref=arg;
    char name[64],path[PATH_MAX];
    snprintf(name,sizeof(name),"/proc/self/fd/%d",ref->fd);
    ssize_t n=readlink(name,path,sizeof(path));
    assert(n==(ssize_t)strlen(ref->path) && !memcmp(path,ref->path,(size_t)n));
    return NULL;
}

void test_stock_mounts(void) {
    static const struct {
        const char *type,*options,*remount_control;
    } cases[]={
        {"tmpfs","mode=0755,size=65536k,noswap,strictatime","root"},
        {"ramfs","mode=0700","root"},
        {"cgroup2",NULL,NULL},
        {"cgroup","devices",NULL},
        {"proc",NULL,"root/sys/kernel/domainname"},
        {"sysfs",NULL,"root/class/net/lo/mtu"},
        {"devpts","newinstance,ptmxmode=0666,mode=0620,max=1028",NULL}
    };
    char *root=realpath("root",NULL); assert(root);
    for (size_t i=0;i<sizeof(cases)/sizeof(*cases);i++) {
        const char *type=cases[i].type;
        if (!strcmp(type,"sysfs")) {
            /* The launcher still owns the inherited network namespace. */
            assert(syscall(SYS_fsopen,"sysfs",FSOPEN_CLOEXEC)==-1 && errno==EPERM);
            assert(!unshare(CLONE_NEWNET));
        }
        stock_mount(root,type,cases[i].options);
        struct mounted_link ref={root,open(root,O_PATH|O_DIRECTORY)};
        assert(ref.fd>=0);
        check_link(&ref);
        pthread_t thread;
        assert(!pthread_create(&thread,NULL,check_link,&ref));
        assert(!pthread_join(thread,NULL) && !close(ref.fd));
        if (!strcmp(type,"cgroup")) {
            struct mount_row row=mount_row(root);
            assert(has_option(row.super,"devices"));
            free(row.line);
        }
        const char *control=cases[i].remount_control;
        if (control) {
            stock_mount(root,NULL,"remount,ro");
            assert((view_flags(root)&ST_RDONLY) && (view_flags(control)&ST_RDONLY));
            stock_mount(root,NULL,"remount,rw");
            assert(!(view_flags(root)&ST_RDONLY) && !(view_flags(control)&ST_RDONLY));
        }
        assert(!umount2(root,MNT_DETACH));
    }
    free(root);
    puts("PASS stock util-linux mount using new API");
}
