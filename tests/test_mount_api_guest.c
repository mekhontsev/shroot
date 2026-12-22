#define _GNU_SOURCE
#include "test_mount_api.h"
#include "test_fd_count.h"
#include <pthread.h>
#include <sys/epoll.h>
#include <sys/socket.h>

static void *bind_from_peer(void *reference) {
    assert(!mount(reference,"target",NULL,MS_BIND,NULL));
    return NULL;
}

static void threaded_bind(void) {
    create("source","original");
    create("target","");
    int fd=open("source",O_PATH|O_CLOEXEC);
    assert(fd>=0 && !rename("source","moved"));
    create("source","replacement");
    char ref[64]; snprintf(ref,sizeof(ref),"/proc/self/fd/%d",fd);
    struct stat expected,st;
    assert(!fstat(fd,&expected));
    assert(!stat(ref,&st) && st.st_dev==expected.st_dev && st.st_ino==expected.st_ino);
    assert(!lstat(ref,&st) && S_ISLNK(st.st_mode));
    assert(open(ref,O_PATH|O_DIRECTORY)==-1 && errno==ENOTDIR);

    pthread_t thread;
    assert(!pthread_create(&thread,NULL,bind_from_peer,ref));
    assert(!pthread_join(thread,NULL));
    int result=open("target",O_RDONLY|O_CLOEXEC);
    assert(result>=0 && !fstat(result,&st) && st.st_dev==expected.st_dev && st.st_ino==expected.st_ino);
    char data[16];
    assert(read(result,data,sizeof(data))==8 && !memcmp(data,"original",8));
    assert(!close(result) && !umount2("target",MNT_DETACH));
    assert(!close(fd) && open(ref,O_PATH)==-1 && errno==ENOENT);
    assert(!unlink("target") && !unlink("source") && !unlink("moved"));
    puts("PASS proc FD metadata and threaded bind retain the selected dentry");
}

static int image_after_exec(int reexec) {
    for (unsigned i=0;i<8;i++) {
        int tree=syscall(SYS_open_tree,AT_FDCWD,"/bin/sh",OPEN_TREE_CLONE|OPEN_TREE_CLOEXEC);
        assert(tree>=0 && !close(tree));
    }
    int fd=open("/proc/self/exe",O_RDONLY|O_CLOEXEC);
    char magic[4];
    assert(fd>=0 && read(fd,magic,sizeof(magic))==4 && !memcmp(magic,"\177ELF",4));
    assert(!close(fd));
    if (reexec) {
        execl("/proc/self/exe","mount-api","image-final",(char *)NULL);
        perror("exec /proc/self/exe"); return 1;
    }
    return 0;
}

static void detached_image(void) {
    pid_t children[4];
    for (unsigned i=0;i<4;i++) {
        children[i]=fork();
        assert(children[i]>=0);
        if (!children[i]) {
            int image=syscall(SYS_open_tree,AT_FDCWD,"/proc/self/exe",OPEN_TREE_CLONE|OPEN_TREE_CLOEXEC);
            assert(image>=0);
            char *args[]={"mount-api","image-first",NULL};
            syscall(SYS_execveat,image,"",args,environ,AT_EMPTY_PATH);
            perror("execveat detached mount"); _exit(1);
        }
    }
    for (unsigned i=0;i<4;i++) wait_success(children[i]);
    puts("PASS detached executable mount survives CLOEXEC and concurrent collection");
}

static void root_operands(void) {
    assert(!mkdir("remount-child",0700) && !mount("none","remount-child","tmpfs",0,NULL));
    int root=open("/",O_PATH|O_DIRECTORY);
    int ordinary=open(".",O_PATH|O_DIRECTORY);
    assert(root>=0 && ordinary>=0);
    char ref[64]; snprintf(ref,sizeof(ref),"/proc/self/fd/%d",root);
    const char *names[]={"/",ref};
    for (unsigned i=0;i<2;i++) {
        struct statvfs st;
        assert(!mount(NULL,names[i],NULL,MS_SLAVE|MS_REC,NULL));
        assert(!mount(NULL,names[i],NULL,MS_BIND|MS_REMOUNT|MS_NOSUID|MS_REC,NULL));
        assert(!statvfs("/",&st) && (st.f_flag&ST_NOSUID));
        assert(!statvfs("remount-child",&st) && !(st.f_flag&ST_NOSUID));
        assert(!mount(NULL,names[i],NULL,MS_BIND|MS_REMOUNT,NULL));
    }
    snprintf(ref,sizeof(ref),"/proc/self/fd/%d",ordinary);
    assert(mount(NULL,ref,NULL,MS_SLAVE,NULL)==-1 && errno==EINVAL);
    assert(!close(ordinary) && !close(root));
    assert(!umount2("remount-child",0) && !rmdir("remount-child"));
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) {
        assert(!chroot(".") && !chdir("/"));
        assert(mount(NULL,"/",NULL,MS_SLAVE,NULL)==-1 && errno==EINVAL);
        assert(mount(NULL,"/",NULL,MS_BIND|MS_REMOUNT|MS_NOSUID,NULL)==-1 && errno==EINVAL);
        _exit(0);
    }
    wait_success(pid);
    puts("PASS mount root identity: pathname, proc FD, remount and chroot rejection");
}

static void clone_tree(void) {
    int tree=syscall(SYS_open_tree,AT_FDCWD,".",OPEN_TREE_CLONE|OPEN_TREE_CLOEXEC|AT_RECURSIVE);
    assert(tree>=0 && !close(tree));
}

static char *table_text(FILE *stream) {
    char *text=NULL;
    size_t size=0;
    ssize_t n=getdelim(&text,&size,0,stream);
    assert(n>0 && feof(stream) && !ferror(stream) && text[n-1]=='\n' && strlen(text)==(size_t)n);
    return text;
}

static void check_table(FILE *stream,const char *target,int expected) {
    assert(!fseeko(stream,0,SEEK_SET));
    char *text=table_text(stream);
    assert((strstr(text,target)!=NULL)==expected);
    free(text);
}

static void changed(int ep,int expected) {
    struct epoll_event event;
    assert(epoll_wait(ep,&event,1,0)==expected);
    if (expected) assert(event.events&EPOLLPRI);
}

static void table_events(void) {
    assert(!mkdir("watched",0700));
    char *path=realpath("watched",NULL),*match=NULL;
    assert(path && asprintf(&match," %s ",path)>0);
    check_mount_root(AT_FDCWD,"/",1);
    check_mount_root(AT_FDCWD,path,0);
    FILE *stream=fopen("/proc/self/mountinfo","re");
    int ep=epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event event={.events=EPOLLPRI};
    assert(stream && ep>=0 && !epoll_ctl(ep,EPOLL_CTL_ADD,fileno(stream),&event));
    check_table(stream,match,0); changed(ep,0);
    int tree=detached_tmpfs(0);
    changed(ep,0);
    attach(tree,path);
    check_mount_root(AT_FDCWD,path,1);
    assert(!close(tree));
    changed(ep,1); check_table(stream,match,1); changed(ep,0);
    assert(!umount2(path,MNT_DETACH));
    changed(ep,1); check_table(stream,match,0); changed(ep,0);
    assert(!close(ep) && !fclose(stream) && !rmdir(path));
    free(match); free(path);
}

static void table_order(const char *table) {
    const char *names[]={"order-a","order-b","order-c"};
    for (unsigned i=0;i<3;i++) assert(!mkdir(names[i],0700));
    for (unsigned i=0;i<2;i++) assert(!mount("tmpfs",names[i],"tmpfs",0,NULL));
    assert(!umount2(names[0],MNT_DETACH));
    FILE *stream=fopen(table,"re"); assert(stream);
    char *before=table_text(stream);
    assert(!fclose(stream));
    /* Open before the mutation; observe the table on the first read. */
    stream=fopen(table,"re"); assert(stream);
    assert(!mount("tmpfs",names[2],"tmpfs",0,NULL));
    char *after=table_text(stream); assert(!fclose(stream));
    size_t size=strlen(before);
    assert(!strncmp(before,after,size));
    char *path=realpath(names[2],NULL),*match=NULL;
    assert(path && asprintf(&match," %s ",path)>0);
    assert(strstr(after+size,match) && strchr(after+size,'\n')==after+strlen(after)-1);
    free(path); free(match); free(after); free(before);
    for (unsigned i=1;i<3;i++) assert(!umount2(names[i],MNT_DETACH));
    for (unsigned i=0;i<3;i++) assert(!rmdir(names[i]));
}

static void covered_target(void) {
    const char *path="mounted";
    assert(!mkdir(path,0700) && !symlink(path,"alias"));
    assert(!mount("tmpfs",path,"tmpfs",0,NULL));
    check_mount_root(AT_FDCWD,path,1);
    create("mounted/kept","");
    assert(umount2("alias",UMOUNT_NOFOLLOW)==-1 && errno==EINVAL);
    struct stat st; assert(!stat("mounted/kept",&st));
    assert(!umount2(path,UMOUNT_NOFOLLOW));
    assert(stat("mounted/kept",&st)==-1 && errno==ENOENT);
    assert(!mount("tmpfs",path,"tmpfs",0,NULL) && !umount2("alias",0));
    assert(!unlink("alias"));

    int before=open(path,O_PATH|O_DIRECTORY); assert(before>=0);
    struct stat original; assert(!fstat(before,&original));
    assert(!mount("tmpfs",path,"tmpfs",0,NULL));
    check_mount_root(AT_FDCWD,path,1);
    check_mount_root(before,"",0);
    char ref[64]; snprintf(ref,sizeof(ref),"/proc/self/fd/%d",before);
    assert(!mount(NULL,ref,NULL,MS_RDONLY|MS_REMOUNT|MS_BIND,NULL));
    assert(!fstat(before,&st) && st.st_dev==original.st_dev && st.st_ino==original.st_ino);
    assert(open("mounted/blocked",O_CREAT|O_TRUNC|O_WRONLY,0600)==-1 && errno==EROFS);
    assert(!umount2(ref,MNT_DETACH));
    create("mounted/writable","");
    assert(!unlink("mounted/writable") && !close(before) && !rmdir(path));
    puts("PASS unmount nofollow and covered mount targets preserve the original FD");
}

static void absent_subtree(const char *target) {
    FILE *table=fopen("/proc/self/mountinfo","re"); assert(table);
    char *line=NULL; size_t capacity=0, length=strlen(target);
    unsigned rows=0;
    while (getline(&line,&capacity,table)>=0) {
        int at=0;
        sscanf(line,"%*u %*u %*s %*s %n",&at);
        assert(at>0);
        const char *path=line+at;
        assert(strncmp(path,target,length) || (path[length]!=' ' && path[length]!='/'));
        ++rows;
    }
    assert(rows && feof(table) && !ferror(table));
    free(line); assert(!fclose(table));
}

static void retained_value(int dir,const char *expected) {
    int file=openat(dir,"retained",O_RDONLY); assert(file>=0);
    char data[16]; size_t size=strlen(expected);
    assert(read(file,data,sizeof(data))==(ssize_t)size && !memcmp(data,expected,size));
    assert(!close(file));
}

enum first_observer { TABLE, CLONE, COPY };
static void removed_mountpoint(enum first_observer first) {
    assert(!mkdir("retired",0700) && !mount("tmpfs","retired","tmpfs",0,NULL));
    create("retired/retained","original");
    assert(!mkdir("retired/nested",0700) && !mount("tmpfs","retired/nested","tmpfs",0,NULL));
    create("retired/nested/retained","child");
    char *target=realpath("retired",NULL); assert(target);
    int handoff[2]; assert(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,handoff));
    char token;
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) {
        assert(!close(handoff[0]) && !unshare(CLONE_NEWNS));
        int root=open("retired",O_PATH|O_DIRECTORY);
        int nested=open("retired/nested",O_PATH|O_DIRECTORY);
        assert(root>=0 && nested>=0 && write(handoff[1],"R",1)==1);
        /* EVENT_WAIT: the parent has replaced the covered directory. */
        assert(read(handoff[1],&token,1)==1 && token=='D');
        if (first==CLONE) clone_tree();
        if (first==COPY) assert(!unshare(CLONE_NEWNS));
        absent_subtree(target);
        retained_value(root,"original"); retained_value(nested,"child");
        clone_tree();
        struct stat st; assert(stat("retired/retained",&st)==-1 && errno==ENOENT);
        assert(!close(root) && !close(nested) && !close(handoff[1]));
        _exit(0);
    }
    assert(!close(handoff[1]));
    /* EVENT_WAIT: the child owns both directory references in its private view. */
    assert(read(handoff[0],&token,1)==1 && token=='R');
    assert(!umount2("retired",MNT_DETACH) && !rmdir("retired") && !mkdir("retired",0700));
    assert(write(handoff[0],"D",1)==1 && !close(handoff[0]));
    wait_success(pid);
    free(target); assert(!rmdir("retired"));
}

int main(int argc,char **argv) {
    if (argc==2 && !strcmp(argv[1],"root")) return test_mount_root_guest();
    if (argc==2 && !strcmp(argv[1],"image-first")) return image_after_exec(1);
    if (argc==2 && !strcmp(argv[1],"image-final")) return image_after_exec(0);
    if (argc==3 && !strcmp(argv[1],"tables")) {
        assert(!chdir(argv[2]));
        table_events();
        table_order("/proc/mounts"); table_order("/proc/self/mountinfo");
        unsigned before=md_test_open_fds();
        for (unsigned i=0;i<96;i++) assert(!close(detached_tmpfs(0)));
        assert(md_test_open_fds()==before);
        puts("PASS mount tables: detach/attach notification, live read, ordered slot reuse and FD balance");
        return 0;
    }
    if (argc==4 && !strcmp(argv[1],"operations")) {
        assert(!chdir(argv[2]));
        unsigned before=md_test_open_fds();
        test_mount_providers(argv[3]);
        assert(!mkdir("root",0700));
        test_mount_contexts();
        test_mount_trees();
        test_stock_mounts();
        test_overlay_context();
        assert(md_test_open_fds()==before);
        return 0;
    }
    if (argc==3 && !strcmp(argv[1],"lifetime")) {
        assert(!chdir(argv[2]));
        threaded_bind();
        detached_image();
        root_operands();
        covered_target();
        removed_mountpoint(TABLE);
        removed_mountpoint(CLONE);
        removed_mountpoint(COPY);
        puts("PASS removed mountpoint: table, clone and namespace copy preserve retained subtree FDs");
        return 0;
    }
    return 2;
}
