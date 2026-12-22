#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/fsuid.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#define COUNT(a) (sizeof(a)/sizeof((a)[0]))
int setid_library_value(void);

enum route { PATHNAME=1, READ_FD=2, PATH_FD=4, BOTH=PATHNAME|READ_FD, ALL=BOTH|PATH_FD };
enum { PROBE_OK=73, REJECTED=74 };
enum cap_result { UNSPECIFIED, EMPTY, PERMITTED, EFFECTIVE };
struct scenario {
    const char *name;
    unsigned routes;
    uid_t euid;
    gid_t egid;
    enum cap_result caps;
    int secure, nnp, trace, userns, drop, unreadable, remove, change_owner, error;
    unsigned closed;
};

/* The same row selects the pre-exec actions and the independent post-exec
 * observations. Only its index crosses exec, including through the script. */
static const struct scenario cases[]={
    {"plain",BOTH,1000,1000,.secure=0},
    {"suid",BOTH,0,1000,.secure=1},
    {"sgid",BOTH,1000,2345,.secure=1},
    {"both",BOTH,0,2345,.secure=1},
    {"other",BOTH,1234,2345,.secure=1},
    {"no-group-x",BOTH,1000,1000,.secure=0},
    {"execute-only",ALL,1000,1000,.unreadable=1},
    {"suid-execute-only",ALL,0,1000,.unreadable=1,.secure=1},
    {"suid-execute-only",PATHNAME,1000,1000,.unreadable=1,.nnp=1},
    {"read-only",ALL,.error=EACCES},
    {"suid-read-only",ALL,.error=EACCES},
    {"both",BOTH,1000,1000,.nnp=1},
    {"both",BOTH,0,2345,.secure=1,.closed=1},
    {"both",BOTH,0,2345,.secure=1,.closed=2},
    {"both",BOTH,0,2345,.secure=1,.closed=4},
    {"both",BOTH,0,2345,.secure=1,.closed=7},
    {"both",PATHNAME,1000,1000,.trace=1},
    {"both",PATHNAME,0,0,.userns=1},
    {"cap-p",BOTH,1000,1000,PERMITTED,.secure=1},
    {"cap-p",BOTH,1000,1000,EMPTY,.nnp=1},
    {"cap-p",PATHNAME,1000,1000,EMPTY,.trace=1},
    {"cap-p",PATHNAME,1000,1000,EMPTY,.drop=1},
    {"cap-ep",BOTH,1000,1000,EFFECTIVE,.secure=1},
    {"cap-ep",BOTH,1000,1000,EMPTY,.nnp=1,.secure=1},
    {"cap-ep",PATHNAME,1000,1000,EMPTY,.trace=1},
    {"cap-ep",PATHNAME,.drop=1,.error=EPERM},
    {"scoped",PATHNAME,1000,1000,EMPTY,.secure=0},
    {"cap-p",PATHNAME,1000,1000,EMPTY,.change_owner=1},
    {"script",PATHNAME,1000,1000,.secure=0},
    {"alias/both",BOTH,1000,1000,.secure=0},
    {"alias/cap-ep",BOTH,1000,1000,EMPTY,.secure=0},
    {"alias/execute-only",PATHNAME,1000,1000,.unreadable=1},
    {"alias/suid-execute-only",PATHNAME|PATH_FD,1000,1000,.unreadable=1},
    {"both",PATHNAME,0,2345,.secure=1},
    {"other",READ_FD,1234,2345,.secure=1,.remove=1},
    {"cap-ep",READ_FD,1000,1000,EFFECTIVE,.secure=1,.remove=1},
    {"invalid",PATHNAME,.error=ENOEXEC}
};

static unsigned long aux(unsigned long key) {
    errno=0;
    unsigned long value=getauxval(key);
    assert(!errno);
    return value;
}

static void credentials(uid_t real,uid_t euid,gid_t egid) {
    uid_t r,e,s;
    gid_t gr,ge,gs;
    assert(!getresuid(&r,&e,&s) && !getresgid(&gr,&ge,&gs));
    assert(r==real && e==euid && s==euid && (uid_t)setfsuid((uid_t)-1)==euid);
    assert(gr==real && ge==egid && gs==egid && (gid_t)setfsgid((gid_t)-1)==egid);
}

static void inspect(const struct scenario *test) {
    assert(!test->error);
    uid_t real=test->userns ? 0 : 1000;
    credentials(real,test->euid,test->egid);
    assert(aux(AT_UID)==real && aux(AT_EUID)==test->euid);
    assert(aux(AT_GID)==real && aux(AT_EGID)==test->egid);
    assert(aux(AT_SECURE)==(unsigned)test->secure);
    assert((secure_getenv("LD_LIBRARY_PATH")!=NULL)==!test->secure);
    assert(setid_library_value()==(test->secure ? 7 : 99));

    struct __user_cap_header_struct header={.version=_LINUX_CAPABILITY_VERSION_3};
    struct __user_cap_data_struct caps[2];
    assert(!syscall(SYS_capget,&header,caps));
    if (test->caps!=UNSPECIFIED) {
        unsigned bit=1U<<CAP_DAC_OVERRIDE;
        assert(caps[0].permitted==(test->caps==EMPTY ? 0 : bit) && !caps[1].permitted);
        assert(caps[0].effective==(test->caps==EFFECTIVE ? bit : 0) && !caps[1].effective);
    }
    for (unsigned i=0;i<3;++i) if (test->closed&(1U<<i)) {
        struct stat st;
        unsigned minor=3;
#ifdef __GLIBC__
        if (!i) minor=7;
#endif
        assert(fcntl((int)i,F_GETFD)>=0 && !fstat((int)i,&st));
        assert(S_ISCHR(st.st_mode) && st.st_rdev==makedev(1,minor));
    }
}

static void copy_probe(const char *name,uid_t uid,gid_t gid,mode_t mode) {
    int from=open("probe",O_RDONLY);
    int to=open(name,O_CREAT|O_EXCL|O_WRONLY,0600);
    assert(from>=0 && to>=0);
    char buffer[16384];
    ssize_t n;
    while ((n=read(from,buffer,sizeof(buffer)))>0) assert(write(to,buffer,n)==n);
    assert(!n && !close(from) && !close(to));
    assert(!chown(name,uid,gid) && !chmod(name,mode));
}

static void prepare(const char *directory) {
    copy_probe("plain",0,0,0755);
    copy_probe("suid",0,0,04755);
    copy_probe("sgid",0,2345,02755);
    copy_probe("both",0,2345,06755);
    copy_probe("other",1234,2345,06755);
    copy_probe("no-group-x",0,2345,02745);
    copy_probe("execute-only",0,0,0111);
    copy_probe("suid-execute-only",0,1000,04110);
    copy_probe("read-only",0,0,0444);
    copy_probe("suid-read-only",0,1000,04440);
    uint32_t cap[]={VFS_CAP_REVISION_2,1U<<CAP_DAC_OVERRIDE,0,0,0};
    copy_probe("cap-p",0,0,0755);
    assert(!setxattr("cap-p","security.capability",cap,sizeof(cap),XATTR_CREATE));
    cap[0]|=VFS_CAP_FLAGS_EFFECTIVE;
    copy_probe("cap-ep",0,0,0755);
    assert(!setxattr("cap-ep","security.capability",cap,sizeof(cap),XATTR_CREATE));
    uint32_t scoped[]={VFS_CAP_REVISION_3|VFS_CAP_FLAGS_EFFECTIVE,1U<<CAP_DAC_OVERRIDE,0,0,0,2000};
    copy_probe("scoped",0,0,0755);
    assert(!setxattr("scoped","security.capability",scoped,sizeof(scoped),XATTR_CREATE));
    int script=open("script",O_WRONLY|O_CREAT|O_EXCL,0600);
    assert(script>=0 && dprintf(script,"#!%s/plain\n",directory)>0);
    assert(!close(script) && !chmod("script",06755));
    int bad=open("invalid",O_WRONLY|O_CREAT|O_EXCL,0600);
    assert(bad>=0 && write(bad,"not an executable",17)==17);
    assert(!close(bad) && !chmod("invalid",04755));
    assert(!mkdir("alias",0755) && !mount(directory,"alias",NULL,MS_BIND,NULL));
    assert(!mount(NULL,"alias",NULL,MS_BIND|MS_REMOUNT|MS_NOSUID,NULL));
}

static void no_new_privs(int expected) {
    assert(prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==expected);
    const char *paths[]={"/proc/self/status","/proc/thread-self/status"};
    for (size_t i=0;i<COUNT(paths);++i) {
        FILE *f=fopen(paths[i],"r");
        assert(f);
        char *line=NULL;
        size_t capacity=0;
        int observed=-1;
        while (getline(&line,&capacity,f)>=0)
            if (sscanf(line,"NoNewPrivs: %d",&observed)==1) break;
        assert(observed==expected && !ferror(f) && !fclose(f));
        free(line);
    }
}

static void write_map(const char *path,const char *value) {
    int fd=open(path,O_WRONLY|O_CLOEXEC);
    assert(fd>=0 && write(fd,value,strlen(value))==(ssize_t)strlen(value) && !close(fd));
}

static void execute(size_t index,char *path,int fd) {
    const struct scenario *test=&cases[index];
    if (test->trace) assert(!ptrace(PTRACE_TRACEME,0,NULL,NULL));
    if (test->drop) assert(!prctl(PR_CAPBSET_DROP,CAP_DAC_OVERRIDE,0,0,0));
    assert(!setgroups(0,NULL) && !setgid(1000) && !setuid(1000));
    no_new_privs(0);
    if (test->unreadable) {
        assert(access(path,R_OK)==-1 && errno==EACCES && !access(path,X_OK));
        assert(open(path,O_RDONLY)==-1 && errno==EACCES);
    }
    if (test->nnp) {
        assert(!prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
        no_new_privs(1);
    }
    if (test->userns) {
        /* setuid cleared dumpability. The child needs its own mapping controls. */
        assert(prctl(PR_GET_DUMPABLE)==0 && !prctl(PR_SET_DUMPABLE,1));
        assert(!unshare(CLONE_NEWUSER));
        write_map("/proc/self/uid_map","0 1000 1\n");
        write_map("/proc/self/setgroups","deny\n");
        write_map("/proc/self/gid_map","0 1000 1\n");
    }
    char number[24];
    snprintf(number,sizeof(number),"%zu",index);
    char *args[]={path,"--inspect",number,NULL};
    for (unsigned i=0;i<3;++i) if (test->closed&(1U<<i)) assert(!close((int)i));
    if (fd<0) execve(path,args,environ);
    else fexecve(fd,args,environ);
    if (!test->error || errno!=test->error) { perror(path); _exit(1); }
    credentials(1000,1000,1000);
    _exit(REJECTED);
}

static void check(const char *directory,size_t index,unsigned route) {
    const struct scenario *test=&cases[index];
    char *path;
    assert(asprintf(&path,"%s/%s",directory,test->name)>0);
    int fd=-1;
    if (test->change_owner) assert(!chown(path,1000,1000));
    if (route!=PATHNAME) {
        fd=open(path,(route==PATH_FD ? O_PATH : O_RDONLY)|O_CLOEXEC);
        assert(fd>=0);
    }
    if (test->remove) assert(fd>=0 && !unlink(path));
    pid_t child=fork();
    assert(child>=0);
    if (!child) execute(index,path,fd);
    if (fd>=0) assert(!close(fd));
    int status;
    /* EVENT_WAIT: supervised deadline bounds the exact child and its trace stops. */
    for (;;) {
        pid_t result=waitpid(child,&status,0);
        if (result<0 && errno==EINTR) continue;
        assert(result==child);
        if (!WIFSTOPPED(status)) break;
        assert(test->trace && WSTOPSIG(status)==SIGTRAP);
        assert(!ptrace(PTRACE_CONT,child,NULL,NULL));
    }
    const char *via=route==PATHNAME ? "path" : route==PATH_FD ? "O_PATH" : "fd";
    int expected=test->error ? REJECTED : PROBE_OK;
    if (!WIFEXITED(status) || WEXITSTATUS(status)!=expected) {
        fprintf(stderr,"set-ID case %zu (%s %s closed=%u): status=%#x expected exit=%d\n",
                index,test->name,via,test->closed,status,expected);
        abort();
    }
    printf("PASS set-ID %zu %s %s\n",index,test->name,via);
    free(path);
}

static void run(const char *directory) {
    assert(!getuid() && !geteuid() && !aux(AT_SECURE) && directory[0]=='/');
    assert(!chdir(directory));
    prepare(directory);
    char *library;
    assert(asprintf(&library,"%s/untrusted",directory)>0);
    assert(!setenv("LD_LIBRARY_PATH",library,1));
    free(library);
    assert(!chdir("/"));
    unsigned count=0;
    for (size_t i=0;i<COUNT(cases);++i)
        for (unsigned route=PATHNAME;route<=PATH_FD;route<<=1)
            if (cases[i].routes&route) { check(directory,i,route); ++count; }
    assert(!chdir(directory) && !umount("alias") && !rmdir("alias"));
    printf("PASS stored set-ID: %u checks, credentials, auxv, loader, alias and failure atomicity\n",count);
}

int main(int argc,char **argv) {
    if (argc==3 && !strcmp(argv[1],"--run")) {
        run(argv[2]);
        return 0;
    }
    if (argc==2 && !strcmp(argv[1],"--initial")) {
        inspect(&(struct scenario){.euid=0,.egid=2345,.secure=1});
        puts("PASS initial stored set-ID entry");
        return 0;
    }
    /* A shebang adds the script path before the argument vector tail. */
    assert((argc==3 || argc==4) && !strcmp(argv[argc-2],"--inspect"));
    char *end;
    unsigned long index=strtoul(argv[argc-1],&end,10);
    assert(end!=argv[argc-1] && !*end && index<COUNT(cases));
    inspect(&cases[index]);
    return PROBE_OK;
}
