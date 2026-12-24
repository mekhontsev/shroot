#define _GNU_SOURCE
#include "test_fd_rights.h"
#include "../src/cooperative_entry.h"
#include "../src/statx_abi.h"
#include <errno.h>
#include <linux/capability.h>
#include <linux/sched.h>
#include <sched.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/auxv.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int tree_ipc_peer(pid_t owner) {
    int fd=md_test_receive_fd(STDIN_FILENO,MSG_CMSG_CLOEXEC);
    struct ucred peer;
    socklen_t size=sizeof(peer);
    assert(!getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&size) && size==sizeof(peer));
    assert(peer.pid==owner && peer.uid==getuid() && peer.gid==getgid());
    pid_t self=getpid();
    assert(write(fd,&self,sizeof(self))==sizeof(self) && !close(fd));
    return 0;
}

static int tree_ipc(const char *program,char **runtime) {
    int channel[2];
    assert(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,channel));
    pid_t owner=getpid(),child=fork();
    assert(child>=0);
    if (!child) {
        assert(!close(channel[0]) && dup2(channel[1],STDIN_FILENO)==STDIN_FILENO && !close(channel[1]));
        if (!runtime) _exit(tree_ipc_peer(owner));
        char pid[32];
        snprintf(pid,sizeof(pid),"%d",owner);
        execl(runtime[0],runtime[0],"--deadline-seconds","25",runtime[1],"--host=full",
            program,program,"tree-ipc-peer",pid,(char *)NULL);
        perror("tree IPC launch"); _exit(125);
    }
    /* Create the socket after fork: the only route to the peer is SCM_RIGHTS.
     * The connection identifies its creator, the message its actual sender. */
    int pair[2],one=1;
    assert(!close(channel[1]) && !socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair));
    assert(!setsockopt(pair[0],SOL_SOCKET,SO_PASSCRED,&one,sizeof(one)));
    md_test_send_fd(channel[0],pair[1],0);
    assert(!close(pair[1]) && !close(channel[0]));
    pid_t sender;
    struct iovec data={&sender,sizeof(sender)};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(struct ucred))]; } control={0};
    struct msghdr message={.msg_iov=&data,.msg_iovlen=1,.msg_control=control.bytes,.msg_controllen=sizeof(control)};
    /* EVENT_WAIT: peer exit releases the channel; the fixture bounds a stalled launch. */
    ssize_t size=recvmsg(pair[0],&message,MSG_WAITALL);
    assert(!close(pair[0]));
    int status;
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    assert(size==sizeof(sender) && !(message.msg_flags&MSG_CTRUNC));
    struct cmsghdr *header=CMSG_FIRSTHDR(&message);
    assert(header && header->cmsg_level==SOL_SOCKET && header->cmsg_type==SCM_CREDENTIALS
        && header->cmsg_len==CMSG_LEN(sizeof(struct ucred)));
    struct ucred actual;
    memcpy(&actual,CMSG_DATA(header),sizeof(actual));
    assert(actual.pid==sender && actual.uid==getuid() && actual.gid==getgid());
    assert(sender!=owner && (runtime ? sender!=child : sender==child));
    return 0;
}

static int tree_host_view(const char *expected) {
    static const char *const names[]={"mnt","user","uts","ipc","net","pid","pid_for_children","cgroup","time"};
    char *text=NULL;
    size_t size=0;
    FILE *view=open_memstream(&text,&size);
    if (!view) return 1;
    for (unsigned i=0;i<sizeof(names)/sizeof(*names);++i) {
        char path[64];
        snprintf(path,sizeof(path),"/proc/self/ns/%s",names[i]);
        struct stat st;
        fprintf(view,"%s=",names[i]);
        if (stat(path,&st)) fprintf(view,"-%d",errno);
        else fprintf(view,"%llu:%llu",(unsigned long long)st.st_dev,(unsigned long long)st.st_ino);
        int fd=open(path,O_RDONLY|O_CLOEXEC);
        if (fd<0) fprintf(view,"/-%d ",errno);
        else {
            if (fstat(fd,&st) || close(fd)) return 1;
            fprintf(view,"/%llu:%llu ",(unsigned long long)st.st_dev,(unsigned long long)st.st_ino);
        }
    }
    const char *const maps[]={"/proc/self/uid_map","/proc/thread-self/gid_map","/proc/self/setgroups"};
    for (unsigned i=0;i<sizeof(maps)/sizeof(*maps);++i) {
        int fd=open(maps[i],O_RDONLY|O_CLOEXEC);
        fprintf(view,"map%u=%d ",i,fd<0 ? -errno : 0);
        if (fd>=0 && close(fd)) return 1;
    }
    FILE *status=fopen("/proc/self/status","r");
    if (!status) return 1;
    char line[256];
    while (fgets(line,sizeof(line),status))
        if (!strncmp(line,"Cap",3)) fprintf(view,"%.*s ",(int)strcspn(line,"\n"),line);
    if (ferror(status) || fclose(status)) return 1;
    for (unsigned i=0;i<=CAP_LAST_CAP;++i) {
        int result=prctl(PR_CAPBSET_READ,(unsigned long)i,0,0,0);
        fprintf(view,"%d,",result<0 ? -errno : result);
    }
    if (ferror(view) || fclose(view) || !size) return 1;
    int failed=expected && strcmp(text,expected);
    if (failed) fprintf(stderr,"native: %s\ntree: %s\n",expected,text);
    if (!expected) puts(text);
    free(text);
    return failed;
}

static int tree_socket_exchange(int type,int abstract,int *denial) {
    struct sockaddr_un address={.sun_family=AF_UNIX,.sun_path="tree.socket"}, actual;
    socklen_t length=offsetof(struct sockaddr_un,sun_path)+sizeof("tree.socket");
    if (abstract) {
        /* Let the kernel allocate an abstract name. The returned address is
         * binary and is passed back to connect with its exact length. */
        length=offsetof(struct sockaddr_un,sun_path);
    }
    int server=socket(AF_UNIX,type|SOCK_CLOEXEC,0),client=socket(AF_UNIX,type|SOCK_CLOEXEC,0);
    if (server<0 || client<0) { perror("host socket"); return 2; }
    if (bind(server,(void *)&address,length)) {
        if (abstract || (errno!=EACCES && errno!=EPERM)) { perror("host socket bind"); return 2; }
        *denial=errno;
        return close(client) || close(server);
    }
    socklen_t size=sizeof(actual);
    if (getsockname(server,(void *)&actual,&size) || size>sizeof(actual)
            || (abstract ? size<=length+1 || actual.sun_path[0] || actual.sun_family!=AF_UNIX
                : size!=length || memcmp(&actual,&address,length))) return 3;
    if (type==SOCK_STREAM && listen(server,1)) return 4;
    if (connect(client,(void *)&actual,size)) { perror("host socket connect"); return 5; }
    int receiver=type==SOCK_STREAM ? accept4(server,NULL,NULL,SOCK_CLOEXEC) : server;
    if (receiver<0 || (!abstract && unlink(address.sun_path))) return 6;
    char sent='x',received=0;
    struct iovec output={&sent,1},input={&received,1};
    struct msghdr send={.msg_iov=&output,.msg_iovlen=1},recv={.msg_iov=&input,.msg_iovlen=1};
    if (sendmsg(client,&send,0)!=1 || recvmsg(receiver,&recv,MSG_DONTWAIT)!=1 || received!=sent) return 7;
    if (close(client) || (receiver!=server && close(receiver)) || close(server)) return 8;
    return 0;
}

static int tree_host_socket(const char *directory,const char *expected) {
    if (chdir(directory)) return 1;
    const int types[]={SOCK_STREAM,SOCK_DGRAM};
    int denials[2]={0};
    for (unsigned i=0;i<2;++i) {
        for (int abstract=0;abstract<=1;++abstract) {
            int error=tree_socket_exchange(types[i],abstract,&denials[i]);
            if (error) return error;
        }
    }
    char result[64];
    snprintf(result,sizeof(result),"path-bind stream=%d dgram=%d",denials[0],denials[1]);
    if (!expected) puts(result);
    else if (strcmp(expected,result)) {
        fprintf(stderr,"native: %s\ntree: %s\n",expected,result); return 9;
    }
    return 0;
}

enum { TREE_UID=31871, TREE_GID=31872 };
static int tree_write_map(const char *path,const char *text) {
    int fd=open(path,O_WRONLY|O_CLOEXEC);
    if (fd<0) { perror(path); return 1; }
    ssize_t size=(ssize_t)strlen(text);
    if (write(fd,text,(size_t)size)!=size) { perror(path); close(fd); return 1; }
    return close(fd);
}

static int tree_map_ids(uid_t uid,gid_t gid) {
    char user[64],group[64];
    snprintf(user,sizeof(user),"%u %u 1\n",TREE_UID,uid);
    snprintf(group,sizeof(group),"%u %u 1\n",TREE_GID,gid);
    return tree_write_map("/proc/self/uid_map",user)
        || tree_write_map("/proc/self/setgroups","deny\n")
        || tree_write_map("/proc/self/gid_map",group)
        || getuid()!=TREE_UID || getgid()!=TREE_GID;
}

static int check_owner(const char *what,uid_t uid,gid_t gid,uid_t expected,gid_t group) {
    if (uid==expected && gid==group) return 0;
    fprintf(stderr,"%s: %u:%u expected %u:%u\n",what,uid,gid,expected,group);
    return 1;
}

static int check_peer_groups(int socket,const gid_t *original,int count,gid_t gid,gid_t visible) {
    socklen_t bytes=count*sizeof(gid_t),size=bytes;
    gid_t *groups=calloc(count ? count : 1,sizeof(*groups));
    assert(groups && !getsockopt(socket,SOL_SOCKET,SO_PEERGROUPS,groups,&size) && size==bytes);
    int failed=0;
    for (int i=0;i<count;++i) {
        gid_t expected=original[i]==gid ? visible : 65534;
        if (groups[i]!=expected) {
            fprintf(stderr,"SO_PEERGROUPS[%d]: %u expected %u\n",i,groups[i],expected);
            failed=1;
            break;
        }
    }
    if (count) {
        size=bytes-1;
        assert(getsockopt(socket,SOL_SOCKET,SO_PEERGROUPS,groups,&size)==-1 && errno==ERANGE && size==bytes);
    }
    free(groups);
    return failed;
}

static int tree_send_identity(int pair[2],int batch) {
    char byte='u';
    struct iovec data={&byte,1};
    struct ucred self={.pid=getpid(),.uid=getuid(),.gid=getgid()};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(self))]; } control={0};
    struct mmsghdr packets[2]={{.msg_hdr={.msg_iov=&data,.msg_iovlen=1,
        .msg_control=control.bytes,.msg_controllen=sizeof(control)}}};
    struct msghdr *message=&packets[0].msg_hdr;
    struct cmsghdr *header=CMSG_FIRSTHDR(message);
    *header=(struct cmsghdr){.cmsg_level=SOL_SOCKET,.cmsg_type=SCM_CREDENTIALS,.cmsg_len=CMSG_LEN(sizeof(self))};
    memcpy(CMSG_DATA(header),&self,sizeof(self));
    /* An unmapped second sender cannot undo or replay the first delivery. */
    _Alignas(struct cmsghdr) char invalid[sizeof(control)];
    memcpy(invalid,control.bytes,sizeof(invalid));
    packets[1]=packets[0];
    packets[1].msg_hdr.msg_control=invalid;
    struct ucred unmapped=self;
    ++unmapped.uid;
    memcpy(CMSG_DATA(CMSG_FIRSTHDR(&packets[1].msg_hdr)),&unmapped,sizeof(unmapped));
    if ((batch ? sendmmsg(pair[0],packets,2,MSG_DONTWAIT) : sendmsg(pair[0],message,MSG_DONTWAIT))!=1) {
        perror(batch ? "sendmmsg SCM_CREDENTIALS" : "sendmsg SCM_CREDENTIALS");
        return 1;
    }
    assert(!batch || (packets[0].msg_len==1 && packets[1].msg_len==0));
    assert(!memcmp(CMSG_DATA(header),&self,sizeof(self)));
    assert(sendmsg(pair[0],&packets[1].msg_hdr,MSG_DONTWAIT)==-1 && errno==EINVAL);
    memset(control.bytes,0,sizeof(control));
    byte=0;
    assert(recvmsg(pair[1],message,MSG_DONTWAIT)==1 && byte=='u' && !(message->msg_flags&MSG_CTRUNC));
    assert(header->cmsg_level==SOL_SOCKET && header->cmsg_type==SCM_CREDENTIALS
        && header->cmsg_len==CMSG_LEN(sizeof(self)));
    struct ucred actual;
    memcpy(&actual,CMSG_DATA(header),sizeof(actual));
    assert(actual.pid==self.pid);
    assert(recv(pair[1],&byte,1,MSG_DONTWAIT)==-1 && errno==EAGAIN);
    return check_owner("explicit SCM_CREDENTIALS",actual.uid,actual.gid,self.uid,self.gid);
}

static void tree_shared_root(const char *name,const struct stat *initial,int clone3) {
    pid_t observer=fork();
    assert(observer>=0);
    int status;
    if (!observer) {
        int pair[2];
        assert(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair));
        struct clone_args args={.flags=CLONE_FS,.exit_signal=SIGCHLD};
        pid_t peer=clone3 ? syscall(SYS_clone3,&args,CLONE_ARGS_SIZE_VER0)
            : syscall(SYS_clone,CLONE_FS|SIGCHLD,0,0,0,0);
        assert(peer>=0);
        char byte;
        if (!peer) {
            assert(!close(pair[0]) && !chroot("/proc/self/fdinfo"));
            /* Keep the proc owner alive through the other task's lookup. */
            assert(write(pair[1],"r",1)==1 && read(pair[1],&byte,1)==0);
            _exit(0);
        }
        assert(!close(pair[1]) && read(pair[0],&byte,1)==1 && byte=='r');
        assert(unlinkat(AT_FDCWD,name,0)==-1 && errno==EACCES);
        assert(!close(pair[0]));
        assert(waitpid(peer,&status,0)==peer && WIFEXITED(status) && !WEXITSTATUS(status));
        _exit(0);
    }
    assert(waitpid(observer,&status,0)==observer && WIFEXITED(status) && !WEXITSTATUS(status));
    struct stat after;
    assert(!stat(name,&after) && after.st_ino==initial->st_ino && after.st_dev==initial->st_dev);
}

static int tree_owner_view(const char *directory) {
    uid_t uid=getuid();
    gid_t gid=getgid();
    assert(!chdir(directory));
    char name[]="owner.XXXXXX";
    int fd=mkstemp(name);
    struct stat initial;
    assert(fd>=0 && !fstat(fd,&initial) && initial.st_uid==uid);
    tree_shared_root(name,&initial,0);
    tree_shared_root(name,&initial,1);
    const struct timespec times[2]={{.tv_nsec=UTIME_OMIT},{.tv_sec=1700000000}};
    assert(!syscall(SYS_utimensat,fd,NULL,times,0));
    int pair[2],one=1;
    assert(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0,pair));
    assert(!setsockopt(pair[1],SOL_SOCKET,SO_PASSCRED,&one,sizeof(one)));
    int count=getgroups(0,NULL);
    assert(count>=0);
    gid_t *groups=calloc(count ? count : 1,sizeof(*groups));
    socklen_t bytes=count*sizeof(*groups);
    assert(groups && !getsockopt(pair[1],SOL_SOCKET,SO_PEERGROUPS,groups,&bytes) && bytes==count*sizeof(*groups));
    int owner_result=fchown(fd,uid,(gid_t)-1),owner_errno=errno;
    /* Identical messages sent before unshare must be projected at receipt. */
    for (int i=0;i<3;++i) md_test_send_fd(pair[0],fd,0);
    int failed=0;
    for (int step=0;step<3;++step) {
        if (step==1) assert(!unshare(CLONE_NEWUSER));
        if (step==2) assert(!tree_map_ids(uid,gid));
        uid_t user=step==0 ? uid : step==1 ? 65534 : TREE_UID;
        gid_t group=step==0 ? gid : step==1 ? 65534 : TREE_GID;
        gid_t file_group=!step ? initial.st_gid : initial.st_gid==gid ? group : 65534;
        failed|=check_owner("real IDs",getuid(),getgid(),user,group);
        failed|=check_owner("effective IDs",geteuid(),getegid(),user,group);
        struct stat st;
        assert(!stat(name,&st) && st.st_ino==initial.st_ino);
        failed|=check_owner("stat",st.st_uid,st.st_gid,user,file_group);
        assert(!fstat(fd,&st) && st.st_ino==initial.st_ino);
        failed|=check_owner("fstat",st.st_uid,st.st_gid,user,file_group);
        assert(!syscall(SYS_newfstatat,fd,"",&st,AT_EMPTY_PATH)
            && st.st_ino==initial.st_ino && st.st_mtim.tv_sec==times[1].tv_sec);
        failed|=check_owner("fstatat",st.st_uid,st.st_gid,user,file_group);
        struct md_statx sx;
        assert(!syscall(SYS_statx,fd,"",AT_EMPTY_PATH,STATX_BASIC_STATS,&sx) && sx.stx_ino==initial.st_ino);
        failed|=check_owner("statx",sx.stx_uid,sx.stx_gid,user,file_group);
        struct ucred peer;
        socklen_t size=sizeof(peer);
        assert(!getsockopt(pair[1],SOL_SOCKET,SO_PEERCRED,&peer,&size) && size==sizeof(peer));
        assert(peer.pid==getpid());
        failed|=check_owner("SO_PEERCRED",peer.uid,peer.gid,user,group);
        if (step) failed|=check_peer_groups(pair[1],groups,count,gid,group);
        char byte;
        struct iovec data={&byte,1};
        union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(peer))+CMSG_SPACE(sizeof(int))]; } control={0};
        struct mmsghdr batch={.msg_hdr={.msg_iov=&data,.msg_iovlen=1,.msg_control=control.bytes,
            .msg_controllen=sizeof(control)}};
        struct msghdr *message=&batch.msg_hdr;
        int flags=MSG_DONTWAIT|MSG_CMSG_CLOEXEC;
        if (step==1) assert(recvmmsg(pair[1],&batch,1,flags,NULL)==1 && batch.msg_len==1);
        else assert(recvmsg(pair[1],message,flags)==1);
        assert(!(message->msg_flags&MSG_CTRUNC));
        struct cmsghdr *header=CMSG_FIRSTHDR(message);
        assert(byte==MD_TEST_FD_BYTE && header && header->cmsg_level==SOL_SOCKET && header->cmsg_type==SCM_CREDENTIALS
            && header->cmsg_len==CMSG_LEN(sizeof(peer)));
        memcpy(&peer,CMSG_DATA(header),sizeof(peer));
        assert(peer.pid==getpid());
        failed|=check_owner("SCM_CREDENTIALS",peer.uid,peer.gid,user,group);
        header=CMSG_NXTHDR(message,header);
        assert(header && header->cmsg_level==SOL_SOCKET && header->cmsg_type==SCM_RIGHTS
            && header->cmsg_len==CMSG_LEN(sizeof(int)));
        int received;
        memcpy(&received,CMSG_DATA(header),sizeof(received));
        assert(received!=fd && fcntl(received,F_GETFD)==FD_CLOEXEC);
        assert(!fstat(received,&st) && st.st_dev==initial.st_dev && st.st_ino==initial.st_ino);
        failed|=check_owner("SCM_RIGHTS",st.st_uid,st.st_gid,user,file_group);
        assert(!close(received));
    }
    free(groups);
    failed|=tree_send_identity(pair,0);
    failed|=tree_send_identity(pair,1);
    assert(fchown(fd,TREE_UID,(gid_t)-1)==owner_result && (!owner_result || errno==owner_errno));
    assert(fchownat(AT_FDCWD,name,TREE_UID+1,(gid_t)-1,0)==-1 && errno==EINVAL);
    assert(!unlink(name) && !close(fd) && !close(pair[0]) && !close(pair[1]));
    return failed;
}

static int tree_join_image(void) {
    if (getuid()!=TREE_UID || geteuid()!=TREE_UID || getgid()!=TREE_GID || getegid()!=TREE_GID)
        return 14;
    if (getauxval(AT_UID)!=TREE_UID || getauxval(AT_EUID)!=TREE_UID ||
            getauxval(AT_GID)!=TREE_GID || getauxval(AT_EGID)!=TREE_GID) return 15;
    if (setuid(TREE_UID+1)!=-1 || errno!=EINVAL) return 16;
    return 0;
}

static int tree_namespace_join(const char *program) {
    const char name[]="tree-joined";
    char initial[128],current[128];
    uid_t uid=getuid();
    gid_t gid=getgid();
    if (gethostname(initial,sizeof(initial))) return 1;
    int channel[2];
    if (socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,channel)) return 2;
    pid_t child=fork();
    if (child<0) return 3;
    char byte;
    if (!child) {
        close(channel[0]);
        if (unshare(CLONE_NEWUSER|CLONE_NEWUTS) || tree_map_ids(uid,gid) || sethostname(name,sizeof(name)-1)
                || write(channel[1],"r",1)!=1) _exit(4);
        /* EVENT_WAIT: keep the target alive through both join attempts. */
        _exit(read(channel[1],&byte,1)!=0);
    }
    close(channel[1]);
    int result=5;
    /* EVENT_WAIT: the target publishes its two logical namespaces first. */
    if (read(channel[0],&byte,1)!=1 || byte!='r') goto done;
    int fd=syscall(SYS_pidfd_open,child,0);
    if (fd<0) { perror("pidfd_open"); goto done; }
    int logical=CLONE_NEWUSER|CLONE_NEWUTS;
    /* IPC is still owned by the initial user namespace. A candidate with
     * capabilities in the child's user namespace cannot join it. */
    if (setns(fd,logical|CLONE_NEWIPC)!=-1 || errno!=EPERM) {
        fprintf(stderr,"tree mixed setns: expected EPERM, errno=%d\n",errno); result=6;
    } else if (getuid()!=uid || getgid()!=gid || gethostname(current,sizeof(current))
            || strcmp(initial,current)) result=7;
    else if (setns(fd,logical)) { perror("tree logical setns"); result=8; }
    else if (getuid()!=TREE_UID || getgid()!=TREE_GID || gethostname(current,sizeof(current))
            || strcmp(name,current)) result=9;
    else if (setns(fd,CLONE_NEWIPC)!=-1 || errno!=EPERM) {
        fprintf(stderr,"tree inherited setns: expected EPERM, errno=%d\n",errno); result=10;
    } else if (setns(fd,CLONE_NEWUSER)!=-1 || errno!=EINVAL) result=11;
    else result=0;
    close(fd);
done:
    close(channel[0]);
    int status;
    if (waitpid(child,&status,0)!=child || !WIFEXITED(status) || WEXITSTATUS(status)) return 12;
    if (result) return result;
    /* The joined memberships must survive both target exit and image replacement. */
    execl(program,program,"tree-join-image",(char *)NULL);
    perror("tree joined exec"); return 13;
}

/* One transition needs both group selectors. unshare changes the caller's
 * user namespace but only its children's PID namespace; clone3 changes
 * both for the child without altering either identity of the caller. */
static void tree_pid_view(int clone3) {
    uid_t uid=getuid();
    pid_t self=syscall(SYS_getpid),child;
    unsigned flags=CLONE_NEWUSER|CLONE_NEWPID;
    if (clone3) {
        struct clone_args args={.flags=flags,.exit_signal=SIGCHLD};
        child=syscall(SYS_clone3,&args,CLONE_ARGS_SIZE_VER0);
    } else {
        assert(!unshare(flags));
        child=fork();
    }
    assert(child>=0);
    if (!child) _exit(syscall(SYS_getpid)!=1 || getuid()!=65534 || getegid()!=65534);
    int status;
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    assert(syscall(SYS_getpid)==self && getuid()==(clone3 ? uid : 65534));
}

static int tree_namespace_transition(void) {
    pid_t probe=fork();
    assert(probe>=0);
    if (!probe) { tree_pid_view(1); tree_pid_view(0); _exit(0); }
    int status;
    assert(waitpid(probe,&status,0)==probe && WIFEXITED(status) && !WEXITSTATUS(status));
    struct stat before,after,owned;
    int native=stat("/proc/self/ns/mnt",&before), error=errno;
    if (unshare(CLONE_NEWUSER|CLONE_NEWUTS)) return 1;
    int next=stat("/proc/self/ns/mnt",&after), next_error=errno;
    if (native!=next || (native ? error!=next_error
            : before.st_dev!=after.st_dev || before.st_ino!=after.st_ino)) return 2;
    const char first[]="tree-first",second[]="tree-second";
    char current[128];
    if (sethostname(first,sizeof(first)-1)) return 3;
    int original=open("/proc/self/ns/uts",O_RDONLY|O_CLOEXEC);
    int fd=dup(original);
    if (fd<0 || close(original) || fstat(fd,&owned) || stat("/proc/self/ns/uts",&after)
            || owned.st_dev!=after.st_dev || owned.st_ino!=after.st_ino) return 3;
    if (unshare(CLONE_NEWUTS) || sethostname(second,sizeof(second)-1)
            || stat("/proc/self/ns/uts",&before) || before.st_ino==owned.st_ino
            || fstat(fd,&after) || after.st_ino!=owned.st_ino) return 4;
    if (setns(fd,CLONE_NEWIPC)!=-1 || errno!=EINVAL || stat("/proc/self/ns/uts",&after)
            || after.st_ino!=before.st_ino || gethostname(current,sizeof(current))
            || strcmp(current,second)) return 5;
    if (setns(fd,0) || close(fd) || stat("/proc/self/ns/uts",&after)
            || after.st_dev!=owned.st_dev || after.st_ino!=owned.st_ino
            || gethostname(current,sizeof(current)) || strcmp(current,first)) return 6;
    return 0;
}

static int tree_image(char **argv,int native) {
    if (getauxval(MD_AT_COOPERATIVE)) return 79;
    struct stat original,active;
    if (strcmp(argv[0],"tree-image") || stat(argv[2],&original) || stat("/proc/self/exe",&active)) return 80;
    /* Only Tree projects the loaded image into proc. Native exposes the
     * real bootstrap even after replacing the image via an unlinked FD. */
    int projected=original.st_dev==active.st_dev && original.st_ino==active.st_ino;
    if (projected==native) return 80;
    const char *name=(const char *)getauxval(AT_EXECFN);
    if (!name || strcmp(name,argv[3])) return 81;
    if (native) return 42;
    char prefix[sizeof("tree-image")];
    int fd=open("/proc/self/cmdline",O_RDONLY|O_CLOEXEC);
    if (fd<0) { perror("tree cmdline"); return 82; }
    if ((fcntl(fd,F_GETFL)&O_ACCMODE)!=O_RDONLY || read(fd,prefix,sizeof(prefix))!=sizeof(prefix)
            || memcmp(prefix,"tree-image",sizeof(prefix)) || close(fd)) return 82;
    unsigned long pair[2];
    fd=open("/proc/self/auxv",O_RDONLY|O_CLOEXEC);
    if (fd<0) { perror("tree auxv"); return 83; }
    do {
        if (read(fd,pair,sizeof(pair))!=sizeof(pair)) return 84;
    } while (pair[0] && pair[0]!=AT_EXECFN);
    if (close(fd) || !pair[0] || pair[1]!=(uintptr_t)name) return 85;
    return 42;
}

static int tree_exec(char *program,const char *scratch,char *check) {
    if (getauxval(MD_AT_COOPERATIVE)) return 79;
    int dir=open(scratch,O_DIRECTORY|O_RDONLY|O_CLOEXEC);
    if (dir<0 || chdir("/") || unsetenv("TMPDIR") || unsetenv("XDG_RUNTIME_DIR")
            || unsetenv("XDG_CACHE_HOME")) return 86;
    for (int by_fd=0;by_fd<2;++by_fd) {
        if (symlinkat(program,dir,"image")) return 87;
        int fd=dir;
        if (by_fd) {
            fd=openat(dir,"image",O_PATH|O_CLOEXEC);
            if (fd<0 || unlinkat(dir,"image",0) || symlinkat("/dev/null",dir,"image")) return 88;
            struct stat replacement;
            if (fstatat(dir,"image",&replacement,0) || !S_ISCHR(replacement.st_mode)) return 89;
        }
        pid_t child=fork();
        if (!child) {
            char invocation[64];
            snprintf(invocation,sizeof(invocation),"/dev/fd/%d%s",fd,by_fd ? "" : "/image");
            char *args[]={"tree-image",check,program,invocation,NULL};
            syscall(SYS_execveat,fd,by_fd ? "" : "image",args,environ,by_fd ? AT_EMPTY_PATH : 0);
            perror("tree execveat"); _exit(90);
        }
        int status;
        if (child<0 || waitpid(child,&status,0)!=child || !WIFEXITED(status)) return 91;
        if (by_fd && close(fd)) return 92;
        if (unlinkat(dir,"image",0)) return 93;
        if (WEXITSTATUS(status)!=42) {
            fprintf(stderr,"tree execveat by_fd=%d status=%d\n",by_fd,WEXITSTATUS(status));
            return 94;
        }
    }
    return close(dir)!=0;
}

int md_test_client_tree(int argc,char **argv) {
    if (argc==3 && !strcmp(argv[1],"tree-owner-view")) return tree_owner_view(argv[2]);
    if ((argc==2 || argc==4) && !strcmp(argv[1],"tree-ipc")) return tree_ipc(argv[0],argc==4 ? argv+2 : NULL);
    if (argc==3 && !strcmp(argv[1],"tree-ipc-peer")) return tree_ipc_peer((pid_t)atoi(argv[2]));
    if ((argc==2 || argc==3) && !strcmp(argv[1],"tree-host-view")) return tree_host_view(argv[2]);
    if (argc==2 && !strcmp(argv[1],"tree-namespace-transition")) return tree_namespace_transition();
    if (argc==2 && !strcmp(argv[1],"tree-namespace-join")) return tree_namespace_join(argv[0]);
    if (argc==2 && !strcmp(argv[1],"tree-join-image")) return tree_join_image();
    if ((argc==3 || argc==4) && !strcmp(argv[1],"tree-host-socket")) return tree_host_socket(argv[2],argv[3]);
    if (argc==3 && !strcmp(argv[1],"tree-exec")) return tree_exec(argv[0],argv[2],"tree-check-image");
    if (argc==3 && !strcmp(argv[1],"tree-native-exec")) return tree_exec(argv[0],argv[2],"tree-native-image");
    if (argc==4 && !strcmp(argv[1],"tree-check-image")) return tree_image(argv,0);
    if (argc==4 && !strcmp(argv[1],"tree-native-image")) return tree_image(argv,1);
    return 125;
}
