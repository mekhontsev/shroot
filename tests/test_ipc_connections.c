#define _GNU_SOURCE
#include "ipc_credentials.h"
#include "fd_bundle.h"
#include "fs_wire.h"
#include "storage_database.h"
#include "test_child.h"
#include "test_format.h"
#include "test_fd_rights.h"
#include "test_sql_plan.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static struct md_fs_result request(struct md_ipc_credentials *owner, unsigned operation,
        int fd, int second, const char *name, long result) {
    struct md_identity identity=md_identity_new(0,0);
    struct md_fs_request q={.operation=MD_FS_IPC,.flags=operation,.directory={fd,second},
        .peer=getpid(),.path={name,NULL},.offset=result};
    struct md_fs_result out;
    md_ipc_credentials_execute(owner,&identity,NULL,&q,&out,NULL);
    md_identity_release(&identity); return out;
}
static struct md_ipc_connection connection(struct md_ipc_credentials *owner, int fd) {
    struct md_ipc_connection out;
    assert(!md_ipc_credentials_connection(owner,fd,&out)); return out;
}
static void selected(struct md_ipc_credentials *owner, int fd, enum md_ipc_ancillary_transport expected) {
    struct md_ipc_binding binding={0}, retained={0};
    assert(!md_ipc_credentials_bind(owner,fd,&binding) && binding.transport==expected);
    assert(!md_ipc_binding_copy(&retained,&binding));
    md_ipc_binding_release(&binding);
    assert(retained.transport==expected); md_ipc_binding_release(&retained);
}
static void same(struct md_ipc_connection a, struct md_ipc_connection b, unsigned opposite) {
    assert(a.side==(b.side^opposite) && !memcmp(a.link,b.link,sizeof(a.link)));
}
static void unavailable(struct md_ipc_credentials *owner, int fd, int error) {
    struct md_ipc_connection out, before;
    memset(&out,0xab,sizeof(out)); before=out;
    assert(md_ipc_credentials_connection(owner,fd,&out)==error && !memcmp(&out,&before,sizeof(out)));
}
static int token(struct md_ipc_credentials *owner, int fd) {
    struct md_fs_result out=request(owner,MD_IPC_MESSAGE_CREATE,fd,-1,NULL,getpid());
    assert(!out.error && out.fd>=0); return out.fd;
}
static void token_check(struct md_ipc_credentials *owner, int fd, int value, pid_t pid, int error) {
    struct md_fs_result out=request(owner,MD_IPC_MESSAGE_READ,fd,value,NULL,0);
    assert(out.error==error);
    if (!error) { assert(out.fd>=0 && out.position==pid && !out.info.uid && !out.info.gid); assert(!close(out.fd)); }
    else assert(out.fd==-1);
}
static int observed_right=-1;
static unsigned rights_peeks;
long __real_md_fs_peek_fds(int,void *,size_t,int *,unsigned,unsigned *);
long __wrap_md_fs_peek_fds(int fd,void *data,size_t size,int *fds,unsigned capacity,unsigned *count) {
    if (fd==observed_right) ++rights_peeks;
    return __real_md_fs_peek_fds(fd,data,size,fds,capacity,count);
}
static void unrelated_right(struct md_ipc_credentials *owner,int receiver,int payload) {
    int pair[2];
    assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair));
    md_test_send_fd(pair[0],payload,MSG_DONTWAIT);
    observed_right=pair[1]; rights_peeks=0;
    token_check(owner,receiver,pair[1],0,-ENODATA);
    observed_right=-1;
    assert(!rights_peeks && "non-bundle classification must not import SCM_RIGHTS");
    int offset=0;
    assert(!setsockopt(pair[1],SOL_SOCKET,SO_PEEK_OFF,&offset,sizeof(offset)));
    token_check(owner,receiver,pair[1],0,-ENODATA);
    char peek;
    assert(recv(pair[1],&peek,1,MSG_DONTWAIT|MSG_PEEK)==1 && peek==MD_TEST_FD_BYTE);
    int original=md_test_receive_fd(pair[1],MSG_DONTWAIT|MSG_CMSG_CLOEXEC);
    struct stat a,b;
    assert(!fstat(original,&a) && !fstat(payload,&b) && a.st_dev==b.st_dev && a.st_ino==b.st_ino);
    assert(!close(original) && !close(pair[0]) && !close(pair[1]));
}
void test_ipc_store_cleanup(const char *store) {
    char path[PATH_MAX]; test_format(path,sizeof(path),"%s/ipc",store);
    int dir=open(path,O_RDONLY|O_CLOEXEC|O_DIRECTORY); assert(dir>=0);
    const char *files[]={"credentials.db","credentials.db-wal","credentials.db-shm","gate","live"};
    for (unsigned i=0;i<sizeof(files)/sizeof(*files);++i) assert(!unlinkat(dir,files[i],0) || errno==ENOENT);
    assert(!close(dir) && !rmdir(path));
}
static void user_namespaces(struct md_ipc_credentials *owner) {
    struct md_identity parent=md_identity_new(1000,2000), child=md_identity_copy(&parent);
    uint32_t groups[]={2000,2001,3000};
    assert(!md_identity_groups(&parent,groups,3) && !md_identity_enter_user_namespace(&child,UINT64_MAX));
    struct md_user_authority authority={.caps=UINT64_MAX};
    struct md_id_extent users={0,1000,2}, gids={0,2000,2};
    assert(!md_user_namespace_map(child.user_namespace,0,&authority,&authority,&users,1));
    assert(!md_user_namespace_map(child.user_namespace,1,&authority,&authority,&gids,1));
    int pair[2]; assert(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair));
    struct md_fs_request q={.operation=MD_FS_IPC,.flags=MD_IPC_PAIR,
        .directory={pair[0],pair[1]},.peer=getpid()};
    struct md_fs_result out;
    md_ipc_credentials_execute(owner,&parent,NULL,&q,&out,NULL); assert(!out.error);
    struct { struct md_ipc_identity identity; uint32_t groups[3]; } peer;
    struct md_fs_output output={.data=&peer,.capacity=sizeof(peer)};
    q.operation=MD_FS_IPC_PEER; q.mode=1;
    md_ipc_credentials_execute(owner,&child,NULL,&q,&out,&output);
    assert(!out.error && out.size==sizeof(peer) && !peer.identity.uid && !peer.identity.gid
        && peer.identity.group_count==3 && peer.groups[0]==0 && peer.groups[1]==1 && peer.groups[2]==65534);
    md_ipc_credentials_execute(owner,&parent,NULL,&q,&out,&output);
    assert(!out.error && peer.identity.uid==1000 && peer.identity.gid==2000
        && !memcmp(peer.groups,groups,sizeof(groups)));
    q.operation=MD_FS_IPC; q.flags=MD_IPC_MESSAGE_CREATE; q.offset=getpid(); q.mode=0;
    md_ipc_credentials_execute(owner,&child,NULL,&q,&out,NULL); assert(!out.error && out.fd>=0);
    int token=out.fd;
    q.flags=MD_IPC_MESSAGE_READ; q.directory[0]=pair[1]; q.directory[1]=token;
    md_ipc_credentials_execute(owner,&parent,NULL,&q,&out,NULL);
    assert(!out.error && out.info.uid==1000 && out.info.gid==2000);
    assert(!close(out.fd));
    md_ipc_credentials_execute(owner,&child,NULL,&q,&out,NULL);
    assert(!out.error && !out.info.uid && !out.info.gid);
    assert(!close(out.fd));
    q.flags=MD_IPC_MESSAGE_CREATE; q.directory[0]=pair[0]; q.attributes.uid=2;
    md_ipc_credentials_execute(owner,&child,NULL,&q,&out,NULL); assert(out.error==-EINVAL && out.fd==-1);
    q.attributes.uid=1; child.caps.effective=0;
    md_ipc_credentials_execute(owner,&child,NULL,&q,&out,NULL); assert(out.error==-EPERM && out.fd==-1);
    q.attributes.uid=0;
    md_ipc_credentials_execute(owner,&child,NULL,&q,&out,NULL); assert(!out.error && out.fd>=0); assert(!close(out.fd));
    struct md_identity unmapped=md_identity_copy(&parent);
    assert(!md_identity_enter_user_namespace(&unmapped,UINT64_MAX));
    q.flags=MD_IPC_MESSAGE_SENDER;
    md_ipc_credentials_execute(owner,&unmapped,NULL,&q,&out,NULL); assert(!out.error && out.fd>=0);
    int implicit=out.fd;
    q.flags=MD_IPC_MESSAGE_READ; q.directory[0]=pair[1]; q.directory[1]=implicit;
    md_ipc_credentials_execute(owner,&parent,NULL,&q,&out,NULL);
    assert(!out.error && out.info.uid==1000 && out.info.gid==2000);
    assert(!close(out.fd));
    md_ipc_credentials_execute(owner,&unmapped,NULL,&q,&out,NULL);
    assert(!out.error && out.info.uid==65534 && out.info.gid==65534);
    assert(!close(out.fd));
    close(implicit); md_identity_release(&unmapped);
    close(token); close(pair[0]); close(pair[1]);
    md_identity_release(&parent); md_identity_release(&child);
    puts("PASS IPC namespace credentials: canonical snapshots, receiver-relative peers/groups/messages and unmapped/unauthorized sender rejection");
}
static void pid_namespaces(struct md_ipc_credentials *owner) {
    struct md_identity identity=md_identity_new(0,0);
    struct md_pid_namespace *parent=md_pid_namespace_new(NULL,NULL);
    struct md_pid_namespace *child=md_pid_namespace_new(parent,NULL);
    struct md_pid_namespace *other=md_pid_namespace_new(NULL,NULL);
    assert(parent && child && other);
    struct md_pid_identity *viewers[4]={0}, *sender=NULL;
    assert(!md_pid_identity_prepare(parent,&viewers[0])
        && !md_pid_identity_prepare(child,&viewers[1])
        && !md_pid_identity_prepare(other,&viewers[2])
        && !md_pid_identity_prepare(child,&sender));
    for (unsigned i=0;i<3;++i) assert(!md_pid_identity_publish(viewers[i],getpid()+i+1,getpid()+i+1));
    assert(!md_pid_identity_publish(sender,getpid(),getpid()));
    pid_t expected[]={md_pid_identity_number(sender,parent),md_pid_identity_number(sender,child),0,getpid()};
    int pair[2]; assert(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair));
    struct md_fs_request q={.operation=MD_FS_IPC,.flags=MD_IPC_PAIR,
        .directory={pair[0],pair[1]},.peer=getpid()};
    struct md_fs_result out;
    md_ipc_credentials_execute(owner,&identity,sender,&q,&out,NULL); assert(!out.error);
    /* A real number in the parent namespace, not allocated in the child's.
     * The native PID could itself coincide with a published child number. */
    assert(!md_pid_namespace_lookup(child,expected[0]));
    q.flags=MD_IPC_MESSAGE_CREATE; q.offset=expected[0];
    md_ipc_credentials_execute(owner,&identity,sender,&q,&out,NULL);
    assert(out.error==-ESRCH && out.fd==-1);
    q.offset=expected[1];
    md_ipc_credentials_execute(owner,&identity,sender,&q,&out,NULL); assert(!out.error && out.fd>=0);
    int token=out.fd;
    md_pid_identity_exit(sender); md_pid_identity_reap(sender); md_pid_identity_release(sender);
    /* A new native process with the same PID cannot retarget saved credentials. */
    assert(!md_pid_identity_prepare(child,&sender) && !md_pid_identity_publish(sender,getpid(),getpid()));
    assert(md_pid_identity_number(sender,child)!=expected[1]);
    for (unsigned i=0;i<4;++i) {
        struct md_ipc_identity peer;
        struct md_fs_output output={.data=&peer,.capacity=sizeof(peer)};
        q.operation=MD_FS_IPC_PEER; q.mode=0;
        md_ipc_credentials_execute(owner,&identity,viewers[i],&q,&out,&output);
        assert(!out.error && out.size==sizeof(peer) && peer.pid==expected[i]);
        q.operation=MD_FS_IPC; q.flags=MD_IPC_MESSAGE_READ;
        q.directory[0]=pair[1]; q.directory[1]=token;
        md_ipc_credentials_execute(owner,&identity,viewers[i],&q,&out,NULL);
        assert(!out.error && out.position==expected[i]);
        assert(!close(out.fd));
    }
    close(token); close(pair[0]); close(pair[1]);
    md_pid_identity_release(sender);
    for (unsigned i=0;i<3;++i) md_pid_identity_release(viewers[i]);
    md_pid_namespace_release(other); md_pid_namespace_release(child); md_pid_namespace_release(parent);
    md_identity_release(&identity);
    puts("PASS IPC PID credentials: connection/send snapshots, receiver-relative numbers, reaping and native PID reuse");
}
static void claimed_pid(struct md_ipc_credentials *owner) {
    int ready[2]; assert(!pipe(ready));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        close(ready[1]); char byte; assert(read(ready[0],&byte,1)==0); _exit(0);
    }
    close(ready[0]);
    struct md_identity identity=md_identity_new(0,0);
    struct md_pid_namespace *space=md_pid_namespace_new(NULL,NULL);
    struct md_pid_identity *sender=NULL, *subject=NULL;
    assert(space && !md_pid_identity_prepare(space,&sender)
        && !md_pid_identity_prepare(space,&subject));
    assert(!md_pid_identity_publish(sender,getpid(),getpid())
        && !md_pid_identity_publish(subject,child,child));
    pid_t logical=md_pid_identity_number(subject,space);
    int pair[2]; assert(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0,pair));
    assert(!request(owner,MD_IPC_PAIR,pair[0],pair[1],NULL,0).error);
    struct md_fs_request q={.operation=MD_FS_IPC,.flags=MD_IPC_MESSAGE_CREATE,
        .directory={pair[0],-1},.peer=getpid(),.offset=logical};
    struct md_fs_result out;
    identity.caps.effective&=~(UINT64_C(1)<<CAP_SYS_ADMIN);
    md_ipc_credentials_execute(owner,&identity,sender,&q,&out,NULL);
    assert(out.error==-EPERM && out.fd==-1);
    identity.caps.effective|=UINT64_C(1)<<CAP_SYS_ADMIN;
    struct md_identity nested=md_identity_copy(&identity);
    assert(!md_identity_enter_user_namespace(&nested,UINT64_MAX));
    struct md_user_authority authority={.caps=UINT64_MAX};
    struct md_id_extent map={0,0,1};
    assert(!md_user_namespace_map(nested.user_namespace,0,&authority,&authority,&map,1)
        && !md_user_namespace_map(nested.user_namespace,1,&authority,&authority,&map,1));
    md_ipc_credentials_execute(owner,&nested,sender,&q,&out,NULL);
    assert(out.error==-EPERM && out.fd==-1);
    md_identity_release(&nested);
    md_ipc_credentials_execute(owner,&identity,sender,&q,&out,NULL);
    assert(!out.error && out.fd>=0); int token=out.fd;
    q.offset=0;
    md_ipc_credentials_execute(owner,&identity,sender,&q,&out,NULL);
    assert(out.error==-ESRCH && out.fd==-1);
    struct ucred native={child,0,0}; struct md_ipc_claim claim;
    assert(!md_ipc_credentials_claim(&identity,NULL,getpid(),&native,&claim)
        && claim.native==child && claim.count==0); close(claim.pidfd);
    close(ready[1]); int status;
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    md_pid_identity_exit(subject); md_pid_identity_reap(subject);
    q.offset=logical;
    md_ipc_credentials_execute(owner,&identity,sender,&q,&out,NULL);
    assert(out.error==-ESRCH && out.fd==-1);
    for (unsigned i=0;i<2;++i) {
        q.flags=MD_IPC_MESSAGE_READ; q.directory[0]=pair[1]; q.directory[1]=token;
        md_ipc_credentials_execute(owner,&identity,i ? NULL : sender,&q,&out,NULL);
        assert(!out.error && out.position==(i ? child : logical) && out.fd>=0);
        struct pollfd p={out.fd,POLLIN,0}; assert(poll(&p,1,0)==1 && (p.revents&POLLIN));
        assert(!close(out.fd));
    }
    close(token); close(pair[0]); close(pair[1]);
    md_pid_identity_release(subject); md_pid_identity_release(sender);
    md_pid_namespace_release(space); md_identity_release(&identity);
    puts("PASS IPC claimed PID: namespace-owner capability, native/logical IDs, subject pidfd and queued exit snapshot");
}
static void paired(struct md_ipc_credentials *first, struct md_ipc_credentials *second,
        struct md_ipc_credentials *foreign, int type) {
    int sockets[2], native[2];
    assert(!socketpair(AF_UNIX,type|SOCK_CLOEXEC,0,sockets)
        && !socketpair(AF_UNIX,type|SOCK_CLOEXEC,0,native));
    unavailable(first,sockets[0],-ENODATA);
    assert(!request(first,MD_IPC_PAIR,sockets[0],sockets[1],NULL,0).error);
    struct md_ipc_connection a=connection(first,sockets[0]), b=connection(second,sockets[1]);
    same(a,b,1); unavailable(foreign,sockets[1],-ENODATA);
    int alias=fcntl(sockets[0],F_DUPFD_CLOEXEC,0); assert(alias>=0);
    same(a,connection(second,alias),0);
    md_test_send_fd(native[0],sockets[1],MSG_DONTWAIT);
    int imported=md_test_receive_fd(native[1],MSG_DONTWAIT|MSG_CMSG_CLOEXEC); same(b,connection(first,imported),0);
    unrelated_right(second,sockets[1],imported);
    for (unsigned i=0;i<2;++i) {
        int value=token(first,sockets[i]);
        token_check(second,sockets[i^1],value,getpid(),0);
        token_check(second,sockets[i^1],value,getpid(),0); // Peek must not consume association.
        token_check(second,sockets[i],value,0,-ENODATA);
        token_check(second,native[1],value,0,-ENODATA);
        token_check(foreign,sockets[i^1],value,0,-ENODATA);
        assert(!close(value));
    }
    assert(!close(sockets[0])); same(a,connection(second,alias),0);
    assert(!close(alias) && !close(sockets[1]) && !close(imported)
        && !close(native[0]) && !close(native[1]));
    printf("PASS IPC connection type=%d: opposite sides, dup/SCM aliases, directional credentials, peek and foreign/native rejection\n",type);
}
static int listener(int type, unsigned number, struct sockaddr_un *address, char *encoded, socklen_t *size) {
    int fd=socket(AF_UNIX,type|SOCK_CLOEXEC,0); assert(fd>=0);
    *address=(struct sockaddr_un){.sun_family=AF_UNIX};
    int n=test_format(address->sun_path+1,sizeof(address->sun_path)-1,"md-connection-%d-%u",getpid(),number);
    *size=(socklen_t)(offsetof(struct sockaddr_un,sun_path)+1+n);
    for (int i=0;i<=n;++i) {
        unsigned c=(unsigned char)address->sun_path[i];
        encoded[2*i]="0123456789abcdef"[c>>4]; encoded[2*i+1]="0123456789abcdef"[c&15];
    }
    encoded[2*(n+1)]=0;
    assert(!bind(fd,(void *)address,*size)); return fd;
}
static void listening(struct md_ipc_credentials *owner, int fd) {
    assert(!request(owner,MD_IPC_LISTEN_BEGIN,fd,-1,NULL,0).error);
    assert(!listen(fd,4));
    assert(!request(owner,MD_IPC_LISTEN_END,fd,-1,NULL,0).error);
}
static void accept_nonparticipants(struct md_ipc_credentials *owner) {
    int p[2]; assert(!pipe(p));
    assert(!request(owner,MD_IPC_ACCEPT,p[0],-1,NULL,0).error);
    assert(request(owner,MD_IPC_CONNECT_BEGIN,p[0],-1,NULL,0).error==-ENOTSOCK);
    assert(!close(p[0]) && !close(p[1]));
    int fd=socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0); assert(fd>=0);
    assert(!request(owner,MD_IPC_ACCEPT,fd,-1,NULL,0).error);
    unavailable(owner,fd,-ENODATA);
    assert(!close(fd));
    struct sockaddr_un address; socklen_t size; char name[217];
    fd=listener(SOCK_STREAM,199,&address,name,&size);
    listening(owner,fd);
    assert(!request(owner,MD_IPC_ACCEPT,fd,-1,NULL,0).error);
    unavailable(owner,fd,-ENODATA);
    assert(!close(fd));
    assert(request(owner,MD_IPC_ACCEPT,-1,-1,NULL,0).error==-EBADF);
}
static void independent(const char *store, struct md_ipc_credentials *first,
        struct md_ipc_credentials *second, int type, unsigned number,
        enum md_ipc_ancillary_transport offer, enum md_ipc_ancillary_transport expected) {
    struct sockaddr_un address; socklen_t size; char name[217];
    int fd=listener(type,number,&address,name,&size), control[2];
    listening(first,fd);
    assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,control));
    pid_t parent=getpid(), child=fork(); assert(child>=0);
    if (!child) {
        md_test_follow_parent(parent);
        assert(!close(fd) && !close(control[0]));
        md_ipc_credentials_close(first); md_ipc_credentials_close(second);
        struct md_ipc_credentials *owner=NULL;
        assert(!md_ipc_credentials_open(store,offer,&owner));
        int client=socket(AF_UNIX,type|SOCK_CLOEXEC,0); assert(client>=0);
        struct md_fs_result begun=request(owner,MD_IPC_CONNECT_BEGIN,client,-1,name,0);
        assert(!begun.error && begun.position==1); unavailable(owner,client,-ESTALE);
        assert(!connect(client,(void *)&address,size));
        assert(!request(owner,MD_IPC_CONNECT_END,client,-1,NULL,0).error);
        struct md_ipc_connection key=connection(owner,client);
        selected(owner,client,expected);
        int value=token(owner,client); md_test_send_fd(client,value,MSG_DONTWAIT); assert(!close(value));
        assert(send(control[1],&key,sizeof(key),MSG_NOSIGNAL)==sizeof(key));
        assert(!close(client) && !close(control[1]));
        md_ipc_credentials_close(owner); _exit(0);
    }
    assert(!close(control[1]));
    struct md_ipc_connection offered;
    /* EVENT_WAIT: child publishes its association and exits before accept;
     * the enclosing fixture alarm bounds failure. No metadata lock spans IO. */
    assert(recv(control[0],&offered,sizeof(offered),0)==sizeof(offered));
    int status; assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    int peer=accept4(fd,NULL,NULL,SOCK_CLOEXEC); assert(peer>=0);
    unavailable(second,peer,-ENODATA);
    assert(!request(second,MD_IPC_ACCEPT,peer,-1,NULL,0).error);
    same(offered,connection(first,peer),1);
    int alias=dup(peer); assert(alias>=0);
    assert(!request(first,MD_IPC_ACCEPT,alias,-1,NULL,0).error);
    same(offered,connection(second,alias),1);
    selected(second,alias,expected); assert(!close(alias));
    int value=md_test_receive_fd(peer,MSG_DONTWAIT|MSG_CMSG_CLOEXEC); token_check(first,peer,value,child,0);
    assert(!close(value) && !close(peer) && !close(fd) && !close(control[0]));
    printf("PASS IPC independent worker type=%d transport=%u: send before accept, sender exit, shared association and queued credentials\n",type,expected);
}
static void admission(struct md_ipc_credentials *owner, unsigned number, int tracked, int replaced) {
    struct sockaddr_un address; socklen_t size; char name[217];
    int fd=listener(SOCK_STREAM,number,&address,name,&size);
    if (tracked) listening(owner,fd); else assert(!listen(fd,4));
    int client=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0); assert(client>=0);
    struct md_fs_result begun=request(owner,MD_IPC_CONNECT_BEGIN,client,-1,name,0);
    assert(!begun.error && begun.position==tracked);
    if (replaced) listening(owner,fd);
    assert(!connect(client,(void *)&address,size));
    if (tracked) assert(!request(owner,MD_IPC_CONNECT_END,client,-1,NULL,0).error);
    unavailable(owner,client,tracked ? -ESTALE : -ENODATA);
    int peer=accept4(fd,NULL,NULL,SOCK_CLOEXEC); assert(peer>=0);
    assert(write(client,"n",1)==1);
    char byte; assert(read(peer,&byte,1)==1 && byte=='n');
    assert(!close(peer) && !close(client) && !close(fd));
}
static void native_listener_reuse(struct md_ipc_credentials *owner) {
    struct sockaddr_un address; socklen_t size; char name[217];
    int fd=listener(SOCK_STREAM,9,&address,name,&size); listening(owner,fd);
    int client=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0), control[2];
    assert(client>=0 && !socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,control));
    struct md_fs_result begun=request(owner,MD_IPC_CONNECT_BEGIN,client,-1,name,0);
    assert(!begun.error && begun.position==1 && !close(fd));
    pid_t parent=getpid(), child=fork(); assert(child>=0);
    if (!child) {
        md_test_follow_parent(parent);
        assert(!close(client) && !close(control[0]));
        md_ipc_credentials_close(owner);
        int native=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0); assert(native>=0);
        assert(!bind(native,(void *)&address,size) && !listen(native,1));
        assert(send(control[1],"r",1,MSG_NOSIGNAL)==1);
        int peer=accept4(native,NULL,NULL,SOCK_CLOEXEC); assert(peer>=0);
        char byte; assert(read(peer,&byte,1)==1 && byte=='n');
        assert(!close(peer) && !close(native) && !close(control[1])); _exit(0);
    }
    assert(!close(control[1]));
    /* EVENT_WAIT: replacement listener readiness and child exit; the enclosing
     * alarm bounds failure. No metadata lock spans these native operations. */
    char byte; assert(recv(control[0],&byte,1,0)==1 && byte=='r');
    assert(!connect(client,(void *)&address,size));
    assert(request(owner,MD_IPC_CONNECT_END,client,-1,NULL,0).error==-ESTALE);
    unavailable(owner,client,-ESTALE);
    assert(write(client,"n",1)==1);
    int status; assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    assert(!close(client) && !close(control[0]));
    puts("PASS IPC native listener replacement: real peer checked before connection publication; payload remains native");
}
static void queued_name_reuse(struct md_ipc_credentials *owner, int different) {
    struct sockaddr_un address, local; socklen_t size, local_size; char name[217], unused[217];
    int fd=listener(SOCK_STREAM,7+20*different,&address,name,&size); listening(owner,fd);
    struct sockaddr_un next; socklen_t next_size; char next_name[217]; int next_fd=-1;
    if (different) { next_fd=listener(SOCK_STREAM,10,&next,next_name,&next_size); listening(owner,next_fd); }
    int client=listener(SOCK_STREAM,8+20*different,&local,unused,&local_size);
    struct md_ipc_connection offered[2];
    for (unsigned i=0;i<2;++i) {
        if (i) {
            client=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0); assert(client>=0);
            assert(!bind(client,(void *)&local,local_size));
        }
        int use_next=different && i;
        struct md_fs_result begun=request(owner,MD_IPC_CONNECT_BEGIN,client,-1,use_next ? next_name : name,0);
        assert(!begun.error && begun.position==1 && !connect(client,
            (void *)(use_next ? &next : &address),use_next ? next_size : size));
        assert(!request(owner,MD_IPC_CONNECT_END,client,-1,NULL,0).error);
        offered[i]=connection(owner,client);
        char byte=(char)('0'+i); assert(write(client,&byte,1)==1 && !close(client));
    }
    for (unsigned i=0;i<2;++i) {
        int peer=accept4(different && i ? next_fd : fd,NULL,NULL,SOCK_CLOEXEC); assert(peer>=0);
        char byte; assert(read(peer,&byte,1)==1 && byte=='0'+i);
        struct md_fs_result accepted=request(owner,MD_IPC_ACCEPT,peer,-1,NULL,0);
        assert(accepted.error==(different ? 0 : -ESTALE));
        if (different) same(offered[i],connection(owner,peer),1);
        else unavailable(owner,peer,-ENODATA);
        assert(!close(peer));
    }
    assert(!close(fd));
    if (different) assert(!close(next_fd));
    printf("PASS IPC queued name reuse different=%d: distinct endpoints resolved, ambiguous connection rejected\n",different);
}
static void reversed_names(struct md_ipc_credentials *owner) {
    struct sockaddr_un address, local; socklen_t size, local_size; char name[217], unused[217];
    /* Leave a completed client's record, then reuse both names in the
     * opposite direction. A name match must not change a known socket's side. */
    for (unsigned i=0;i<2;++i) {
        int fd=listener(SOCK_STREAM,210+i,&address,name,&size); listening(owner,fd);
        int client=listener(SOCK_STREAM,211-i,&local,unused,&local_size);
        struct md_fs_result begun=request(owner,MD_IPC_CONNECT_BEGIN,client,-1,name,0);
        assert(!begun.error && begun.position==1 && !connect(client,(void *)&address,size));
        if (i) {
            assert(!request(owner,MD_IPC_ACCEPT,client,-1,NULL,0).error);
            unavailable(owner,client,-ESTALE);
        }
        assert(!request(owner,MD_IPC_CONNECT_END,client,-1,NULL,0).error);
        int peer=accept4(fd,NULL,NULL,SOCK_CLOEXEC); assert(peer>=0);
        if (i) {
            assert(!request(owner,MD_IPC_ACCEPT,peer,-1,NULL,0).error);
            same(connection(owner,client),connection(owner,peer),1);
        }
        assert(!close(peer) && !close(client) && !close(fd));
    }
}
static void accepted_early(struct md_ipc_credentials *owner, struct md_ipc_credentials *other) {
    struct sockaddr_un address; socklen_t size; char name[217];
    int fd=listener(SOCK_STREAM,5,&address,name,&size); listening(owner,fd);
    int client=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0); assert(client>=0);
    struct md_fs_result begun=request(other,MD_IPC_CONNECT_BEGIN,client,-1,name,0);
    assert(!begun.error && begun.position==1 && !connect(client,(void *)&address,size));
    int peer=accept4(fd,NULL,NULL,SOCK_CLOEXEC); assert(peer>=0);
    assert(!request(owner,MD_IPC_ACCEPT,peer,-1,NULL,0).error);
    unavailable(other,client,-ESTALE);
    int value=token(owner,peer); md_test_send_fd(peer,value,MSG_DONTWAIT); assert(!close(value));
    assert(!request(other,MD_IPC_CONNECT_END,client,-1,NULL,0).error);
    same(connection(owner,peer),connection(other,client),1);
    value=md_test_receive_fd(client,MSG_DONTWAIT|MSG_CMSG_CLOEXEC); token_check(other,client,value,getpid(),0);
    assert(!close(value) && !close(client) && !close(peer) && !close(fd));
    fd=listener(SOCK_STREAM,6,&address,name,&size); listening(owner,fd);
    client=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0); assert(client>=0);
    begun=request(other,MD_IPC_CONNECT_BEGIN,client,-1,name,0);
    assert(!begun.error && begun.position==1 && !close(fd));
    assert(connect(client,(void *)&address,size)==-1 && errno==ECONNREFUSED);
    assert(!request(other,MD_IPC_CONNECT_END,client,-1,NULL,-ECONNREFUSED).error);
    unavailable(other,client,-ESTALE); assert(!close(client));
    puts("PASS IPC connection ordering: accept before connect publication, server-first credentials and failed connect");
}
static void transport_connection(struct md_ipc_credentials *server, struct md_ipc_credentials *client_owner,
        struct md_ipc_credentials *accept_owner, int type, unsigned number, int early,
        enum md_ipc_ancillary_transport expected) {
    struct sockaddr_un address; socklen_t size; char name[217];
    int fd=listener(type,number,&address,name,&size); listening(server,fd);
    int client=socket(AF_UNIX,type|SOCK_CLOEXEC,0); assert(client>=0);
    struct md_fs_result begun=request(client_owner,MD_IPC_CONNECT_BEGIN,client,-1,name,0);
    assert(!begun.error && begun.position==1);
    struct sockaddr_un private_name={0}; socklen_t private_size=sizeof(private_name);
    assert(!getsockname(client,(void *)&private_name,&private_size));
    assert(private_size>offsetof(struct sockaddr_un,sun_path)+1 && private_size<sizeof(private_name));
    assert(!private_name.sun_path[0]);
    char visible[2]={'x','y'};
    assert(md_ipc_visible_name(accept_owner,private_name.sun_path+1,visible,0)==-ERANGE);
    assert(visible[0]=='x' && visible[1]=='y');
    assert(!md_ipc_visible_name(accept_owner,private_name.sun_path+1,visible,1));
    assert(!visible[0] && visible[1]=='y');
    struct md_ipc_binding absent={0};
    assert(md_ipc_credentials_bind(client_owner,client,&absent)==-ESTALE && !absent.scope);
    assert(!connect(client,(void *)&address,size));
    if (!early) {
        assert(!request(client_owner,MD_IPC_CONNECT_END,client,-1,NULL,0).error);
        selected(client_owner,client,expected);
    }
    int peer=accept4(fd,NULL,NULL,SOCK_CLOEXEC); assert(peer>=0);
    assert(!request(accept_owner,MD_IPC_ACCEPT,peer,-1,NULL,0).error);
    selected(accept_owner,peer,expected);
    if (early) assert(!request(client_owner,MD_IPC_CONNECT_END,client,-1,NULL,0).error);
    selected(client_owner,client,expected);
    same(connection(server,client),connection(client_owner,peer),1);
    int pipefd[2]; assert(!pipe2(pipefd,O_CLOEXEC|O_NONBLOCK));
    md_test_send_fd(client,pipefd[1],MSG_DONTWAIT); assert(!close(pipefd[1]));
    int value=md_test_receive_fd(peer,MSG_DONTWAIT|MSG_CMSG_CLOEXEC); assert(write(value,"r",1)==1 && !close(value));
    char byte; assert(read(pipefd[0],&byte,1)==1 && byte=='r' && !read(pipefd[0],&byte,1));
    assert(!close(pipefd[0]) && !close(client) && !close(peer) && !close(fd));
    visible[0]='x';
    assert(!md_ipc_visible_name(accept_owner,private_name.sun_path+1,visible,1));
    assert(!visible[0] && visible[1]=='y');
    printf("PASS IPC transport connection type=%d early=%d selected=%u: creation-time agreement, unchanged payload and rights\n",
        type,early,expected);
}
static void pair_slot_reuse(struct md_ipc_credentials *owner,int type) {
    int pair[2],keep[2],other[2];
    uint64_t cookies[2];
    assert(!socketpair(AF_UNIX,type,0,pair) && !socketpair(AF_UNIX,type,0,other));
    for (unsigned i=0;i<2;++i) {
        struct md_ipc_socket_key key;
        assert(!md_ipc_socket_identify(pair[i],&key));
        cookies[i]=key.cookie;
        keep[i]=dup(pair[i]);
        assert(keep[i]>=0 && dup3(other[i],pair[i],O_CLOEXEC)==pair[i]);
    }
    struct md_identity id=md_identity_new(1000,1000);
    assert(!md_ipc_credentials_pair(owner,&id,NULL,getpid(),cookies));
    md_identity_release(&id);
    same(connection(owner,keep[0]),connection(owner,keep[1]),1);
    for (unsigned i=0;i<2;++i) {
        unavailable(owner,pair[i],-ENODATA);
        assert(!close(keep[i]) && !close(other[i]) && !close(pair[i]));
    }
}
static void transport_pair(struct md_ipc_credentials *owner, struct md_ipc_credentials *other,
        int type, enum md_ipc_ancillary_transport expected) {
    int app[2], channel[2];
    assert(!socketpair(AF_UNIX,type|SOCK_CLOEXEC,0,app)
        && !socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,channel));
    assert(!request(owner,MD_IPC_PAIR,app[0],app[1],NULL,0).error);
    /* A different worker may bind first. Its own offer must not change
     * the creator's selection, even for an unframed guest agreement. */
    selected(other,app[1],expected);
    assert(md_ipc_credentials_export(owner,&app[0],1)==-EXDEV);
    struct md_ipc_connection before=connection(owner,app[0]);
    selected(other,app[0],expected);
    assert(request(other,MD_IPC_PAIR,app[0],app[1],NULL,0).error==-EALREADY);
    same(before,connection(other,app[0]),0); selected(other,app[0],expected);
    /* The first row is new, but the second conflicts. Neither row may change. */
    assert(request(other,MD_IPC_PAIR,channel[0],app[1],NULL,0).error==-EALREADY);
    unavailable(owner,channel[0],-ENODATA);
    same(before,connection(other,app[1]),1); selected(other,app[1],expected);
    int alias=fcntl(app[1],F_DUPFD_CLOEXEC,0); assert(alias>=0);
    md_test_send_fd(channel[0],alias,MSG_DONTWAIT); assert(!close(alias) && !close(app[1]));
    int imported=md_test_receive_fd(channel[1],MSG_DONTWAIT|MSG_CMSG_CLOEXEC); selected(other,imported,expected);
    same(before,connection(other,imported),1);
    assert(!close(imported) && !close(app[0]) && !close(channel[0]) && !close(channel[1]));
    printf("PASS IPC transport pair type=%d selected=%u: immutable aliases, SCM transfer and atomic rollback\n",type,expected);
}
static void transport_revision(struct md_ipc_credentials *origins, struct md_ipc_credentials *native, int stage) {
    struct sockaddr_un address; socklen_t size; char name[217];
    int fd=listener(SOCK_STREAM,130+(unsigned)stage,&address,name,&size); listening(origins,fd);
    int client=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0); assert(client>=0);
    assert(!request(origins,MD_IPC_CONNECT_BEGIN,client,-1,name,0).error);
    if (!stage) listening(native,fd);
    assert(!connect(client,(void *)&address,size));
    if (stage==2) {
        assert(!request(origins,MD_IPC_CONNECT_END,client,-1,NULL,0).error);
        listening(native,fd);
    }
    int peer=accept4(fd,NULL,NULL,SOCK_CLOEXEC); assert(peer>=0);
    assert(request(native,MD_IPC_ACCEPT,peer,-1,NULL,0).error==(stage ? 0 : -ESTALE));
    if (stage==1) listening(native,fd);
    assert(!request(origins,MD_IPC_CONNECT_END,client,-1,NULL,0).error);
    if (stage) {
        selected(native,client,MD_IPC_TRANSPORT_ORIGINS_V1);
        selected(native,peer,MD_IPC_TRANSPORT_ORIGINS_V1);
    } else {
        unavailable(native,client,-ESTALE); unavailable(native,peer,-ENODATA);
    }
    assert(!close(client) && !close(peer) && !close(fd));
    printf("PASS IPC transport listener revision stage=%d: pending offers rejected, completed agreement retained\n",stage);
}
static void transports(const char *store, struct md_ipc_credentials *native) {
    struct md_ipc_credentials *origins=NULL;
    assert(md_ipc_credentials_open(store,(enum md_ipc_ancillary_transport)2,&origins)==-EINVAL && !origins);
    assert(!md_ipc_credentials_open(store,MD_IPC_TRANSPORT_ORIGINS_V1,&origins));
    struct md_ipc_credentials *owners[]={native,origins};
    const int types[]={SOCK_STREAM,SOCK_SEQPACKET,SOCK_DGRAM};
    unsigned number=100;
    for (unsigned type=0;type<2;++type) for (unsigned early=0;early<2;++early)
        for (unsigned server=0;server<2;++server) for (unsigned client=0;client<2;++client)
            transport_connection(owners[server],owners[client],owners[server^1],types[type],number++,(int)early,
                server && client ? MD_IPC_TRANSPORT_ORIGINS_V1 : MD_IPC_TRANSPORT_NATIVE);
    for (unsigned type=0;type<3;++type) for (unsigned owner=0;owner<2;++owner)
        transport_pair(owners[owner],owners[owner^1],types[type],
            owner ? MD_IPC_TRANSPORT_ORIGINS_V1 : MD_IPC_TRANSPORT_NATIVE);
    for (int stage=0;stage<3;++stage) transport_revision(origins,native,stage);
    for (unsigned type=0;type<2;++type) {
        independent(store,origins,native,types[type],140+type,MD_IPC_TRANSPORT_ORIGINS_V1,MD_IPC_TRANSPORT_ORIGINS_V1);
        independent(store,origins,native,types[type],150+type,MD_IPC_TRANSPORT_NATIVE,MD_IPC_TRANSPORT_NATIVE);
    }
    md_ipc_credentials_close(origins);
}
static void exposure(const char *store) {
    struct md_ipc_credentials *owner=NULL,*other=NULL;
    assert(!md_ipc_credentials_open(store,MD_IPC_TRANSPORT_ORIGINS_V1,&owner));
    assert(!md_ipc_credentials_open(store,MD_IPC_TRANSPORT_ORIGINS_V1,&other));
    const int types[]={SOCK_STREAM,SOCK_DGRAM,SOCK_SEQPACKET};
    for (unsigned t=0;t<3;++t) {
        int framed[2], raw[2], pipefd[2];
        assert(!socketpair(AF_UNIX,types[t]|SOCK_CLOEXEC,0,framed));
        assert(!socketpair(AF_UNIX,types[t]|SOCK_CLOEXEC,0,raw));
        assert(!pipe2(pipefd,O_CLOEXEC));
        assert(!request(owner,MD_IPC_PAIR,framed[0],framed[1],NULL,0).error);
        int batch[]={raw[0],pipefd[0],framed[1]};
        assert(md_ipc_credentials_import(other,batch,3)==-EXDEV);
        /* Rejected batches publish no partial exposure. */
        assert(!request(other,MD_IPC_PAIR,raw[0],raw[1],NULL,0).error);
        selected(owner,raw[0],MD_IPC_TRANSPORT_ORIGINS_V1);
        int alias=dup(framed[0]); assert(alias>=0);
        assert(md_ipc_credentials_import(owner,&alias,1)==-EXDEV);
        /* Binding one side excludes export of either side. A mixed outgoing
         * batch must roll back both the native latch and the pair selection. */
        int mixed[]={alias,raw[1]};
        assert(md_ipc_credentials_export(other,mixed,2)==-EXDEV);
        assert(md_ipc_credentials_import(owner,&alias,1)==-EXDEV);
        selected(owner,framed[1],MD_IPC_TRANSPORT_ORIGINS_V1);
        assert(md_ipc_credentials_export(other,&alias,1)==-EXDEV);
        assert(write(framed[0],"q",1)==1);
        char byte; assert(read(framed[1],&byte,1)==1 && byte=='q');
        assert(!close(alias));
        for (unsigned i=0;i<2;++i) assert(!close(framed[i]) && !close(raw[i]) && !close(pipefd[i]));

        assert(!socketpair(AF_UNIX,types[t]|SOCK_CLOEXEC,0,raw));
        alias=dup(raw[0]); assert(alias>=0);
        assert(!md_ipc_credentials_import(other,&alias,1));
        assert(!request(owner,MD_IPC_PAIR,raw[0],raw[1],NULL,0).error);
        unavailable(owner,raw[0],-ENODATA); unavailable(other,raw[1],-ENODATA);
        assert(!close(alias) && !close(raw[0]) && !close(raw[1]));

        assert(!socketpair(AF_UNIX,types[t]|SOCK_CLOEXEC,0,raw));
        assert(!request(owner,MD_IPC_PAIR,raw[0],raw[1],NULL,0).error);
        alias=dup(raw[0]); assert(alias>=0);
        int fresh[]={alias,raw[1],raw[0]};
        assert(!md_ipc_credentials_export(other,fresh,3));
        unavailable(owner,raw[0],-ENODATA); unavailable(other,raw[1],-ENODATA);
        assert(!md_ipc_credentials_import(other,raw,2));
        assert(!md_ipc_credentials_export(owner,&alias,1));
        assert(!close(alias) && !close(raw[0]) && !close(raw[1]));
    }
    for (unsigned exported_listener=0;exported_listener<2;++exported_listener) {
        struct sockaddr_un address; socklen_t size; char name[217];
        int fd=listener(SOCK_STREAM,170+exported_listener,&address,name,&size);
        int client=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0); assert(client>=0);
        int exported=exported_listener ? fd : client;
        assert(!md_ipc_credentials_import(other,&exported,1));
        listening(owner,fd);
        struct md_fs_result begun=request(owner,MD_IPC_CONNECT_BEGIN,client,-1,name,0);
        assert(!begun.error && !begun.position);
        assert(!connect(client,(void *)&address,size));
        int peer=accept4(fd,NULL,NULL,SOCK_CLOEXEC); assert(peer>=0);
        assert(!request(owner,MD_IPC_ACCEPT,peer,-1,NULL,0).error);
        unavailable(owner,client,-ENODATA); unavailable(other,peer,-ENODATA);
        assert(!close(peer) && !close(client) && !close(fd));
    }
    struct sockaddr_un address; socklen_t size; char name[217];
    int fd=listener(SOCK_STREAM,175,&address,name,&size); listening(owner,fd);
    assert(md_ipc_credentials_import(other,&fd,1)==-EXDEV);
    assert(md_ipc_credentials_export(other,&fd,1)==-EXDEV);
    int client=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0); assert(client>=0);
    assert(!request(owner,MD_IPC_CONNECT_BEGIN,client,-1,name,0).error);
    assert(md_ipc_credentials_import(other,&client,1)==-EXDEV);
    assert(md_ipc_credentials_export(other,&client,1)==-EXDEV);
    assert(!connect(client,(void *)&address,size));
    assert(!request(owner,MD_IPC_CONNECT_END,client,-1,NULL,0).error);
    int peer=accept4(fd,NULL,NULL,SOCK_CLOEXEC); assert(peer>=0);
    assert(!request(owner,MD_IPC_ACCEPT,peer,-1,NULL,0).error);
    int raw=socket(AF_UNIX,SOCK_STREAM,0); assert(raw>=0);
    assert(!fcntl(client,F_SETFD,0));
    struct md_ipc_inherited inherited={0};
    assert(!md_ipc_inherited_capture(&inherited) && inherited.count>=2);
    assert(!md_ipc_credentials_inherit(other,&inherited));
    md_ipc_inherited_release(&inherited);
    selected(other,client,MD_IPC_TRANSPORT_ORIGINS_V1);
    struct md_fs_result inherited_client=request(owner,MD_IPC_CONNECT_BEGIN,raw,-1,name,0);
    assert(!inherited_client.error && !inherited_client.position);
    assert(!close(raw) && !close(peer) && !close(client) && !close(fd));
    md_ipc_credentials_close(other); md_ipc_credentials_close(owner);
    puts("PASS IPC native boundary: atomic export rejection, aliases, native-only future connect/listen/pair, inheritance and adapted launch preservation");
}
static void failed_epoch_reset(const char *directory) {
    struct md_ipc_credentials *owner=NULL;
    int pair[2];
    assert(!md_ipc_credentials_open(directory,MD_IPC_TRANSPORT_NATIVE,&owner));
    assert(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair));
    assert(!request(owner,MD_IPC_PAIR,pair[0],pair[1],NULL,0).error);
    md_ipc_credentials_close(owner);
    owner=NULL;
    int root=open(directory,O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(root>=0);
    int dir=openat(root,"ipc",O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(dir>=0 && !close(root));
    sqlite3 *db=NULL;
    assert(!md_database_open(dir,"credentials.db",0,&db));
    assert(sqlite3_exec(db,"DROP TABLE native_sockets; CREATE VIEW native_sockets AS SELECT 1",NULL,NULL,NULL)==SQLITE_OK);
    assert(sqlite3_close(db)==SQLITE_OK);
    assert(md_ipc_credentials_open(directory,MD_IPC_TRANSPORT_NATIVE,&owner)<0 && !owner);
    assert(!md_database_open(dir,"credentials.db",0,&db));
    sqlite3_stmt *q=NULL;
    assert(sqlite3_prepare_v2(db,"SELECT 1 FROM connections LIMIT 1",-1,&q,NULL)==SQLITE_OK);
    assert(sqlite3_step(q)==SQLITE_ROW && sqlite3_finalize(q)==SQLITE_OK);
    assert(sqlite3_exec(db,"DROP VIEW native_sockets",NULL,NULL,NULL)==SQLITE_OK && sqlite3_close(db)==SQLITE_OK);
    assert(!md_ipc_credentials_open(directory,MD_IPC_TRANSPORT_NATIVE,&owner));
    unavailable(owner,pair[0],-ENODATA);
    struct md_ipc_credentials *peer=NULL;
    assert(!renameat(dir,"credentials.db",dir,"saved.db"));
    assert(md_ipc_credentials_open(directory,MD_IPC_TRANSPORT_NATIVE,&peer)<0 && !peer);
    assert(faccessat(dir,"credentials.db",F_OK,0)<0 && errno==ENOENT);
    assert(!renameat(dir,"saved.db",dir,"credentials.db"));
    assert(!md_ipc_credentials_open(directory,MD_IPC_TRANSPORT_NATIVE,&peer));
    md_ipc_credentials_close(peer);
    md_ipc_credentials_close(owner);
    assert(!close(pair[0]) && !close(pair[1]) && !close(dir));
    puts("PASS failed IPC epoch reset rolls back, releases the lease and permits a clean retry");
}
static void datagram_snapshot(const char *directory,struct md_ipc_credentials *owner) {
    struct sockaddr_un name={.sun_family=AF_UNIX};
    test_format(name.sun_path+1,sizeof(name.sun_path)-1,"md-reload-%d",getpid());
    int fd=socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0);
    assert(fd>=0 && !bind(fd,(void *)&name,sizeof(name)));
    struct md_ipc_binding original={0},current={0};
    assert(md_ipc_credentials_destination(owner,&name,sizeof(name),-1,&current)==-ENODATA && !current.scope);
    assert(!request(owner,MD_IPC_BIND,fd,-1,NULL,0).error);
    assert(!md_ipc_credentials_bind(owner,fd,&original));
    int dir=open(directory,O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(dir>=0);
    int ipc=openat(dir,"ipc",O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(ipc>=0 && !close(dir));
    sqlite3 *db=NULL;
    assert(!md_database_open(ipc,"credentials.db",0,&db));
    /* A second owner can publish between lookups. Do not retain a snapshot
     * or truncate an unknown 64-bit transport into a supported format. */
    test_sql_indexed_lookup(db,"SELECT link,transport FROM datagrams WHERE device=?1 AND inode=?2");
    assert(sqlite3_exec(db,"UPDATE datagrams SET transport=4294967297",NULL,NULL,NULL)==SQLITE_OK);
    assert(md_ipc_credentials_bind(owner,fd,&current)==-EPROTO && !current.scope);
    assert(md_ipc_credentials_destination(owner,&name,sizeof(name),-1,&current)==-EPROTO && !current.scope);
    assert(sqlite3_exec(db,"UPDATE datagrams SET transport=0,link=CAST(link||x'00' AS BLOB)",
        NULL,NULL,NULL)==SQLITE_OK);
    assert(md_ipc_credentials_bind(owner,fd,&current)==-EPROTO && !current.scope);
    assert(md_ipc_credentials_destination(owner,&name,sizeof(name),-1,&current)==-EPROTO && !current.scope);
    assert(sqlite3_exec(db,"UPDATE datagrams SET link=substr(link,1,length(link)-1)",NULL,NULL,NULL)==SQLITE_OK);
    assert(!md_ipc_credentials_bind(owner,fd,&current));
    assert(current.transport==MD_IPC_TRANSPORT_NATIVE && current.receive_only);
    same(original.connection,current.connection,0); md_ipc_binding_release(&current);
    assert(!md_ipc_credentials_destination(owner,&name,sizeof(name),-1,&current));
    assert(current.transport==MD_IPC_TRANSPORT_NATIVE && !current.receive_only);
    same(original.connection,current.connection,1); md_ipc_binding_release(&current);
    md_ipc_binding_release(&original);
    assert(!sqlite3_close(db) && !close(ipc) && !close(fd));
    puts("PASS IPC bindings reject missing rows, malformed links and out-of-range transport, then refresh");
}
static void datagram_names(const char *directory,struct md_ipc_credentials *owner) {
    int cwd=open(".",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    assert(cwd>=0 && !chdir(directory));
    for (unsigned mode=0;mode<3;++mode) {
        struct sockaddr_un name={.sun_family=AF_UNIX};
        char path[sizeof(name.sun_path)+1]={0};
        memset(path,'d',sizeof(name.sun_path)-(mode==0));
        memcpy(name.sun_path,path,sizeof(name.sun_path));
        if (mode==2) {
            name.sun_path[0]=0;
            pid_t pid=getpid(); memcpy(name.sun_path+1,&pid,sizeof(pid));
            name.sun_path[20]=0; name.sun_path[21]=(char)0xfe;
        }
        int fd=socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0);
        assert(fd>=0 && !bind(fd,(void *)&name,sizeof(name)));
        assert(!request(owner,MD_IPC_BIND,fd,-1,NULL,0).error);
        struct md_ipc_binding bound={0},destination={0};
        assert(!md_ipc_credentials_bind(owner,fd,&bound) && bound.receive_only);
        int anchor=mode==2 ? -1 : open(path,O_PATH|O_CLOEXEC);
        assert(mode==2 || anchor>=0);
        assert(!md_ipc_credentials_destination(owner,&name,sizeof(name),anchor,&destination));
        same(bound.connection,destination.connection,1);
        md_ipc_binding_release(&bound); md_ipc_binding_release(&destination);
        assert(!close(fd));
        if (anchor>=0) assert(!close(anchor) && !unlink(path));
    }
    assert(!fchdir(cwd) && !close(cwd));
    puts("PASS full-width datagram names: terminated, unterminated and binary abstract");
}
void test_ipc_connections(const char *directory) {
    failed_epoch_reset(directory);
    char foreign_path[PATH_MAX];
    test_format(foreign_path,sizeof(foreign_path),"%s/foreign",directory);
    assert(!mkdir(foreign_path,0700));
    struct md_ipc_credentials *first=NULL, *second=NULL, *foreign=NULL;
    assert(!md_ipc_credentials_open(directory,MD_IPC_TRANSPORT_NATIVE,&first)
        && !md_ipc_credentials_open(directory,MD_IPC_TRANSPORT_NATIVE,&second)
        && !md_ipc_credentials_open(foreign_path,MD_IPC_TRANSPORT_NATIVE,&foreign));
    const int types[]={SOCK_STREAM,SOCK_DGRAM,SOCK_SEQPACKET};
    datagram_snapshot(directory,first);
    datagram_names(directory,first);
    for (unsigned i=0;i<3;++i) {
        paired(first,second,foreign,types[i]);
        pair_slot_reuse(first,types[i]);
    }
    user_namespaces(first);
    pid_namespaces(first);
    claimed_pid(first);
    reversed_names(first);
    independent(directory,first,second,SOCK_STREAM,1,MD_IPC_TRANSPORT_NATIVE,MD_IPC_TRANSPORT_NATIVE);
    independent(directory,first,second,SOCK_SEQPACKET,2,MD_IPC_TRANSPORT_NATIVE,MD_IPC_TRANSPORT_NATIVE);
    admission(first,3,0,0); admission(first,4,1,1);
    accepted_early(first,second);
    accept_nonparticipants(first);
    native_listener_reuse(first);
    queued_name_reuse(first,0); queued_name_reuse(first,1);
    transports(directory,first);
    exposure(directory);
    int sockets[2]; assert(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,sockets));
    assert(!request(first,MD_IPC_PAIR,sockets[0],sockets[1],NULL,0).error);
    struct md_ipc_connection before=connection(first,sockets[0]);
    int value=token(first,sockets[0]);
    /* Retain the sealed identity, but not the epoch leases, for a stale replay. */
    int rights[3], stale=-1, other=token(first,sockets[0]), next[3];
    assert(!md_fd_bundle_peek(value,3,rights) && !md_fd_bundle_peek(other,3,next));
    struct stat a,b;
    assert(!fstat(rights[2],&a) && !fstat(next[2],&b) && a.st_dev==b.st_dev && a.st_ino==b.st_ino);
    int snapshot[]={rights[0],rights[1],rights[0]};
    assert(!md_fd_bundle_pack(snapshot,3,&stale));
    for (unsigned i=0;i<3;++i) assert(!close(rights[i]) && !close(next[i]));
    assert(!close(other));
    md_ipc_credentials_close(first);
    same(before,connection(second,sockets[0]),0);
    md_ipc_credentials_close(second);
    assert(!md_ipc_credentials_open(directory,MD_IPC_TRANSPORT_NATIVE,&first));
    same(before,connection(first,sockets[0]),0);
    token_check(first,sockets[1],value,getpid(),0);
    assert(!close(value));
    md_ipc_credentials_close(first);
    assert(!md_ipc_credentials_open(directory,MD_IPC_TRANSPORT_NATIVE,&first));
    unavailable(first,sockets[0],-ENODATA);
    assert(!request(first,MD_IPC_PAIR,sockets[0],sockets[1],NULL,0).error);
    struct md_ipc_connection after=connection(first,sockets[0]);
    assert(memcmp(before.link,after.link,sizeof(before.link)));
    token_check(first,sockets[1],stale,0,-ENODATA);
    assert(!close(stale) && !close(sockets[0]) && !close(sockets[1]));
    md_ipc_credentials_close(first); md_ipc_credentials_close(foreign);
    test_ipc_store_cleanup(directory); test_ipc_store_cleanup(foreign_path); assert(!rmdir(foreign_path));
    puts("PASS IPC connection authority: native bypass, revision rejection and last-owner epoch retirement");
}
