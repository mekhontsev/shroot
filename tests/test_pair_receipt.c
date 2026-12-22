#define _GNU_SOURCE
#include "descriptor_calls.h"
#include "fd_client.h"
#include "kernel_clone.h"
#include "pair_receipt.h"
#include "test_fd_count.h"
#include "socket_calls.h"
#include "socket_identity.h"
#include "raw.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <signal.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int output[2],created[2],reported[2];
static int copy_fault,turn,identity_failed,publication_failed,identity_calls,closes,observed_output[2];
static int stop_after_delivery;
static int lookup,queries,shared_table,aborts,fail_query,pair_begins;
static struct md_pair_receipt receipt;
struct output_receiver { int ends[2],replacement[2],ready[2],ack[2]; };
static struct output_receiver *receiver;
static int identity_ends[2];

static void check_stream(const int ends[2]) {
    char ch;
    assert(write(ends[1],"r",1)==1 && read(ends[0],&ch,1)==1 && ch=='r');
}
static int reuse_output(void *arg) {
    struct output_receiver *r=arg;
    char ch;
    assert(read(r->ready[0],&ch,1)==1);
    check_stream(r->ends);
    memcpy(r->ends,r->replacement,sizeof(r->ends));
    assert(write(r->ack[1],"a",1)==1);
    return 0;
}
static void after_delivery(void *dst) {
    if (receiver && dst==receiver->ends) {
        char ch;
        assert(write(receiver->ready[1],"r",1)==1 && read(receiver->ack[0],&ch,1)==1);
    }
}

long md_raw(long nr,long a,long b,long c,long d,long e,long f) {
    if (nr==SYS_getsockopt && fail_query==queries+1) return -EACCES;
    long result=syscall(nr,a,b,c,d,e,f);
    if (result<0) return -errno;
    if (nr==SYS_pipe2 || nr==SYS_socketpair) {
        int *destination=(int *)(nr==SYS_pipe2 ? a : d);
        memcpy(created,destination,sizeof(created));
        after_delivery(destination);
        if (destination==output) output[0]=output[1]=-1;
    } else if (nr==SYS_getsockopt) {
        assert(b==SOL_SOCKET && c==SO_COOKIE);
        ++queries;
    } else {
        assert(!turn && nr==SYS_close && (a==created[0] || a==created[1]));
        ++closes;
    }
    return result;
}
long md_guest_native_record(struct md_entry_native *n) {
    uint64_t *a=n->args;
    if (stop_after_delivery || receiver || shared_table) assert(turn && n==&receipt.create);
    else assert(n!=&receipt.create);
    n->result=md_raw(n->number,a[0],a[1],a[2],a[3],a[4],a[5]);
    atomic_store(&n->state,MD_NATIVE_DONE);
    return n->result;
}
long md_fd_pair_begin(struct md_pair_receipt **out) {
    assert(!turn); turn=1;
    ++pair_begins;
    receipt=(struct md_pair_receipt){.ends={-1,-1},.capture_cookies=lookup!=0};
    *out=stop_after_delivery || receiver || shared_table ? &receipt : NULL;
    return 0;
}
long md_fd_control(unsigned operation,uint64_t id,long a,long b) {
    if (operation==MD_FD_PAIR_IDENTITY) {
        if (turn) assert(!atomic_load(&receipt.delivered));
        if (id==MD_PAIR_CAPTURE) {
            assert(a==created[0] && b==created[1]);
            if (lookup==2) return MD_PAIR_NEED_COOKIES;
        } else {
            assert(id==MD_PAIR_COOKIES);
            for (int i=0;i<2;++i) {
                uint64_t cookie;
                socklen_t len=sizeof(cookie);
                assert(!getsockopt(created[i],SOL_SOCKET,SO_COOKIE,&cookie,&len));
                assert(len==sizeof(cookie) && cookie && cookie==(uint64_t)(i ? b : a));
            }
        }
        memcpy(identity_ends,created,sizeof(created));
        ++identity_calls;
        return identity_failed ? -ENOMEM : 0;
    }
    if (operation==MD_FD_PAIR_ABORT) {
        assert(!id);
        assert(turn && !atomic_load(&receipt.delivered) && !memcmp(created,receipt.ends,sizeof(created)));
        assert(!close(created[0]) && !close(created[1]));
        turn=0; ++aborts; return 0;
    }
    assert(operation==MD_FD_PAIR_END && !id && turn); turn=0;
    reported[0]=(int)a; reported[1]=(int)b;
    return publication_failed ? -EIO : 0;
}
long md_pair_store(int *dst,const int ends[2],atomic_uint *delivered) {
    assert(turn && ends==receipt.ends && delivered==&receipt.delivered);
    memcpy(dst,ends,sizeof(created));
    atomic_store(delivered,1);
    if (stop_after_delivery) assert(!kill(getpid(),SIGSTOP));
    after_delivery(dst);
    return 0;
}
long md_fd_filter_prepare_all(unsigned mask) { (void)mask; assert(0); return -EINVAL; }
long md_read_memory(void *out,const void *in,size_t size) {
    memcpy(out,in,size); return 0;
}
long md_write_memory(void *out,const void *in,size_t size) {
    assert((out==output || (receiver && out==receiver->ends)) && size==sizeof(output));
    if (copy_fault) return -EFAULT;
    memcpy(out,in,size);
    memcpy(observed_output,in,size);
    after_delivery(out);
    /* The receiver can reuse its output immediately after publication. */
    output[0]=output[1]=-1;
    return 0;
}
long md_socket_identity_call(const struct md_fs *fs,unsigned operation,int fd,int second,
        long result,const struct sockaddr_un *name,unsigned length) {
    (void)fs;(void)operation;(void)name;(void)length;
    (void)fd;(void)second;(void)result;
    assert(0 && "pair registration must not export descriptors");
    return -EINVAL;
}
int md_fd_ordered_flags;
long md_guest_native_call(long n,const unsigned long a[6]) {
    return md_raw(n,a[0],a[1],a[2],a[3],a[4],a[5]);
}
void md_guest_allocation_finish(long n) { (void)n; assert(0); }
struct shared_call { int kind,ends[2]; };
static int create_then_stop(void *context) {
    struct shared_call *call=context;
    struct md_fs fs={0}; fs.endpoint[0]='x';
    stop_after_delivery=1;
    unsigned long pipe_args[6]={(uintptr_t)call->ends,O_CLOEXEC};
    unsigned long socket_args[6]={AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,(uintptr_t)call->ends};
    if (call->kind) md_socket_pair(&fs,socket_args,call->kind==2,0);
    else md_descriptor_pair(SYS_pipe2,pipe_args,MD_PAIR_ORIGINS);
    return 1;
}
static void check_interrupted_creation(void) {
    struct shared_call *call=mmap(NULL,sizeof(*call),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    size_t size=65536;
    void *stack=mmap(NULL,size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(call!=MAP_FAILED && stack!=MAP_FAILED);
    unsigned before=md_test_open_fds();
    for (int kind=0;kind<3;++kind) {
        *call=(struct shared_call){.kind=kind,.ends={-1,-1}};
        pid_t child=md_test_clone(create_then_stop,(char *)stack+size,CLONE_FILES|SIGCHLD,call);
        assert(child>0);
        /* EVENT_WAIT: output is visible, but PAIR_END has not run.
         * Only the file table and the output mapping survive. */
        int status;
        assert(waitpid(child,&status,WUNTRACED)==child && WIFSTOPPED(status) && WSTOPSIG(status)==SIGSTOP);
        assert(!kill(child,SIGKILL));
        assert(waitpid(child,&status,0)==child && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
        char byte;
        assert(write(call->ends[1],"s",1)==1 && read(call->ends[0],&byte,1)==1 && byte=='s');
        assert(!close(call->ends[0]) && !close(call->ends[1]) && md_test_open_fds()==before);
    }
    assert(!munmap(stack,size) && !munmap(call,sizeof(*call)));
}
static int check_shared_reuse(void) {
    copy_fault=identity_failed=publication_failed=0;
    unsigned baseline=md_test_open_fds();
    receiver=mmap(NULL,sizeof(*receiver),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    size_t size=65536;
    void *stack=mmap(NULL,size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(receiver!=MAP_FAILED && stack!=MAP_FAILED);
    assert(!pipe(receiver->ready) && !pipe(receiver->ack));
    int ok=1;
    struct md_fs fs={0}; fs.endpoint[0]='x';
    for (int kind=0;kind<3;++kind) {
        reported[0]=reported[1]=identity_ends[0]=identity_ends[1]=-1;
        identity_calls=queries=0;
        assert(!(kind ? socketpair(AF_UNIX,SOCK_STREAM,0,receiver->replacement) : pipe(receiver->replacement)));
        pid_t peer=md_test_clone(reuse_output,(char *)stack+size,CLONE_FILES|SIGCHLD,receiver);
        assert(peer>0);
        unsigned long addr=(uintptr_t)receiver->ends;
        long result=kind ? md_socket_pair(&fs,(unsigned long[6]){AF_UNIX,SOCK_STREAM,0,addr},kind==2,0)
            : md_descriptor_pair(SYS_pipe2,(unsigned long[6]){addr},MD_PAIR_ORIGINS);
        int status;
        assert(waitpid(peer,&status,0)==peer && WIFEXITED(status) && !WEXITSTATUS(status));
        assert(!result && !memcmp(receiver->ends,receiver->replacement,sizeof(created)));
        assert(queries==(kind && lookup!=1 ? 2 : 0));
        int origins=!memcmp(reported,created,sizeof(created));
        int identity=identity_calls==!!kind && (!kind || !memcmp(identity_ends,created,sizeof(created)));
        if (!origins || !identity) {
            fprintf(stderr,"shared pair kind=%d: kernel %d,%d, replacement %d,%d; origins=%s identity=%s\n",
                kind,created[0],created[1],receiver->ends[0],receiver->ends[1],
                origins ? "ok" : "wrong",identity ? "ok" : "wrong");
            ok=0;
        }
        check_stream(created); check_stream(receiver->replacement);
        for (int i=0;i<2;++i) assert(!close(created[i]) && !close(receiver->replacement[i]));
    }
    for (int i=0;i<2;++i) assert(!close(receiver->ready[i]) && !close(receiver->ack[i]));
    assert(!munmap(stack,size) && !munmap(receiver,sizeof(*receiver)) && md_test_open_fds()==baseline);
    receiver=NULL;
    return ok ? 0 : 1;
}
static void check_cookie_failure(void) {
    struct md_fs fs={0}; fs.endpoint[0]='x';
    unsigned before=md_test_open_fds();
    lookup=2;
    for (int kind=0;kind<3;++kind) for (fail_query=1;fail_query<=2;++fail_query) {
        shared_table=kind==2;
        queries=identity_calls=aborts=closes=pair_begins=0;
        assert(md_socket_pair(&fs,(unsigned long[6]){AF_UNIX,SOCK_STREAM,0,(uintptr_t)output},
            kind==1,kind==0)==-EACCES);
        assert(!turn && !identity_calls && pair_begins==(kind!=0));
        assert(aborts==shared_table && closes==(shared_table ? 0 : 2) && md_test_open_fds()==before);
    }
    shared_table=fail_query=0;
}
int main(int argc,char **argv) {
    if (argc==2 && !strcmp(argv[1],"--shared-reuse")) return check_shared_reuse();
    assert(argc==1);
    check_cookie_failure();
    struct md_fs fs={0}; fs.endpoint[0]='x';
    for (lookup=0;lookup<3;++lookup) for (int kind=0;kind<3;++kind) for (int failure=0;failure<4;++failure) {
        copy_fault=failure==1; identity_failed=failure==2; publication_failed=failure==3;
        if ((!kind && identity_failed) || (kind==1 && publication_failed)) continue;
        closes=identity_calls=pair_begins=0;
        unsigned long pipe_args[6]={(uintptr_t)output,O_CLOEXEC};
        unsigned long socket_args[6]={AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,(uintptr_t)output};
        long result=kind ? md_socket_pair(&fs,socket_args,kind==2,1)
            : md_descriptor_pair(SYS_pipe2,pipe_args,MD_PAIR_ORIGINS);
        assert(pair_begins==(kind!=1));
        assert(!turn && identity_calls==(kind && !copy_fault));
        if (kind!=1 && !copy_fault && !identity_failed) assert(!memcmp(reported,created,sizeof(created)));
        if (!failure) {
            assert(!result && !closes && !memcmp(observed_output,created,sizeof(created)));
            char byte;
            assert(write(created[1],"r",1)==1 && read(created[0],&byte,1)==1 && byte=='r');
            assert(!close(created[0]) && !close(created[1]));
        } else {
            assert(result==(copy_fault ? -EFAULT : identity_failed ? -ENOMEM : -EIO) && closes==2);
            if (kind!=1 && copy_fault) assert(reported[0]==-1 && reported[1]==-1);
            for (int i=0;i<2;++i) assert(fcntl(created[i],F_GETFD)==-1 && errno==EBADF);
        }
    }
    /* Compare the host's actual output on failure. Some kernels publish the
     * reserved numbers before discovering the unsupported Unix protocol. */
    int native[2]={-1,-1};
    assert(socketpair(AF_UNIX,SOCK_STREAM,65535,native)==-1);
    int expected=errno;
    for (copy_fault=0;copy_fault<=1;++copy_fault) {
        closes=0; observed_output[0]=observed_output[1]=-1;
        unsigned long args[6]={AF_UNIX,SOCK_STREAM,65535,(uintptr_t)output};
        long result=md_socket_pair(&fs,args,0,1);
        assert(!closes && result==(copy_fault && native[0]>=0 ? -EFAULT : -expected));
        if (!copy_fault) assert(!memcmp(observed_output,native,sizeof(native)));
    }
    for (lookup=0;lookup<3;++lookup) {
        assert(!check_shared_reuse());
        unsigned before=md_test_open_fds();
        shared_table=identity_failed=1;
        aborts=queries=identity_calls=0;
        output[0]=output[1]=-7;
        assert(md_socket_pair(&fs,(unsigned long[6]){AF_UNIX,SOCK_STREAM,0,(uintptr_t)output},0,0)==-ENOMEM);
        assert(!turn && identity_calls==1 && aborts==1 && queries==(lookup==1 ? 0 : 2));
        assert(output[0]==-7 && output[1]==-7 && md_test_open_fds()==before);
        shared_table=identity_failed=0;
    }
    lookup=0;
    check_interrupted_creation();
    puts("PASS pair receipt: origins, cookies, rollback, output reuse and shared-table creator exit at delivery");
}
