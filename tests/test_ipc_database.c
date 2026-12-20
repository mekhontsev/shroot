#define _GNU_SOURCE
#include "sysv_ipc_internal.h"
#include "sysv_shm.h"
#include "shm_residency.h"
#include "ipc_namespace.h"
#include "task_resources.h"
#include "private_tree.h"
#include "test_sql_plan.h"
#include "test_fd_count.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/file.h>
#include <sys/syscall.h>
#include <signal.h>
#include <pthread.h>
#include <unistd.h>

static int fixed_owner,identity_step,fail_identity;
void test_storage_database(void);
void test_shm_bridge(const char *);
ssize_t __real_getrandom(void *,size_t,unsigned);
ssize_t __wrap_getrandom(void *data,size_t size,unsigned flags) {
    if (fail_identity && !--fail_identity) { errno=EIO; return -1; }
    if (identity_step) {
        switch (identity_step++) {
        case 1: errno=EINTR; return -1;
        case 2: assert(size==8); memset(data,0,4); return 4;
        case 3: assert(size==4); memset(data,0,4); return 4;
        case 4: assert(size==8); memcpy(data,&(uint64_t){1},8); return 8;
        case 5: assert(size==8); memcpy(data,&(uint64_t){42},8); identity_step=0; return 8;
        default: abort();
        }
    }
    if (!fixed_owner || size!=sizeof(uint64_t)) return __real_getrandom(data,size,flags);
    memset(data,0x39,size); return (ssize_t)size;
}
static int owners(sqlite3 *db) {
    sqlite3_stmt *q=NULL;
    assert(sqlite3_prepare_v2(db,"SELECT count(*) FROM owners",-1,&q,NULL)==SQLITE_OK);
    assert(sqlite3_step(q)==SQLITE_ROW);
    int count=sqlite3_column_int(q,0); sqlite3_finalize(q); return count;
}
static void ipc_lookup_indexes(sqlite3 *db) {
    const char *queries[]={
        "SELECT n,value FROM sems WHERE object=?1 ORDER BY n",
        "SELECT seq,type,data FROM messages WHERE object=?1 ORDER BY seq LIMIT 1",
        "SELECT seq,type,data FROM messages WHERE object=?1 AND type<=?2 ORDER BY type,seq LIMIT 1",
        "SELECT seq,type,data FROM messages WHERE object=?1 AND type!=?2 ORDER BY seq LIMIT 1",
        "SELECT seq,type,data FROM messages WHERE object=?1 AND type=?2 ORDER BY seq LIMIT 1",
        "SELECT 1 FROM undo WHERE object=?1",
        "SELECT u.object,u.n,u.delta,u.pid,u.pids,o.kind,o.info "
        "FROM undo u JOIN objects o ON o.id=u.object WHERE u.owner=?1 "
        "AND (?2=0 OR u.space=?2) ORDER BY u.space,u.object,u.n",
        "SELECT count(*) FROM waiters WHERE object=?1 AND n=?2 AND zero=?3"
    };
    for (unsigned i=0;i<sizeof(queries)/sizeof(*queries);++i) test_sql_indexed_lookup(db,queries[i]);
    puts("PASS IPC queue ordering and semaphore cleanup use indexed lookups");
}
static void *retain_shm(void *authority) {
    struct md_shm *s=authority;
    for (unsigned i=0;i<100000;++i) md_shm_close(md_shm_retain(s));
    md_shm_close(s);
    return NULL;
}
static int count_sem_queries(void *context,int action,const char *table,const char *column,
        const char *database,const char *trigger) {
    (void)database; (void)trigger;
    if ((action==SQLITE_READ || action==SQLITE_UPDATE) && !strcmp(table,"sems") && !strcmp(column,"value"))
        ++*(unsigned *)context;
    return SQLITE_OK;
}
static long sem_vector(struct md_ipc *s,struct md_ipc_undo *undo,struct md_identity *user,
        int sem,const struct sembuf *ops,unsigned count) {
    struct md_ipc_request request={.nr=SYS_semop,.args={sem,0,count}};
    struct md_ipc_transport t={0};
    struct md_ipc_pending *p=NULL;
    _Alignas(struct md_ipc_packet) unsigned char storage[sizeof(struct md_ipc_packet)+SEMOPM*sizeof(*ops)];
    assert(!md_ipc_transport_prepare(s,&t,&request,0,storage,sizeof(storage)));
    memcpy(t.packet->data,ops,count*sizeof(*ops));
    long result=md_ipc_call(s,&p,undo,user,getpid(),getpid(),NULL,&t);
    assert(!p);
    md_ipc_transport_close(&t);
    return result;
}
static void semaphore_arrays(const char *root) {
    enum { COUNT=512 };
    struct md_ipc *s=NULL;
    assert(!md_ipc_open(root,0,NULL,&s));
    struct md_ipc_pending p={.identity=md_identity_new(1000,1000),.pid=getpid(),.undo=1,
        .call={.nr=SYS_semget,.args={IPC_PRIVATE,COUNT,0600}}};
    assert(!md_ipc_begin(s));
    int sem=(int)md_ipc_sem(s,&p); assert(sem>0);
    unsigned short a[COUNT],b[COUNT];
    for (unsigned i=0;i<COUNT;i++) a[i]=i+1;
    struct md_ipc_transport t={.capacity=sizeof(a),.packet=calloc(1,sizeof(struct md_ipc_packet)+sizeof(a))};
    assert(t.packet); p.transport=&t;
    p.call=(struct md_ipc_request){.nr=SYS_semctl,.args={sem,0,SETALL,offsetof(struct md_ipc_packet,data)}};
    unsigned queries=0;
    assert(sqlite3_set_authorizer(s->database.handle,count_sem_queries,&queries)==SQLITE_OK);
    memcpy(t.packet->data,a,sizeof(a));
    assert(!md_ipc_sem(s,&p));
    memset(t.packet->data,0xff,sizeof(a));
    assert(md_ipc_sem(s,&p)==-ERANGE);
    p.call.args[2]=GETALL;
    assert(!md_ipc_sem(s,&p) && t.packet->output_size==sizeof(a));
    memcpy(b,t.packet->data,sizeof(b));
    assert(!memcmp(a,b,sizeof(a)));
    p.call.args[1]=COUNT-1; p.call.args[2]=GETPID;
    assert(md_ipc_sem(s,&p)==getpid());
    if (queries>16) fprintf(stderr,"Semaphore array queries: %u\n",queries);
    assert(queries<=16); queries=0;
    p.call.args[1]=0; p.call.args[2]=SETVAL; p.call.args[3]=SEMAEM;
    assert(!md_ipc_sem(s,&p) && !md_ipc_finish(s,0));
    struct md_ipc_undo *undo=md_ipc_undo_new(); assert(undo);
    struct sembuf vector[SEMOPM];
    for (unsigned i=0;i<SEMOPM;i++) vector[i]=(struct sembuf){2+i%8,i<SEMOPM/2 ? 1 : -1,SEM_UNDO};
    assert(!sem_vector(s,undo,&p.identity,sem,vector,SEMOPM));
    struct sembuf setup[]={{0,-SEMAEM,SEM_UNDO},{0,1,0}};
    assert(!sem_vector(s,undo,&p.identity,sem,setup,2));
    struct sembuf overflow[]={{1,1,SEM_UNDO},{0,-1,SEM_UNDO}};
    assert(sem_vector(s,undo,&p.identity,sem,overflow,2)==-ERANGE);
    assert(!md_ipc_begin(s));
    p.call.args[2]=GETVAL;
    assert(md_ipc_sem(s,&p)==1);
    p.call.args[1]=1;
    assert(md_ipc_sem(s,&p)==2 && !md_ipc_finish(s,0));
    assert(!md_ipc_undo_release(s,undo));
    assert(!md_ipc_begin(s));
    assert(md_ipc_sem(s,&p)==2);
    p.call.args[1]=0;
    assert(md_ipc_sem(s,&p)==SEMVMX);
    assert(sqlite3_set_authorizer(s->database.handle,NULL,NULL)==SQLITE_OK);
    if (queries>24) fprintf(stderr,"Semaphore vector queries: %u\n",queries);
    assert(queries<=24);
    assert(!md_ipc_finish(s,0));
    int events=s->events; s->events=-1;
    struct sembuf broken={1,1,SEM_UNDO};
    undo=md_ipc_undo_new(); assert(undo);
    assert(sem_vector(s,undo,&p.identity,sem,&broken,1)==-EBADF && !undo->used);
    s->events=events;
    assert(!md_ipc_undo_release(s,undo));
    assert(!md_ipc_begin(s));
    p.call.args[1]=1;
    assert(md_ipc_sem(s,&p)==2);
    p.call.args[2]=IPC_RMID;
    assert(!md_ipc_sem(s,&p) && !md_ipc_finish(s,0));
    free(t.packet); md_identity_release(&p.identity); md_ipc_close(s);
    puts("PASS semaphore arrays: values, invalid input, PID and bounded statement preparation");
}
static void shared_authority_lifetime(const char *root) {
    unsigned before=md_test_open_fds();
    struct md_shm *s=NULL; assert(!md_shm_open(root,0,NULL,&s));
    pthread_t threads[4];
    for (unsigned i=0;i<4;++i)
        assert(!pthread_create(&threads[i],NULL,retain_shm,md_shm_retain(s)));
    md_shm_close(s);
    for (unsigned i=0;i<4;++i) assert(!pthread_join(threads[i],NULL));
    assert(md_test_open_fds()==before);
    puts("PASS SHM authority lifetime: concurrent namespace/mapping pins and once-only final close");
}
static void recorded_pid_identity(void) {
    struct md_pid_namespace *space=md_pid_namespace_new(NULL,NULL),*other=md_pid_namespace_new(NULL,NULL);
    assert(space && other);
    struct md_pid_identity *original=NULL,*replacement=NULL,*foreign=NULL;
    assert(!md_pid_identity_prepare(space,&original) && !md_pid_identity_publish(original,1234,1234));
    sqlite3 *db=NULL; sqlite3_stmt *q=NULL;
    assert(sqlite3_open(":memory:",&db)==SQLITE_OK);
    assert(sqlite3_prepare_v2(db,"SELECT ?1",-1,&q,NULL)==SQLITE_OK);
    assert(!md_ipc_pid_bind(q,1,original));
    md_pid_identity_reap(original); md_pid_identity_release(original);
    assert(!md_pid_identity_prepare(space,&replacement) && !md_pid_identity_publish(replacement,1234,1234));
    assert(!md_pid_identity_prepare(other,&foreign) && !md_pid_identity_publish(foreign,5678,5678));
    assert(sqlite3_step(q)==SQLITE_ROW);
    assert(md_pid_identity_number(replacement,space)==2);
    assert(md_ipc_pid_visible(q,0,replacement,1234)==1);
    assert(md_ipc_pid_visible(q,0,foreign,1234)==0);
    assert(md_ipc_pid_visible(q,0,NULL,1234)==1234);
    sqlite3_reset(q); assert(!md_ipc_pid_bind(q,1,NULL));
    assert(sqlite3_step(q)==SQLITE_ROW);
    assert(md_ipc_pid_visible(q,0,replacement,1234)==0);
    assert(md_ipc_pid_visible(q,0,NULL,1234)==1234);
    sqlite3_finalize(q); assert(sqlite3_close(db)==SQLITE_OK);
    md_pid_identity_release(replacement); md_pid_identity_release(foreign);
    md_pid_namespace_release(space); md_pid_namespace_release(other);
    puts("PASS IPC PID snapshots: native/nested/unrelated readers, reaping and native PID reuse");
}
static void dead_owner_other_namespace(const char *root) {
    unsigned before=md_test_open_fds();
    int ready[2]; assert(!pipe2(ready,O_CLOEXEC));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        close(ready[0]);
        struct md_ipc *ipc=NULL; assert(!md_ipc_open(root,42,NULL,&ipc));
        struct md_ipc_pending p={.identity=md_identity_new(1000,1000),.pid=getpid(),.undo=1,
            .call={.nr=SYS_semget,.args={IPC_PRIVATE,2,IPC_CREAT|0600}}};
        assert(!md_ipc_begin(ipc));
        int id=(int)md_ipc_sem(ipc,&p); assert(id>0);
        struct sembuf ops[]={{0,1,SEM_UNDO},{0,-1,SEM_UNDO},{1,1,SEM_UNDO}};
        p.call.nr=SYS_semop; p.call.args[0]=id; p.input=ops; p.size=sizeof(ops);
        assert(!md_ipc_sem(ipc,&p));
        assert(!md_ipc_finish(ipc,0));
        assert(write(ready[1],&id,sizeof(id))==sizeof(id));
        for (;;) pause();
    }
    close(ready[1]);
    int id; assert(read(ready[0],&id,sizeof(id))==sizeof(id)); close(ready[0]);
    struct md_ipc *observer=NULL,*foreign=NULL;
    assert(!md_ipc_open(root,42,NULL,&observer));
    struct md_ipc_pending p={.identity=md_identity_new(1000,1000),
        .call={.nr=SYS_semctl,.args={id,1,GETVAL}}};
    assert(!md_ipc_begin(observer));
    assert(md_ipc_sem(observer,&p)==1);
    assert(!md_ipc_finish(observer,0));
    assert(!kill(child,SIGKILL));
    int status; assert(waitpid(child,&status,0)==child && WIFSIGNALED(status));
    assert(!md_ipc_open(root,43,NULL,&foreign));
    assert(!md_ipc_begin(foreign));
    assert(md_ipc_sem(foreign,&p)==-EINVAL);
    assert(!md_ipc_finish(foreign,0));
    assert(!md_ipc_begin(observer));
    assert(owners(observer->database.handle)==2);
    for (unsigned i=0;i<2;++i) {
        p.call.args[1]=i;
        assert(md_ipc_sem(observer,&p)==0);
    }
    sqlite3_stmt *q=NULL;
    assert(!md_ipc_query(observer,"SELECT count(*) FROM undo",&q));
    assert(sqlite3_step(q)==SQLITE_ROW && !sqlite3_column_int(q,0));
    sqlite3_finalize(q);
    assert(!md_ipc_finish(observer,0));
    md_ipc_close(foreign); md_ipc_close(observer); md_identity_release(&p.identity);
    assert(md_test_open_fds()==before);
    puts("PASS IPC dead-owner recovery across namespaces: undo, zero adjustment, isolation and cleanup");
}
static void attachment_lifetime(const char *root) {
    unsigned before=md_test_open_fds();
    struct md_identity user=md_identity_new(1000,1000),other=md_identity_new(1001,1001);
    struct md_shm *s=NULL;
    assert(!md_shm_open(root,0,NULL,&s));
    struct md_shm_space *space=md_shm_space_new(); assert(space);
    struct md_shm_space *peer=md_shm_space_fork(space,1); assert(peer==space);
    struct md_shm_mapping *pending=NULL,*second=NULL;
    size_t page=getpagesize();
    unsigned long create[4]={IPC_PRIVATE,3*page-1,IPC_CREAT|0600};
    int id=(int)md_shm_call(s,space,NULL,&user,getpid(),NULL,MD_SHM_GET,create,NULL);
    assert(id>0);
    char name[256];
    snprintf(name,sizeof(name),"%s/ipc/v2/shm/segment-%d",root,id+1);
    int collision=open(name,O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600); assert(collision>=0);
    assert(md_shm_call(s,space,NULL,&user,getpid(),NULL,MD_SHM_GET,create,NULL)==-EEXIST);
    assert(md_name_retained(AT_FDCWD,name,collision));
    close(collision); assert(!unlink(name));

    /* A deferred constraint fails COMMIT, after the backing file exists.
     * The next creator must be able to use that same segment ID. */
    char path[256];
    snprintf(path,sizeof(path),"%s/ipc/v2/shm/segments.db",root);
    sqlite3 *db=NULL; assert(sqlite3_open(path,&db)==SQLITE_OK);
    assert(sqlite3_exec(db,"CREATE TABLE rejected(id INTEGER REFERENCES segments(id) DEFERRABLE INITIALLY DEFERRED);"
        "CREATE TRIGGER reject_segment AFTER INSERT ON segments BEGIN INSERT INTO rejected VALUES(-1); END;",
        NULL,NULL,NULL)==SQLITE_OK);
    assert(md_shm_call(s,space,NULL,&user,getpid(),NULL,MD_SHM_GET,create,NULL)<0);
    assert(access(name,F_OK)<0 && errno==ENOENT);
    assert(sqlite3_exec(db,"DROP TRIGGER reject_segment; DROP TABLE rejected;",NULL,NULL,NULL)==SQLITE_OK);
    assert(sqlite3_close(db)==SQLITE_OK);
    assert(md_shm_call(s,space,NULL,&user,getpid(),NULL,MD_SHM_GET,create,NULL)==id+1);
    unsigned long damaged[4]={id+1};
    assert(!truncate(name,1));
    int pair[2]; uint64_t size;
    assert(md_shm_export(s,&user,getpid(),NULL,id+1,1,pair,&size)==-EIO);
    assert(pair[0]==-1 && pair[1]==-1 && !size);
    assert(md_shm_call(s,space,&pending,&user,getpid(),NULL,MD_SHM_OPEN,damaged,NULL)==-EIO);
    assert(!pending && !md_shm_space_used(space));
    /* Physical removal can fail after commit. The ID is still gone and
     * recovery must not delete unrelated names. */
    assert(!unlink(name) && !mkdir(name,0700));
    assert(!md_shm_call(s,space,NULL,&user,getpid(),NULL,MD_SHM_REMOVE,damaged,NULL));
    assert(md_shm_call(s,space,NULL,&user,getpid(),NULL,MD_SHM_REMOVE,damaged,NULL)==-EINVAL);
    assert(!rmdir(name));
    int stale=open(name,O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600); assert(stale>=0); close(stale);
    snprintf(path,sizeof(path),"%s/ipc/v2/shm/segment-007",root);
    int unrelated=open(path,O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600); assert(unrelated>=0);
    struct md_shm *observer=NULL;
    assert(!md_shm_open(root,0,NULL,&observer)); md_shm_close(observer);
    assert(access(name,F_OK)<0 && errno==ENOENT);
    assert(md_name_retained(AT_FDCWD,path,unrelated)); close(unrelated); assert(!unlink(path));

    unsigned long open_args[4]={id};
    assert(md_shm_call(s,space,&pending,&other,getpid(),NULL,MD_SHM_OPEN,open_args,NULL)==-EACCES);
    assert(!pending && !md_shm_space_used(peer));
    int fd=(int)md_shm_call(s,space,&pending,&user,getpid(),NULL,MD_SHM_OPEN,open_args,NULL);
    assert(fd>=0 && md_shm_pending_size(pending)==3*page && md_shm_space_used(peer)); close(fd);
    struct md_shm_mapping *original=pending;
    assert(md_shm_call(s,peer,&pending,&user,getpid(),NULL,MD_SHM_OPEN,open_args,NULL)==-EBUSY);
    assert(pending==original);
    fd=(int)md_shm_call(s,peer,&second,&user,getpid(),NULL,MD_SHM_OPEN,open_args,NULL);
    assert(fd>=0); close(fd);
    assert(!md_shm_abort(&pending) && md_shm_space_used(space));
    assert(!md_shm_abort(&second) && !md_shm_space_used(space));
    struct shmid64_ds info;
    assert(!md_shm_call(s,space,NULL,&user,getpid(),NULL,MD_SHM_STAT,open_args,&info) && !info.shm_nattch);

    fd=(int)md_shm_call(s,space,&pending,&user,getpid(),NULL,MD_SHM_OPEN,open_args,NULL);
    assert(fd>=0); close(fd);
    unsigned long address[4]={page*8};
    assert(!md_shm_call(NULL,peer,&pending,NULL,getpid(),NULL,MD_SHM_ATTACHED,address,NULL));
    assert(!pending && md_shm_space_used(space));
    assert(!md_shm_unmapped(space,address[0]+page,0,getpid(),NULL));
    assert(!md_shm_call(s,space,NULL,&user,getpid(),NULL,MD_SHM_STAT,open_args,&info) && info.shm_nattch==1);
    assert(!md_shm_unmapped(peer,address[0]+page,page,getpid(),NULL));
    assert(!md_shm_intersects(space,address[0]+page,page));
    struct md_shm_space *child=md_shm_space_fork(space,0);
    assert(child && md_shm_space_used(child));
    assert(!md_shm_unmapped(space,address[0],3*page,getpid(),NULL));
    assert(!md_shm_space_used(peer) && md_shm_space_used(child));
    assert(!md_shm_space_release(&child) && !child && !md_shm_space_release(&child));
    assert(!md_shm_call(s,space,NULL,&user,getpid(),NULL,MD_SHM_STAT,open_args,&info) && !info.shm_nattch);
    assert(!md_shm_call(s,space,NULL,&user,getpid(),NULL,MD_SHM_REMOVE,open_args,NULL));
    assert(!md_shm_space_release(&peer) && !peer && space);
    assert(!md_shm_space_release(&space) && !space);
    md_shm_close(s);
    md_identity_release(&user); md_identity_release(&other);
    assert(md_test_open_fds()==before);
    puts("PASS SHM creation collision, pending ownership, cancel, fragment and fork lifetime");
}
static size_t locked_bytes(pid_t child) {
    char path[64],line[256];
    snprintf(path,sizeof(path),"/proc/%d/status",child);
    FILE *f=fopen(path,"r"); assert(f);
    size_t kb=SIZE_MAX;
    while (fgets(line,sizeof(line),f))
        if (sscanf(line,"VmLck: %zu kB",&kb)==1) break;
    assert(!fclose(f) && kb!=SIZE_MAX);
    return kb*1024;
}
static pid_t start_holder(int *channel) {
    int pair[2]; assert(!socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair));
    pid_t pid=md_shm_resident_start(pair[1]); assert(pid>0);
    close(pair[1]); *channel=pair[0]; return pid;
}
static void locked_shm(const char *root) {
    unsigned before=md_test_open_fds();
    struct md_identity user=md_identity_new(1000,1000),other=md_identity_new(1001,1001);
    struct md_shm *s=NULL,*foreign=NULL;
    assert(!md_shm_open(root,42,NULL,&s));
    assert(!md_shm_open(root,43,NULL,&foreign));
    unsigned long a[4]={IPC_PRIVATE,1,0600,0};
    int id=(int)md_shm_call(s,NULL,NULL,&user,getpid(),NULL,MD_SHM_GET,a,NULL); assert(id>0);
    int channel,status;
    pid_t child=start_holder(&channel);
    assert(md_shm_residency(foreign,&user,id,SHM_LOCK,getpid(),channel)==-EINVAL);
    other.caps.effective=(1ULL<<CAP_SYS_ADMIN)|(1ULL<<CAP_IPC_OWNER);
    assert(md_shm_residency(s,&other,id,SHM_LOCK,getpid(),channel)==-EPERM);
    assert(!md_shm_residency(s,&user,id,SHM_LOCK,getpid(),channel));
    size_t page=(size_t)getpagesize();
    assert(locked_bytes(child)==page);
    struct shmid64_ds st;
    assert(md_shm_query(s,&user,NULL,id,SHM_STAT_ANY,&st)==id && (st.shm_perm.mode&02000));
    assert(md_shm_residency(s,&other,id,SHM_UNLOCK,getpid(),channel)==-EPERM);
    other.caps.effective=1ULL<<CAP_IPC_LOCK;
    assert(!md_shm_residency(s,&other,id,SHM_UNLOCK,getpid(),channel));
    /* No idle process even with the launch endpoint still open. */
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    close(channel);
    child=start_holder(&channel);
    struct rlimit initial;
    assert(!getrlimit(RLIMIT_MEMLOCK,&initial));
    struct rlimit denied=initial; denied.rlim_cur=0;
    assert(!prlimit(child,RLIMIT_MEMLOCK,&denied,NULL));
    assert(md_shm_residency(s,&user,id,SHM_LOCK,getpid(),channel)==-EPERM);
    assert(!md_shm_query(s,&user,NULL,id,IPC_STAT,&st) && !(st.shm_perm.mode&02000));
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    close(channel);
    child=start_holder(&channel);
    assert(!md_shm_residency(s,&user,id,SHM_LOCK,getpid(),channel));
    assert(locked_bytes(child)==page);
    close(channel);
    assert(!kill(child,SIGKILL) && waitpid(child,&status,0)==child && WIFSIGNALED(status));
    assert(!md_shm_query(s,&user,NULL,id,IPC_STAT,&st) && !(st.shm_perm.mode&02000));
    child=start_holder(&channel);
    int retained=(int)md_shm_call(s,NULL,NULL,&user,getpid(),NULL,MD_SHM_GET,a,NULL);
    struct rlimit full=initial; full.rlim_cur=page;
    assert(!setrlimit(RLIMIT_MEMLOCK,&full));
    /* A dead holder's reservation cannot starve a different segment. */
    assert(retained>id && !md_shm_residency(s,&user,retained,SHM_LOCK,getpid(),channel));
    full.rlim_cur=2*page;
    assert(!setrlimit(RLIMIT_MEMLOCK,&full));
    assert(!md_shm_residency(s,&user,id,SHM_LOCK,getpid(),channel));
    assert(locked_bytes(child)==2*page);
    int data[2]; uint64_t size;
    assert(!md_shm_export(s,&user,getpid(),NULL,id,0,data,&size) && size==1);
    int next=(int)md_shm_call(s,NULL,NULL,&user,getpid(),NULL,MD_SHM_GET,a,NULL);
    assert(next>retained);
    a[0]=id;
    assert(!md_shm_call(s,NULL,NULL,&user,getpid(),NULL,MD_SHM_REMOVE,a,NULL));
    assert(md_shm_residency(s,&user,next,SHM_LOCK,getpid(),channel)==-ENOMEM);
    close(data[0]); close(data[1]);
    /* No intervening STAT or admission is needed to reap the export. */
    assert(!md_shm_residency(s,&user,next,SHM_LOCK,getpid(),channel));
    assert(!setrlimit(RLIMIT_MEMLOCK,&initial) && locked_bytes(child)==2*page);
    assert(!md_shm_residency(s,&user,retained,SHM_UNLOCK,getpid(),channel));
    assert(locked_bytes(child)==page);
    close(channel);
    md_shm_close(s); /* Last isolated namespace owner removes the locked object. */
    assert(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
    md_shm_close(foreign);
    md_identity_release(&user); md_identity_release(&other);
    assert(md_test_open_fds()==before);
    puts("PASS SHM_LOCK: physical VmLck, native refusal, capabilities, holder death, namespace cleanup");
}
static void exported_shm(const char *root) {
    unsigned before=md_test_open_fds();
    struct md_identity user=md_identity_new(1000,1000),other=md_identity_new(1001,1001);
    struct md_shm *s=NULL,*foreign=NULL;
    assert(!md_shm_open(root,42,NULL,&s));
    assert(!md_shm_open(root,43,NULL,&foreign));
    struct md_shm_space *space=md_shm_space_new(); assert(space);
    struct md_shm_mapping *pending=NULL;
    unsigned long a[4]={IPC_PRIVATE,4096,IPC_CREAT|0600,0};
    int id=(int)md_shm_call(s,space,&pending,&user,getpid(),NULL,MD_SHM_GET,a,NULL); assert(id>0);
    int fds[2]; uint64_t size=0;
    struct shmid64_ds indexed;
    struct shm_info inventory;
    assert(md_shm_query(s,&other,NULL,id,SHM_STAT,&indexed)==-EACCES);
    assert(md_shm_query(s,&other,NULL,id,SHM_STAT_ANY,&indexed)==id && indexed.shm_segsz==4096);
    assert(md_shm_query(foreign,&user,NULL,id,SHM_STAT_ANY,&indexed)==-EINVAL);
    assert(!md_shm_query(foreign,&user,NULL,0,SHM_INFO,&inventory) && !inventory.used_ids);
    assert(md_shm_export(foreign,&user,getpid(),NULL,id,0,fds,&size)==-EINVAL);
    assert(fds[0]==-1 && fds[1]==-1 && !size);
    assert(md_shm_export(s,&other,getpid(),NULL,id,0,fds,&size)==-EACCES);
    assert(md_shm_export(s,&user,getpid(),NULL,id,2,fds,&size)==-EINVAL);
    assert(!md_shm_export(s,&user,getpid(),NULL,id,1,fds,&size) && size==4096);
    assert((fcntl(fds[0],F_GETFL)&O_ACCMODE)==O_RDONLY);
    assert(pwrite(fds[0],"bad",3,0)==-1 && errno==EBADF);
    assert(mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_SHARED,fds[0],0)==MAP_FAILED);
    close(fds[0]); close(fds[1]);
    assert(!md_shm_export(s,&user,getpid(),NULL,id,0,fds,&size));
    char *map=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_SHARED,fds[0],0); assert(map!=MAP_FAILED);
    strcpy(map,"shared");
    assert(md_shm_query(s,&other,NULL,0,SHM_INFO,&inventory)==id);
    assert(inventory.used_ids==1 && inventory.shm_tot==1 && inventory.shm_rss==1 && !inventory.shm_swp);
    a[0]=id;
    struct shmid64_ds info;
    assert(!md_shm_call(s,space,&pending,&user,getpid(),NULL,MD_SHM_STAT,a,&info));
    assert(info.shm_nattch==1);
    assert(!md_shm_call(s,space,&pending,&user,getpid(),NULL,MD_SHM_REMOVE,a,NULL));
    md_shm_close(s); s=NULL;
    /* Only the external descriptor owns this removed segment now. */
    assert(!md_shm_open(root,42,NULL,&s));
    assert(!md_shm_call(s,space,&pending,&user,getpid(),NULL,MD_SHM_STAT,a,&info));
    assert(info.shm_nattch==1);
    int second[2];
    assert(!md_shm_export(s,&user,getpid(),NULL,id,1,second,&size));
    char bytes[8]={0}; assert(pread(second[0],bytes,6,0)==6 && !strcmp(bytes,"shared"));
    close(second[0]); close(second[1]);
    int duplicate=dup(fds[1]); assert(duplicate>=0);
    close(fds[0]); close(fds[1]); munmap(map,4096);
    assert(!md_shm_call(s,space,&pending,&user,getpid(),NULL,MD_SHM_STAT,a,&info));
    assert(info.shm_nattch==1);
    close(duplicate);
    /* A dead external lease cannot resurrect an already removed segment. */
    assert(md_shm_call(s,space,&pending,&user,getpid(),NULL,MD_SHM_STAT,a,&info)==-EINVAL);
    assert(md_shm_export(s,&user,getpid(),NULL,id,0,fds,&size)==-EINVAL);
    a[0]=IPC_PRIVATE; a[1]=4096; a[2]=IPC_CREAT|0600;
    id=(int)md_shm_call(s,space,&pending,&user,getpid(),NULL,MD_SHM_GET,a,NULL); assert(id>0);
    assert(!md_shm_export(s,&user,getpid(),NULL,id,0,fds,&size));
    a[0]=id;
    assert(!md_shm_call(s,space,&pending,&user,getpid(),NULL,MD_SHM_REMOVE,a,NULL));
    int barrier[2]; assert(!pipe2(barrier,O_CLOEXEC));
    pid_t child=fork(); assert(child>=0);
    if (!child) {
        close(barrier[0]);
        assert(write(barrier[1],"R",1)==1);
        for (;;) pause();
    }
    close(barrier[1]); close(fds[0]); close(fds[1]);
    char ready; assert(read(barrier[0],&ready,1)==1); close(barrier[0]);
    assert(!md_shm_call(s,space,&pending,&user,getpid(),NULL,MD_SHM_STAT,a,&info));
    assert(info.shm_nattch==1);
    assert(!kill(child,SIGKILL)); int status; assert(waitpid(child,&status,0)==child && WIFSIGNALED(status));
    assert(md_shm_call(s,space,&pending,&user,getpid(),NULL,MD_SHM_STAT,a,&info)==-EINVAL);
    assert(!md_shm_space_release(&space)); md_shm_close(s); md_shm_close(foreign);
    md_identity_release(&user); md_identity_release(&other);
    assert(md_test_open_fds()==before);
    puts("PASS shared-memory exports: namespace, permissions, readonly FD, RMID, creator exit, dup lifetime, cleanup");
}
static void orphan_lease(const char *root,int shm) {
    char name[256];
    snprintf(name,sizeof(name),"%s/ipc/v2/%s/owner-0000000000000011",root,shm ? "shm" : "sysv");
    int lease=open(name,O_CREAT|O_EXCL|O_RDWR|O_CLOEXEC,0600); assert(lease>=0);
    assert(!flock(lease,LOCK_EX|LOCK_NB));
    for (int released=0;released<=1;++released) {
        struct md_shm *memory=NULL;
        struct md_ipc *ipc=NULL;
        if (released) close(lease);
        if (shm) assert(!md_shm_open(root,0,NULL,&memory));
        else assert(!md_ipc_open(root,0,NULL,&ipc));
        if (released) assert(access(name,F_OK)==-1 && errno==ENOENT);
        else assert(!access(name,F_OK));
        md_shm_close(memory); md_ipc_close(ipc);
    }
}
static void isolated_namespace(void) {
    unsigned before=md_test_open_fds();
    for (unsigned i=1;i<=3;++i) {
        struct md_task_resources resources;
        fail_identity=i;
        assert(md_resources_init(&resources,NULL)==-EIO && !fail_identity);
        assert(!resources.fs && !resources.files && !resources.uts && !resources.ipc);
        assert(!md_resources_release(&resources) && md_test_open_fds()==before);
    }
    struct md_ipc_namespace *root=md_ipc_namespace_new(NULL,0);
    assert(root && md_ipc_namespace_inode(root)==1);
    identity_step=1;
    struct md_ipc_namespace *child=md_ipc_namespace_copy(root,NULL);
    assert(child && !identity_step && md_ipc_namespace_inode(child)==42);
    md_ipc_namespace_release(child); md_ipc_namespace_release(root);
}
void test_ipc_database(void) {
    test_storage_database();
    recorded_pid_identity();
    char root[]="ipc-database-XXXXXX"; assert(mkdtemp(root));
    shared_authority_lifetime(root);
    attachment_lifetime(root);
    locked_shm(root);
    exported_shm(root);
    test_shm_bridge(root);
    dead_owner_other_namespace(root);
    semaphore_arrays(root);
    struct md_ipc *ipc=NULL,*rejected=NULL;
    fixed_owner=1;
    assert(!md_ipc_open(root,0,NULL,&ipc));
    ipc_lookup_indexes(ipc->database.handle);
    assert(owners(ipc->database.handle)==1);
    assert(md_ipc_open(root,0,NULL,&rejected)==-EEXIST && !rejected);
    assert(owners(ipc->database.handle)==1);
    fixed_owner=0;
    md_ipc_close(ipc);

    struct md_shm *shm=NULL,*rejected_shm=NULL;
    fixed_owner=1;
    assert(!md_shm_open(root,0,NULL,&shm));
    char path[256]; snprintf(path,sizeof(path),"%s/ipc/v2/shm/segments.db",root);
    sqlite3 *db=NULL; assert(sqlite3_open(path,&db)==SQLITE_OK);
    test_sql_indexed_lookup(db,"SELECT info,(SELECT coalesce(sum(n),0) FROM refs WHERE segment=?1) "
        "FROM segments WHERE id=?1 AND namespace=?2");
    assert(owners(db)==1);
    assert(md_shm_open(root,0,NULL,&rejected_shm)==-EEXIST && !rejected_shm);
    assert(owners(db)==1);
    fixed_owner=0;
    md_shm_close(shm);
    assert(owners(db)==0); assert(sqlite3_close(db)==SQLITE_OK);
    orphan_lease(root,1);
    orphan_lease(root,0);
    isolated_namespace();
    assert(sqlite3_open(path,&db)==SQLITE_OK);
    assert(sqlite3_exec(db,"UPDATE metadata SET value=NULL WHERE name='boot'",NULL,NULL,NULL)==SQLITE_OK);
    assert(sqlite3_close(db)==SQLITE_OK);
    unsigned count=md_test_open_fds();
    for (unsigned i=0;i<8;++i) {
        assert(md_shm_open(root,0,NULL,&shm)==-EIO && !shm);
        assert(md_test_open_fds()==count);
    }
    snprintf(path,sizeof(path),"%s/ipc/v2/sysv/ipc.db",root);
    assert(sqlite3_open(path,&db)==SQLITE_OK);
    assert(sqlite3_exec(db,"UPDATE metadata SET value=NULL WHERE name='boot'",NULL,NULL,NULL)==SQLITE_OK);
    assert(sqlite3_close(db)==SQLITE_OK);
    for (unsigned i=0;i<8;++i) {
        assert(md_ipc_open(root,0,NULL,&ipc)==-EIO && !ipc);
        assert(md_test_open_fds()==count);
    }
    assert(!md_private_tree_discard(AT_FDCWD,root));
    puts("PASS IPC admission failure preserves live ownership and closes corrupt-database resources");
}
