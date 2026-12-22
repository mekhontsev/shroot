#define _GNU_SOURCE
#include "test_child.h"
#include "test_fd_rights.h"
#include "test_fd_set.h"
#include <linux/bpf.h>
#include <sched.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>

#define FAILS(call, error) assert((call)==-1 && errno==(error))
#define COUNT(array) (sizeof(array)/sizeof((array)[0]))

static int bpf(unsigned command,union bpf_attr *attr) {
    return syscall(SYS_bpf,command,attr,sizeof(*attr));
}

static int transfer(int fd) {
    int sockets[2];
    assert(fd>=0 && !socketpair(AF_UNIX,SOCK_STREAM,0,sockets));
    md_test_send_fd(sockets[0],fd,0);
    assert(!close(fd));
    int received=md_test_receive_fd(sockets[1],0);
    assert(!close(sockets[0]) && !close(sockets[1]));
    return received;
}

static int info(int fd,void *buffer,unsigned size) {
    union bpf_attr attr={.info={.bpf_fd=fd,.info_len=size,.info=(uintptr_t)buffer}};
    if (bpf(BPF_OBJ_GET_INFO_BY_FD,&attr)<0) return -1;
    assert(attr.info.info_len<=size);
    return attr.info.info_len;
}

static int by_id(unsigned command,unsigned id) {
    union bpf_attr attr={.start_id=id};
    int fd=bpf(command,&attr);
    if (fd>=0) assert(fcntl(fd,F_GETFD)==FD_CLOEXEC);
    return fd;
}

static unsigned program_id(int fd,unsigned type) {
    struct bpf_prog_info p={0};
    assert(info(fd,&p,sizeof(p))>=(int)(offsetof(struct bpf_prog_info,name)+sizeof(p.name))
           && p.type==type && p.id && !memcmp(p.name,"md_device",sizeof("md_device")));
    return p.id;
}

static int load(unsigned type,const struct bpf_insn *code,unsigned count) {
    union bpf_attr attr={.prog_type=type,.insn_cnt=count,.insns=(uintptr_t)code,
        .license=(uintptr_t)"MIT",.prog_name="md_device"};
    int fd=bpf(BPF_PROG_LOAD,&attr);
    if (fd>=0) assert(fcntl(fd,F_GETFD)==FD_CLOEXEC);
    return fd;
}

static const struct bpf_insn allow[]={
    {.code=BPF_ALU64|BPF_MOV,.imm=1}, {.code=BPF_JMP|BPF_EXIT}
};

static int device_program(void) {
    int fd=load(BPF_PROG_TYPE_CGROUP_DEVICE,allow,COUNT(allow));
    assert(fd>=0);
    return fd;
}

static void check_instructions(int fd,const void *expected,unsigned length) {
    unsigned sizes[]={0,1,7,length,length+17,32768};
    for (size_t i=0;i<COUNT(sizes);++i) {
        unsigned capacity=sizes[i], copied=capacity<length ? capacity : length;
        unsigned char *output=malloc(capacity+8);
        assert(output);
        memset(output,0xa5,capacity+8);
        struct bpf_prog_info p={.xlated_prog_len=capacity,.xlated_prog_insns=(uintptr_t)output};
        assert(info(fd,&p,sizeof(p))>=80 && p.xlated_prog_len==length
               && p.xlated_prog_insns==(uintptr_t)output && !memcmp(output,expected,copied));
        for (unsigned j=copied;j<capacity+8;++j) assert(output[j]==0xa5);
        free(output);
    }
    for (uintptr_t invalid=0;invalid<=1;++invalid) {
        struct bpf_prog_info p={.xlated_prog_len=length,.xlated_prog_insns=invalid};
        FAILS(info(fd,&p,sizeof(p)),EFAULT);
    }
    unsigned type=0;
    assert(info(fd,&type,sizeof(type))==sizeof(type) && type==BPF_PROG_TYPE_CGROUP_DEVICE);
}

static int attach(int target,int program) {
    union bpf_attr attr={.target_fd=target,.attach_bpf_fd=program,.attach_type=BPF_CGROUP_DEVICE,
        .attach_flags=BPF_F_ALLOW_MULTI};
    return bpf(BPF_PROG_ATTACH,&attr);
}

static void detach(int target,int program) {
    union bpf_attr attr={.target_fd=target,.attach_bpf_fd=program,.attach_type=BPF_CGROUP_DEVICE};
    assert(!bpf(BPF_PROG_DETACH,&attr));
}

static union bpf_attr query(int target,unsigned flags,unsigned *ids,unsigned capacity,int error) {
    union bpf_attr attr={.query={.target_fd=target,.attach_type=BPF_CGROUP_DEVICE,
        .query_flags=flags,.prog_ids=(uintptr_t)ids,.prog_cnt=capacity}};
    if (error) FAILS(bpf(BPF_PROG_QUERY,&attr),error);
    else assert(!bpf(BPF_PROG_QUERY,&attr));
    return attr;
}

static void expect_programs(int target,unsigned flags,const unsigned *expected,unsigned count) {
    unsigned ids[64*18]={0};
    assert(count<=COUNT(ids));
    union bpf_attr attr=query(target,flags,ids,count>64 ? count : 64,0);
    assert(attr.query.prog_cnt==count);
    assert(attr.query.attach_flags==(count && !flags ? BPF_F_ALLOW_MULTI : 0));
    if (count) assert(!memcmp(ids,expected,count*sizeof(*expected)));
}

static int create_map(unsigned type,unsigned key,unsigned value) {
    union bpf_attr attr={.map_type=type,.key_size=key,.value_size=value,.max_entries=3,
        .map_name="md_devices"};
    return bpf(BPF_MAP_CREATE,&attr);
}

static unsigned map_id(int fd) {
    struct bpf_map_info m={0};
    assert(info(fd,&m,sizeof(m))>=24 && m.type==BPF_MAP_TYPE_HASH && m.id && m.key_size==8
           && m.value_size==4 && m.max_entries==3 && !m.map_flags);
    return m.id;
}

static int element(int fd,unsigned command,const uint64_t *key,void *output,unsigned flags) {
    union bpf_attr attr={.map_fd=fd,.key=(uintptr_t)key,.value=(uintptr_t)output,.flags=flags};
    return bpf(command,&attr);
}

static int update(int fd,uint64_t key,unsigned value,unsigned flags) {
    return element(fd,BPF_MAP_UPDATE_ELEM,&key,&value,flags);
}

static unsigned lookup(int fd,uint64_t key) {
    unsigned value=0;
    assert(!element(fd,BPF_MAP_LOOKUP_ELEM,&key,&value,0));
    return value;
}

static void map_elements(int fd) {
    unsigned value;
    uint64_t key=5,next,first;
    FAILS(element(fd,BPF_MAP_LOOKUP_ELEM,&key,&value,0),ENOENT);
    FAILS(element(fd,BPF_MAP_GET_NEXT_KEY,NULL,&next,0),ENOENT);
    FAILS(update(fd,5,10,BPF_EXIST),ENOENT);
    const uint64_t keys[]={5,9,101};
    for (size_t i=0;i<COUNT(keys);++i) assert(!update(fd,keys[i],keys[i]*3,BPF_NOEXIST));
    FAILS(update(fd,5,0,BPF_NOEXIST),EEXIST);
    FAILS(update(fd,6,0,BPF_ANY),E2BIG);
    FAILS(update(fd,5,0,3),EINVAL);
    assert(!update(fd,5,123,BPF_EXIST) && lookup(fd,5)==123);
    FAILS(element(fd,BPF_MAP_LOOKUP_ELEM,&key,(void *)1,0),EFAULT);
    assert(!element(fd,BPF_MAP_GET_NEXT_KEY,NULL,&first,0));
    key=999;
    assert(!element(fd,BPF_MAP_GET_NEXT_KEY,&key,&next,0) && next==first);
    unsigned seen=0;
    for (;;) {
        key=next;
        size_t i=0;
        while (i<COUNT(keys) && keys[i]!=key) ++i;
        assert(i<COUNT(keys) && !(seen&(1U<<i)));
        seen|=1U<<i;
        if (element(fd,BPF_MAP_GET_NEXT_KEY,&key,&next,0)<0) break;
    }
    assert(errno==ENOENT && seen==(1U<<COUNT(keys))-1);
    key=9;
    assert(!element(fd,BPF_MAP_DELETE_ELEM,&key,NULL,0));
    FAILS(element(fd,BPF_MAP_DELETE_ELEM,&key,NULL,0),ENOENT);
    assert(!update(fd,6,77,BPF_ANY));
    int other=dup(fd);
    assert(other>=0 && lookup(other,6)==77 && !close(other));
}

static void maps(int directory) {
    int fd=create_map(BPF_MAP_TYPE_HASH,8,4);
    assert(fd>=0 && fcntl(fd,F_GETFD)==FD_CLOEXEC);
    unsigned id=map_id(fd);
    map_elements(fd);
    struct bpf_insn code[]={
        {.code=BPF_LD|BPF_IMM|BPF_DW,.dst_reg=1,.src_reg=BPF_PSEUDO_MAP_FD,.imm=fd},{0},
        {.code=BPF_ST|BPF_MEM|BPF_DW,.dst_reg=10,.off=-8},
        {.code=BPF_ALU64|BPF_MOV|BPF_X,.dst_reg=2,.src_reg=10},
        {.code=BPF_ALU64|BPF_ADD,.dst_reg=2,.imm=-8},
        {.code=BPF_JMP|BPF_CALL,.imm=BPF_FUNC_map_lookup_elem},
        {.code=BPF_ALU64|BPF_MOV,.imm=1},{.code=BPF_JMP|BPF_EXIT}
    };
    int program=load(BPF_PROG_TYPE_CGROUP_DEVICE,code,COUNT(code));
    unsigned ids[64]={0};
    struct bpf_prog_info p={.nr_map_ids=COUNT(ids),.map_ids=(uintptr_t)ids};
    assert(program>=0 && info(program,&p,sizeof(p))>=80 && p.nr_map_ids==1 && ids[0]==id);
    assert(code[0].imm==fd);
    code[0].imm=id;
    check_instructions(program,code,sizeof(code));
    assert(!attach(directory,program) && !close(fd));
    fd=by_id(BPF_MAP_GET_FD_BY_ID,id);
    assert(fd>=0 && lookup(fd,5)==123);
    fd=transfer(fd);
    assert(map_id(fd)==id && lookup(fd,6)==77 && !close(fd));
    detach(directory,program);
    assert(!close(program));
    FAILS(by_id(BPF_MAP_GET_FD_BY_ID,id),ENOENT);
    FAILS(create_map(BPF_MAP_TYPE_ARRAY,8,4),EOPNOTSUPP);
    FAILS(create_map(BPF_MAP_TYPE_HASH,0,4),EINVAL);
    FAILS(create_map(BPF_MAP_TYPE_HASH,8,4097),E2BIG);
}

static int subgroup(int parent,const char *name) {
    assert(!mkdirat(parent,name,0755));
    int fd=openat(parent,name,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    assert(fd>=0);
    return fd;
}

static void wait_success(pid_t pid) {
    int status;
    /* EVENT_WAIT: supervised deadline bounds child inspection and exit. */
    assert(md_test_wait_child(&pid,&status,0)>0 && status==0);
}

static void inherited(int directory,const unsigned *ids) {
    int child=subgroup(directory,"child");
    expect_programs(child,0,NULL,0);
    expect_programs(child,BPF_F_QUERY_EFFECTIVE,ids,2);
    int program=device_program();
    unsigned effective[]={program_id(program,BPF_PROG_TYPE_CGROUP_DEVICE),ids[0],ids[1]};
    assert(!attach(child,program) && !close(program));
    expect_programs(child,BPF_F_QUERY_EFFECTIVE,effective,3);
    assert(!unlinkat(directory,"child",AT_REMOVEDIR));
    unsigned unused[64];
    query(child,0,unused,COUNT(unused),ENODEV);
    FAILS(by_id(BPF_PROG_GET_FD_BY_ID,effective[0]),ENOENT);
    assert(!close(child));
}

static void attachments(int directory,const char *self) {
    expect_programs(directory,0,NULL,0);
    struct bpf_insn deny[]={allow[0],allow[1]};
    deny[0].imm=0;
    int first=device_program();
    int second=load(BPF_PROG_TYPE_CGROUP_DEVICE,deny,COUNT(deny));
    unsigned ids[]={program_id(first,BPF_PROG_TYPE_CGROUP_DEVICE),
                    program_id(second,BPF_PROG_TYPE_CGROUP_DEVICE)};
    assert(ids[0]!=ids[1]);
    check_instructions(first,allow,sizeof(allow));
    assert(!attach(directory,first));
    FAILS(attach(directory,first),EEXIST);
    assert(!attach(directory,second));
    expect_programs(directory,0,ids,2);
    unsigned short_ids[2]={0};
    union bpf_attr attr=query(directory,0,short_ids,1,ENOSPC);
    assert(attr.query.prog_cnt==2 && attr.query.attach_flags==BPF_F_ALLOW_MULTI
           && short_ids[0]==ids[0] && !short_ids[1]);
    attr=query(directory,0,NULL,0,0);
    assert(attr.query.prog_cnt==2 && attr.query.attach_flags==BPF_F_ALLOW_MULTI);
    query(directory,0,(void *)1,2,EFAULT);
    expect_programs(directory,0,ids,2);
    /* A logical attachment records metadata, not a device access policy. */
    int dev=open("/dev/null",O_WRONLY);
    assert(dev>=0 && write(dev,"x",1)==1 && !close(dev));
    inherited(directory,ids);

    int copy=dup(first);
    assert(copy>=0 && !close(first) && program_id(copy,BPF_PROG_TYPE_CGROUP_DEVICE)==ids[0]);
    pid_t pid=fork();
    assert(pid>=0);
    if (!pid) {
        assert(!prctl(PR_SET_DUMPABLE,0,0,0,0));
        assert(program_id(copy,BPF_PROG_TYPE_CGROUP_DEVICE)==ids[0]);
        expect_programs(directory,0,ids,2);
        int fd=by_id(BPF_PROG_GET_FD_BY_ID,ids[0]);
        assert(fd>=0 && program_id(fd,BPF_PROG_TYPE_CGROUP_DEVICE)==ids[0] && !close(fd));
        char number[16],identity[16];
        snprintf(number,sizeof(number),"%d",copy);
        snprintf(identity,sizeof(identity),"%u",ids[0]);
        execl(self,self,"cgroup-bpf","inspect",number,identity,(char *)NULL);
        perror(self);
        _exit(1);
    }
    wait_success(pid);
    assert(!close(copy));
    first=by_id(BPF_PROG_GET_FD_BY_ID,ids[0]);
    assert(first>=0);
    detach(directory,first);
    assert(!close(first));
    FAILS(by_id(BPF_PROG_GET_FD_BY_ID,ids[0]),ENOENT);
    detach(directory,second);
    assert(program_id(second,BPF_PROG_TYPE_CGROUP_DEVICE)==ids[1] && !close(second));
    FAILS(by_id(BPF_PROG_GET_FD_BY_ID,ids[1]),ENOENT);
}

static void control_io(int directory,const char *root) {
    int fd=device_program();
    unsigned id=program_id(fd,BPF_PROG_TYPE_CGROUP_DEVICE);
    fd=transfer(fd);
    assert(program_id(fd,BPF_PROG_TYPE_CGROUP_DEVICE)==id);
    char byte;
    FAILS(read(fd,&byte,1),EINVAL);
    FAILS(write(fd,"x",1),EINVAL);
    FAILS(lseek(fd,0,SEEK_SET),ESPIPE);
    struct stat st;
    assert(!fstat(fd,&st) && !st.st_uid);
    assert(!mount(NULL,root,NULL,MS_REMOUNT|MS_RDONLY,NULL));
    expect_programs(directory,0,NULL,0);
    FAILS(attach(directory,fd),EROFS);
    assert(!mount(NULL,root,NULL,MS_REMOUNT,NULL));
    assert(!attach(directory,fd));
    detach(directory,fd);
    assert(!close(fd));
    FAILS(by_id(BPF_PROG_GET_FD_BY_ID,id),ENOENT);
}

static void failed_publication(void) {
    int fd=device_program();
    unsigned last=program_id(fd,BPF_PROG_TYPE_CGROUP_DEVICE);
    assert(!close(fd));
    int fillers[32];
    struct rlimit saved;
    assert(!getrlimit(RLIMIT_NOFILE,&saved));
    struct rlimit limit={COUNT(fillers),saved.rlim_max};
    assert(!setrlimit(RLIMIT_NOFILE,&limit));
    size_t n=0;
    while ((fd=open("/dev/null",O_RDONLY))>=0) {
        assert(n<COUNT(fillers));
        fillers[n++]=fd;
    }
    assert(errno==EMFILE);
    FAILS(load(BPF_PROG_TYPE_CGROUP_DEVICE,allow,COUNT(allow)),EMFILE);
    while (n) assert(!close(fillers[--n]));
    assert(!setrlimit(RLIMIT_NOFILE,&saved));
    FAILS(by_id(BPF_PROG_GET_FD_BY_ID,last+1),ENOENT);
    fd=device_program();
    assert(program_id(fd,BPF_PROG_TYPE_CGROUP_DEVICE)>last && !close(fd));
}

static void query_abi(int directory) {
    union { union bpf_attr attr; unsigned char bytes[160]; } request;
    memset(&request,0,sizeof(request));
    request.attr.query.target_fd=directory;
    request.attr.query.attach_type=BPF_CGROUP_DEVICE;
    size_t minimum=offsetof(union bpf_attr,query.prog_cnt)+sizeof(request.attr.query.prog_cnt);
    assert(!syscall(SYS_bpf,BPF_PROG_QUERY,&request,minimum));
    assert(!syscall(SYS_bpf,BPF_PROG_QUERY,&request,sizeof(request)));
    request.bytes[32]=1;
    FAILS(syscall(SYS_bpf,BPF_PROG_QUERY,&request,33),E2BIG);
}

static void quotas(int directory) {
    enum { width=64, levels=18 };
    int programs[width+1],groups[levels];
    unsigned ids[width+1],expected[width*levels];
    for (size_t i=0;i<COUNT(programs);++i) {
        programs[i]=device_program();
        ids[i]=program_id(programs[i],BPF_PROG_TYPE_CGROUP_DEVICE);
    }
    for (unsigned i=0;i<levels;++i) {
        groups[i]=i ? subgroup(groups[i-1],"child") : directory;
        for (unsigned j=0;j<width;++j) assert(!attach(groups[i],programs[j]));
        if (!i) {
            FAILS(attach(directory,programs[width]),E2BIG);
            expect_programs(directory,0,ids,width);
        }
        memcpy(expected+width*i,ids,width*sizeof(*ids));
    }
    /* The 4608-byte ID list exceeds the filesystem's inline reply. */
    expect_programs(groups[levels-1],BPF_F_QUERY_EFFECTIVE,expected,COUNT(expected));
    for (unsigned j=0;j<width;++j) detach(directory,programs[j]);
    for (unsigned i=levels-1;i>0;--i) {
        assert(!close(groups[i]));
        assert(!unlinkat(groups[i-1],"child",AT_REMOVEDIR));
    }
    for (size_t i=0;i<COUNT(programs);++i) assert(!close(programs[i]));
    for (size_t i=0;i<COUNT(ids);++i) FAILS(by_id(BPF_PROG_GET_FD_BY_ID,ids[i]),ENOENT);

    struct bpf_insn *code=malloc(4097*sizeof(*code));
    assert(code);
    for (unsigned i=0;i<4095;++i) code[i]=allow[0];
    code[4095]=allow[1];
    int fd=load(BPF_PROG_TYPE_CGROUP_DEVICE,code,4096);
    assert(fd>=0);
    check_instructions(fd,code,4096*sizeof(*code));
    assert(!close(fd));
    code[4095]=allow[0];
    code[4096]=allow[1];
    FAILS(load(BPF_PROG_TYPE_CGROUP_DEVICE,code,4097),E2BIG);
    free(code);
}

static void rejected(int directory) {
    FAILS(load(BPF_PROG_TYPE_SOCKET_FILTER,allow,COUNT(allow)),EOPNOTSUPP);
    int fd=load(BPF_PROG_TYPE_CGROUP_SKB,allow,COUNT(allow));
    assert(fd>=0);
    unsigned id=program_id(fd,BPF_PROG_TYPE_CGROUP_SKB);
    FAILS(attach(directory,fd),EINVAL);
    union bpf_attr network={.target_fd=directory,.attach_bpf_fd=fd,.attach_type=BPF_CGROUP_INET_INGRESS};
    FAILS(bpf(BPF_PROG_ATTACH,&network),EOPNOTSUPP);
    assert(!close(fd));
    FAILS(by_id(BPF_PROG_GET_FD_BY_ID,id),ENOENT);
    union bpf_attr empty={0};
    FAILS(bpf(BPF_MAP_CREATE,&empty),EINVAL);
    FAILS(bpf(BPF_BTF_LOAD,&empty),EINVAL);
    FAILS(bpf(UINT_MAX,&empty),EINVAL);
    struct bpf_insn bad[]={{.code=BPF_JMP|BPF_CALL,.imm=BPF_FUNC_map_update_elem},allow[1]};
    FAILS(load(BPF_PROG_TYPE_CGROUP_DEVICE,bad,COUNT(bad)),EOPNOTSUPP);
    bad[0]=(struct bpf_insn){.code=BPF_JMP|BPF_JA,.off=4};
    FAILS(load(BPF_PROG_TYPE_CGROUP_DEVICE,bad,COUNT(bad)),EINVAL);
    fd=open("/dev/null",O_RDONLY);
    assert(fd>=0);
    unsigned ids[64];
    query(fd,0,ids,COUNT(ids),EINVAL);
    struct bpf_prog_info p={0};
    FAILS(info(fd,&p,sizeof(p)),EINVAL);
    assert(!close(fd));
    pid_t pid=fork();
    assert(pid>=0);
    if (!pid) {
        assert(!setuid(123));
        FAILS(load(BPF_PROG_TYPE_CGROUP_DEVICE,allow,COUNT(allow)),EPERM);
        _exit(0);
    }
    wait_success(pid);
}

static void repeated_disposal(int directory) {
    unsigned ids[80];
    for (size_t i=0;i<COUNT(ids);++i) {
        int fd=device_program();
        ids[i]=program_id(fd,BPF_PROG_TYPE_CGROUP_DEVICE);
        for (size_t j=0;j<i;++j) assert(ids[i]!=ids[j]);
        assert(!attach(directory,fd));
        detach(directory,fd);
        assert(!close(fd));
        FAILS(by_id(BPF_PROG_GET_FD_BY_ID,ids[i]),ENOENT);
    }
    expect_programs(directory,0,NULL,0);
}

static struct md_test_fd_set inventory(char ***targets) {
    DIR *dir=opendir("/proc/thread-self/fd");
    assert(dir);
    struct md_test_fd_set set=md_test_fd_snapshot(dir,1);
    *targets=calloc(set.count,sizeof(char *));
    assert(*targets || !set.count);
    for (size_t i=0;i<set.count;++i) {
        char number[16],path[PATH_MAX];
        snprintf(number,sizeof(number),"%d",set.numbers[i]);
        ssize_t n=readlinkat(dirfd(dir),number,path,sizeof(path));
        assert(n>0 && (size_t)n<sizeof(path));
        (*targets)[i]=strndup(path,n);
        assert((*targets)[i]);
    }
    assert(!closedir(dir));
    return set;
}

int test_cgroup_bpf_guest(int argc,char **argv) {
    if (argc==5 && !strcmp(argv[2],"inspect")) {
        int fd=atoi(argv[3]);
        assert(program_id(fd,BPF_PROG_TYPE_CGROUP_DEVICE)==strtoul(argv[4],NULL,10));
        assert(!close(fd));
        return 0;
    }
    assert((argc==2 || argc==3) && !unshare(CLONE_NEWNS));
    /* Warm the table-owned SCM transport before observing application FDs. */
    assert(!close(transfer(open("/dev/null",O_RDONLY))));
    char **original,**current;
    struct md_test_fd_set before=inventory(&original);
    char *root;
    assert(asprintf(&root,"%s/md-bpf-XXXXXX",argc==3 ? argv[2] : "/tmp")>0);
    assert(mkdtemp(root) && !mount("none",root,"cgroup2",0,NULL));
    int parent=open(root,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    assert(parent>=0);
    int directory=subgroup(parent,"test");
    maps(directory);
    attachments(directory,argv[0]);
    control_io(directory,root);
    failed_publication();
    query_abi(directory);
    quotas(directory);
    rejected(directory);
    repeated_disposal(directory);
    assert(!close(directory) && !unlinkat(parent,"test",AT_REMOVEDIR) && !close(parent));
    assert(!umount2(root,MNT_DETACH) && !rmdir(root));
    free(root);
    struct md_test_fd_set after=inventory(&current);
    assert(!md_test_fd_additions(before,after,NULL,0));
    for (size_t i=0;i<before.count;++i) {
        assert(!strcmp(original[i],current[i]));
        free(original[i]);
        free(current[i]);
    }
    free(original);
    free(current);
    free(before.numbers);
    free(after.numbers);
    puts("PASS guest cgroup BPF: maps, programs, inherited attachments, control FD lifetime and limits");
    return 0;
}
