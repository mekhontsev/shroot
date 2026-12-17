#define _GNU_SOURCE
#include "test_format.h"
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/input.h>
#include <linux/netlink.h>
#include <linux/uinput.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/syscall.h>
#include <unistd.h>

struct upload { int fd,result,error; struct ff_effect effect; };
static void *upload(void *context) {
    struct upload *u=context;
    u->result=ioctl(u->fd,EVIOCSFF,&u->effect); u->error=errno; return NULL;
}
static struct input_event receive(int fd) {
    struct pollfd p={fd,POLLIN,0};
    /* EVENT_WAIT: kernel-compatible input readiness; timeout fails the test. */
    assert(poll(&p,1,10000)==1 && p.revents&POLLIN);
    struct input_event e; assert(read(fd,&e,sizeof(e))==sizeof(e)); return e;
}
static int monitor_events(int filtered) {
    int fd=socket(AF_NETLINK,SOCK_RAW|SOCK_NONBLOCK|SOCK_CLOEXEC,NETLINK_KOBJECT_UEVENT);
    assert(fd>=0);
    int one=1;
    struct sockaddr_nl address={.nl_family=AF_NETLINK,.nl_groups=3};
    assert(!bind(fd,(void *)&address,sizeof(address)));
    if (!filtered) {
        assert(!setsockopt(fd,SOL_NETLINK,NETLINK_PKTINFO,&one,sizeof(one)));
        return fd;
    }
    assert(!setsockopt(fd,SOL_SOCKET,SO_PASSCRED,&one,sizeof(one)));
    /* Select the udev copy and discard everything except its first byte. */
    struct sock_filter code[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,0x6c696275,0,1),
        BPF_STMT(BPF_RET|BPF_K,1),
        BPF_STMT(BPF_RET|BPF_K,0),
    };
    struct sock_fprog program={.len=sizeof(code)/sizeof(*code),.filter=code};
    int alias=dup(fd); assert(alias>=0);
    assert(!setsockopt(alias,SOL_SOCKET,SO_ATTACH_FILTER,&program,sizeof(program)));
    close(alias);
    struct sock_filter retained[sizeof(code)/sizeof(*code)];
    socklen_t count=program.len;
    assert(!getsockopt(fd,SOL_SOCKET,SO_GET_FILTER,retained,&count));
    assert(count==program.len && !memcmp(code,retained,sizeof(code)));
    return fd;
}
static void check_unfiltered(int fd) {
    for (unsigned group=1;group<=2;++group) {
        int bytes=0;
        assert(!ioctl(fd,FIONREAD,&bytes) && bytes>40);
        char first=0;
        struct iovec vectors[1024]={{&first,1}};
        struct sockaddr_nl source={0};
        union { struct cmsghdr align; unsigned char data[CMSG_SPACE(sizeof(struct nl_pktinfo))]; } control;
        struct msghdr message={.msg_name=&source,.msg_namelen=sizeof(source),.msg_iov=vectors,.msg_iovlen=1024,
            .msg_control=control.data,.msg_controllen=sizeof(control)};
        assert(recvmsg(fd,&message,MSG_PEEK|MSG_TRUNC)==bytes && (message.msg_flags&MSG_TRUNC));
        assert(source.nl_family==AF_NETLINK && source.nl_groups==(1U<<(group-1)) && !source.nl_pid);
        struct cmsghdr *c=CMSG_FIRSTHDR(&message);
        assert(c && c->cmsg_level==SOL_NETLINK && c->cmsg_type==NETLINK_PKTINFO);
        assert(c->cmsg_len==CMSG_LEN(sizeof(struct nl_pktinfo)) && ((struct nl_pktinfo *)CMSG_DATA(c))->group==group);
        char prefix[8];
        struct iovec parts[]={{prefix,3},{prefix+3,5}};
        assert(readv(fd,parts,2)==8 && first==prefix[0]);
        assert(!memcmp(prefix,group==1 ? "add@/dev" : "libudev",sizeof(prefix)));
    }
    close(fd);
}
static void check_events(int fd) {
    struct pollfd ready={fd,POLLIN,0};
    /* EVENT_WAIT: uinput registration publishes both kernel and udev messages. */
    assert(poll(&ready,1,10000)==1 && (ready.revents&POLLIN));
    int bytes=-1;
    assert(!ioctl(fd,FIONREAD,&bytes) && bytes==1);
    struct sockaddr_nl source={0};
    socklen_t length=sizeof(source);
    assert(recvfrom(fd,NULL,0,MSG_PEEK|MSG_TRUNC,(void *)&source,&length)==1);
    union { struct cmsghdr align; unsigned char data[CMSG_SPACE(sizeof(struct ucred))]; } control;
    char first=0;
    struct iovec byte={&first,1};
    struct sockaddr_nl sender={0};
    struct msghdr message={.msg_name=&sender,.msg_namelen=sizeof(sender),.msg_iov=&byte,.msg_iovlen=1,
        .msg_control=control.data,.msg_controllen=CMSG_LEN(sizeof(pid_t))};
    assert(recvmsg(fd,&message,MSG_PEEK)==1 && first=='l');
    struct cmsghdr *c=CMSG_FIRSTHDR(&message);
    assert(c && c->cmsg_level==SOL_SOCKET && c->cmsg_type==SCM_CREDENTIALS);
    assert(c->cmsg_len==CMSG_LEN(sizeof(pid_t)) && (message.msg_flags&MSG_CTRUNC));
    pid_t pid; memcpy(&pid,CMSG_DATA(c),sizeof(pid));
    printf("uevent: peek group=%u truncated group=%u sender=%d\n",source.nl_groups,sender.nl_groups,pid);
    assert(length==sizeof(source) && source.nl_family==AF_NETLINK && source.nl_groups==2 && !source.nl_pid);
    assert(message.msg_namelen==sizeof(sender) && !memcmp(&source,&sender,sizeof(source)) && !pid);
    message.msg_controllen=sizeof(control);
    assert(recvmsg(fd,&message,0)==1 && first=='l' && !(message.msg_flags&(MSG_TRUNC|MSG_CTRUNC)));
    c=CMSG_FIRSTHDR(&message);
    assert(c && c->cmsg_len==CMSG_LEN(sizeof(struct ucred)) && c->cmsg_type==SCM_CREDENTIALS);
    struct ucred credentials; memcpy(&credentials,CMSG_DATA(c),sizeof(credentials));
    assert(!credentials.pid && !credentials.uid && !credentials.gid);
    close(fd);
}
int main(int argc,char **argv) {
    setbuf(stdout,NULL);
    int ui=open("/dev/uinput",O_RDWR|O_NONBLOCK); assert(ui>=0);
    assert(!ioctl(ui,UI_SET_EVBIT,EV_KEY)); assert(!ioctl(ui,UI_SET_EVBIT,EV_ABS));
    assert(!ioctl(ui,UI_SET_EVBIT,EV_FF)); assert(!ioctl(ui,UI_SET_KEYBIT,BTN_SOUTH));
    assert(!ioctl(ui,UI_SET_FFBIT,FF_RUMBLE)); assert(!ioctl(ui,UI_SET_PHYS,"test/shroot-input"));
    struct uinput_setup setup={.name="Shroot virtual gamepad",.id={BUS_VIRTUAL,0x4d44,2,1},.ff_effects_max=2};
    assert(!ioctl(ui,UI_DEV_SETUP,&setup));
    for (unsigned i=0;i<2;++i) {
        struct uinput_abs_setup abs={.code=(unsigned short)i,.absinfo={.minimum=-32767,.maximum=32767}};
        assert(!ioctl(ui,UI_ABS_SETUP,&abs));
    }
    int events=argc==2 && !strcmp(argv[1],"--events");
    int monitor=events ? monitor_events(1) : -1;
    int all=events ? monitor_events(0) : -1;
    assert(!ioctl(ui,UI_DEV_CREATE));
    if (events) { check_events(monitor); check_unfiltered(all); }
    char sysname[32],path[128]; assert(ioctl(ui,UI_GET_SYSNAME(sizeof(sysname)),sysname)>0);
    test_format(path,sizeof(path),"/sys/class/input/%s",sysname);
    DIR *dir=opendir(path); assert(dir); struct dirent *e; int ev=-1;
    while ((e=readdir(dir))) if (!strncmp(e->d_name,"event",5)) {
        test_format(path,sizeof(path),"/dev/input/%s",e->d_name); ev=open(path,O_RDWR|O_NONBLOCK); break;
    }
    closedir(dir); assert(ev>=0); puts("CREATED virtual evdev through sysfs");
    if (argc==2 && !strcmp(argv[1],"--hotplug")) {
        char ack;
        /* EVENT_WAIT: the SDL observer opens the published device first. */
        assert(read(STDIN_FILENO,&ack,1)==1);
    }
    struct input_event frame[]={{.type=EV_KEY,.code=BTN_SOUTH,.value=1},{.type=EV_SYN,.code=SYN_REPORT}};
    assert(write(ui,frame,sizeof(frame))==sizeof(frame));
    struct pollfd check={ev,POLLIN,0};
    assert(poll(&check,1,0)==1 && check.revents==POLLIN);
    int ep=epoll_create1(EPOLL_CLOEXEC); assert(ep>=0);
    struct epoll_event interest={.events=EPOLLIN,.data.fd=ev},ready;
    assert(!epoll_ctl(ep,EPOLL_CTL_ADD,ev,&interest));
    assert(epoll_wait(ep,&ready,1,0)==1 && ready.events==EPOLLIN); close(ep);
    assert(syscall(SYS_read,ev,(void *)1,sizeof(frame))==-1 && errno==EFAULT);
    puts("READ copy rejected, waiting for preserved input");
    struct input_event pressed=receive(ev); assert(pressed.code==BTN_SOUTH && pressed.value==1);
    assert(receive(ev).type==EV_SYN);
    puts("INPUT delivered, requesting force feedback");
    struct upload u={.fd=ev,.effect={.type=FF_RUMBLE,.id=-1,.u.rumble={1000,2000},.replay={100,0}}};
    pthread_t thread; assert(!pthread_create(&thread,NULL,upload,&u));
    struct input_event request=receive(ui); assert(request.type==EV_UINPUT && request.code==UI_FF_UPLOAD);
    struct uinput_ff_upload reply={.request_id=(unsigned)request.value};
    assert(!ioctl(ui,UI_BEGIN_FF_UPLOAD,&reply)); assert(reply.effect.u.rumble.strong_magnitude==1000);
    assert(!ioctl(ui,UI_END_FF_UPLOAD,&reply));
    puts("FF acknowledged, waiting for caller");
    assert(!pthread_join(thread,NULL)); assert(!u.result && u.effect.id>=0);
    struct input_event play={.type=EV_FF,.code=(unsigned short)u.effect.id,.value=1};
    assert(write(ev,&play,sizeof(play))==sizeof(play)); assert(receive(ui).value==1);
    u.effect.id=-1; assert(!pthread_create(&thread,NULL,upload,&u));
    request=receive(ui); assert(request.type==EV_UINPUT);
    close(ui); assert(!pthread_join(thread,NULL)); assert(u.result==-1 && u.error==ENODEV);
    assert(read(ev,frame,sizeof(frame))==-1 && errno==ENODEV); close(ev);
    puts("PASS guest uinput: sysfs, input, EFAULT rollback, async FF, output, owner-close cancellation");
    return 0;
}
