#define _GNU_SOURCE
#include "usb_session.h"
#include "device_events.h"
#include "device_files.h"
#include "device_provider.h"
#include "device_tree.h"
#include "file_permissions.h"
#include "private_tree.h"
#include "provider_tree.h"
#include <linux/usbdevice_fs.h>
#include <linux/magic.h>
#include <linux/usb/ch9.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/sysmacros.h>

enum { USB_MAJOR=189 };
struct usb_device {
    struct md_control_file device;
    struct md_provider_tree *dev,*sys;
    struct md_device_events *events;
    char node[32],path[80],alias[64],number[48],configuration[112],properties[320];
    size_t size;
    int published,linked,listed,configured,created;
};

/* bConfigurationValue is not the first entry in the descriptor table.
 * Prefer the selected device's pinned kernel attribute. Without sysfs
 * access, query the device only when the guest requests this attribute. */
struct config {
    atomic_uint refs;
    struct md_control_file device;
    int attribute;
    char text[8];
    size_t size;
};
static void *config_retain(void *context) {
    struct config *c=context;
    atomic_fetch_add_explicit(&c->refs,1,memory_order_relaxed);
    return c;
}
static void config_release(void *context) {
    struct config *c=context;
    if (atomic_fetch_sub_explicit(&c->refs,1,memory_order_acq_rel)!=1) return;
    if (c->attribute>=0) close(c->attribute);
    md_control_file_release(c->device);
    free(c);
}
static int config_stat(void *context,struct stat *st) {
    struct config *c=context;
    int r=c->device.ops->stat(c->device.context,st);
    if (!r) {
        st->st_dev=makedev(0,98); st->st_rdev=0;
        st->st_mode=S_IFREG|0444; st->st_size=getpagesize();
    }
    return r;
}
static int config_access(void *context,const struct md_identity *id,unsigned mode) {
    struct stat st;
    int r=config_stat(context,&st);
    return r ? r : md_file_permissions(&st,mode,id);
}
static int config_query(struct config *source,char *text,size_t capacity) {
    if (source->attribute>=0) {
        ssize_t n=pread(source->attribute,text,capacity,0);
        return n<0 ? -errno : (int)n;
    }
    int fd=source->device.ops->open_native(source->device.context,O_RDWR);
    if (fd<0) return fd;
    unsigned char value=0;
    struct usbdevfs_ctrltransfer control={.bRequestType=USB_DIR_IN,.bRequest=USB_REQ_GET_CONFIGURATION,
        .wLength=1,.timeout=1000,.data=&value};
    int n=ioctl(fd,USBDEVFS_CONTROL,&control);
    int error=n<0 ? -errno : n!=1 ? -EIO : 0;
    close(fd);
    return error ? error : !value ? 0 : snprintf(text,capacity,"%u\n",value);
}
static void *config_open(void *context,const struct md_control_opener *opener,int flags) {
    (void)opener;
    struct config *source=context;
    if ((flags&O_ACCMODE)!=O_RDONLY) { errno=EACCES; return NULL; }
    struct config *c=calloc(1,sizeof(*c));
    if (!c) return NULL;
    int n=config_query(source,c->text,sizeof(c->text));
    if (n<0) { free(c); errno=-n; return NULL; }
    atomic_init(&c->refs,1);
    c->attribute=-1;
    c->device=md_control_file_retain(source->device);
    c->size=(size_t)n;
    return c;
}
static long config_read(void *context,const struct md_control_actor *actor,void *buffer,size_t size,int64_t offset) {
    (void)actor;
    struct config *c=context;
    if ((uint64_t)offset>=c->size) return 0;
    if (size>c->size-offset) size=c->size-offset;
    memcpy(buffer,c->text+offset,size);
    return (long)size;
}
static const struct md_control_file_ops config_ops={.retain=config_retain,.release=config_release,
    .stat=config_stat,.access=config_access,.open=config_open,.read=config_read,.filesystem=SYSFS_MAGIC};
static int publish_config(struct usb_device *s) {
    struct config *c=calloc(1,sizeof(*c));
    if (!c) return -ENOMEM;
    atomic_init(&c->refs,1);
    c->device=md_control_file_retain(s->device);
    char path[96];
    snprintf(path,sizeof(path),"/sys/%s/bConfigurationValue",s->number);
    c->attribute=open(path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    snprintf(s->configuration,sizeof(s->configuration),"%s/bConfigurationValue",s->path+1);
    int error=md_device_tree_publish(s->sys,s->configuration,(struct md_control_file){&config_ops,c});
    config_release(c);
    return error;
}
static unsigned word(const unsigned char *p) { return p[0]|((unsigned)p[1]<<8); }
static int publish(struct usb_device *s,int fd) {
    struct stat st;
    int status=s->device.ops->stat(s->device.context,&st);
    if (status || major(st.st_rdev)!=USB_MAJOR) return status ? status : -ENODEV;
    unsigned number=minor(st.st_rdev),bus=number/128+1,address=number%128+1;
    if (bus>255 || address>127) return -ENODEV;
    char name[24],directory[32],target[96];
    if (address==1) snprintf(name,sizeof(name),"usb%u",bus);
    else snprintf(name,sizeof(name),"%u-%u",bus,address-1);
    snprintf(directory,sizeof(directory),"bus/usb/%03u",bus);
    snprintf(s->node,sizeof(s->node),"bus/usb/%03u/%03u",bus,address);
    snprintf(s->path,sizeof(s->path),"/devices/virtual/usb/%s",name);
    snprintf(s->alias,sizeof(s->alias),"bus/usb/devices/%s",name);
    snprintf(s->number,sizeof(s->number),"dev/char/%u:%u",USB_MAJOR,number);
    int sys=md_provider_tree_root(s->sys),dev=md_provider_tree_root(s->dev);
    int error=md_device_directory(dev,directory);
    if (!error && mkdirat(sys,s->path+1,0755)) error=-errno;
    if (error) return error;
    s->created=1;
    int dir=openat(sys,s->path+1,O_PATH|O_DIRECTORY|O_CLOEXEC);
    if (dir<0) return -errno;
    /* usbfs exposes the device descriptor followed by its configurations.
     * Snapshot these once, never touch the cursor of an application OFD. */
    unsigned char *data=NULL;
    size_t size=0;
    for (;;) {
        if (size>=18+255*65535U) { error=-EOVERFLOW; break; }
        void *next=realloc(data,size+4096);
        if (!next) { error=-ENOMEM; break; }
        data=next;
        memset(data+size,0,4096);
        ssize_t count;
        do { count=pread(fd,data+size,4096,(off_t)size); } while (count<0 && errno==EINTR);
        if (count<0) { error=-errno; break; }
        if (!count) break;
        size+=(size_t)count;
    }
    if (!error && (size<18 || data[0]!=18 || data[1]!=1)) error=-EPROTO;
    if (!error) error=md_device_bytes(dir,"descriptors",data,size);
    if (!error) {
        int length=snprintf(s->properties,sizeof(s->properties),
            "MAJOR=%u\nMINOR=%u\nDEVNAME=%s\nDEVTYPE=usb_device\nBUSNUM=%03u\nDEVNUM=%03u\n"
            "PRODUCT=%x/%x/%x\nTYPE=%u/%u/%u\n",USB_MAJOR,number,s->node,bus,address,
            word(data+8),word(data+10),word(data+12),data[4],data[5],data[6]);
        if (length<0 || (size_t)length>=sizeof(s->properties)) error=-EOVERFLOW;
        else {
            s->size=(size_t)length;
            error=md_device_bytes(dir,"uevent",s->properties,s->size);
            for (size_t i=0;i<s->size;++i) if (s->properties[i]=='\n') s->properties[i]=0;
        }
        const struct { const char *key; unsigned value,width; } attrs[]={
            {"busnum",bus,0},{"devnum",address,0},{"idVendor",word(data+8),4},
            {"idProduct",word(data+10),4},{"bcdDevice",word(data+12),4},{"bDeviceClass",data[4],2},
            {"bDeviceSubClass",data[5],2},{"bDeviceProtocol",data[6],2},{"bNumConfigurations",data[17],0}};
        for (unsigned i=0;!error && i<sizeof(attrs)/sizeof(attrs[0]);++i)
            error=attrs[i].width ? md_device_text(dir,attrs[i].key,"%0*x\n",(int)attrs[i].width,attrs[i].value)
                : md_device_text(dir,attrs[i].key,"%u\n",attrs[i].value);
    }
    free(data);
    static const char *const speeds[]={"0","1.5","12","480","53.3","5000","10000"};
    int speed=ioctl(fd,USBDEVFS_GET_SPEED);
    if (!error && speed>0 && (unsigned)speed<sizeof(speeds)/sizeof(*speeds))
        error=md_device_text(dir,"speed","%s\n",speeds[speed]);
    if (!error) error=md_device_text(dir,"dev","%u:%u\n",USB_MAJOR,number);
    if (!error) error=md_device_link(dir,"../../../../bus/usb","subsystem");
    close(dir);
    if (error || (error=publish_config(s))) return error;
    s->configured=1;
    if ((error=md_device_tree_publish(s->dev,s->node,s->device))) return error;
    s->published=1;
    snprintf(target,sizeof(target),"../..%s",s->path);
    if ((error=md_device_link(sys,target,s->number))) return error;
    s->linked=1;
    snprintf(target,sizeof(target),"../../..%s",s->path);
    if ((error=md_device_link(sys,target,s->alias))) return error;
    s->listed=1;
    return md_device_events_publish(s->events,"add",s->path,"usb",s->properties,s->size);
}
static void unpublish(struct usb_device *s) {
    int sys=md_provider_tree_root(s->sys);
    if (s->listed) unlinkat(sys,s->alias,0);
    if (s->linked) unlinkat(sys,s->number,0);
    if (s->published) md_device_tree_remove(s->dev,s->node);
    if (s->configured) md_device_tree_remove(s->sys,s->configuration);
    if (s->created) md_private_tree_discard(sys,s->path+1);
}
static void detached(void *context) {
    struct usb_device *s=context;
    unpublish(s);
    md_device_events_publish(s->events,"remove",s->path,"usb",s->properties,s->size);
    free(s);
}
static int attached(void *context,struct md_control_file device,int fd,void **publication) {
    struct md_device_files *files=context;
    struct usb_device *s=calloc(1,sizeof(*s));
    if (!s) return -ENOMEM;
    s->dev=files->dev; s->sys=files->sys; s->events=files->events; s->device=device;
    int error=publish(s,fd);
    if (error) { unpublish(s); free(s); }
    else *publication=s;
    return error;
}
int md_usb_session_start(const char *endpoint,struct md_device_files *files,struct md_device_provider **out) {
    if (!files->dev || !files->sys || !files->events || !files->udev) return -EINVAL;
    int error=md_device_directory(md_provider_tree_root(files->dev),"bus/usb");
    if (!error) error=md_device_directory(md_provider_tree_root(files->sys),"bus/usb/devices");
    if (!error) error=md_device_directory(md_provider_tree_root(files->sys),"devices/virtual/usb");
    if (error) return error;
    struct md_device_publisher publisher={.context=files,.add=attached,.remove=detached};
    return md_device_provider_start(endpoint,&publisher,out);
}
