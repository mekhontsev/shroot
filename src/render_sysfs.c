#define _GNU_SOURCE
#include "render_device.h"
#include "file_write.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* Private guest identity ("SHRT"), not a host vendor or a GPU command ABI. */
#define VENDOR "5348"
#define DEVICE "5254"
#define SLOT "0000:00:02.0"
#define BUS_ROOT "devices/pci0000:00"
#define ADAPTER BUS_ROOT "/" SLOT
#define DRIVER "bus/pci/drivers/shroot"
#define PLATFORM "devices/platform/shroot-gpu"
#define MODALIAS "pci:v0000" VENDOR "d0000" DEVICE "sv0000" VENDOR "sd0000" DEVICE "bc03sc80i00"

static int attribute(int root,const char *path,const char *value) {
    int fd=openat(root,path,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0444);
    if (fd<0) return -errno;
    return md_file_write_close(fd,value,strlen(value));
}
static int platform_adapter(int root) {
    if (mkdirat(root,"bus/platform",0755) || mkdirat(root,"devices/platform",0755) ||
        mkdirat(root,PLATFORM,0755) || symlinkat("../../../bus/platform",root,PLATFORM "/subsystem"))
        return -errno;
    return attribute(root,PLATFORM "/uevent","MODALIAS=platform:shroot-gpu\n");
}
static int pci_adapter(int root) {
    static const char *const dirs[]={"bus/pci","bus/pci/devices","bus/pci/drivers",DRIVER,BUS_ROOT,ADAPTER};
    for (unsigned i=0;i<sizeof(dirs)/sizeof(*dirs);++i)
        if (mkdirat(root,dirs[i],0755)) return -errno;
    if (symlinkat("../../../" ADAPTER,root,"bus/pci/devices/" SLOT) ||
        symlinkat("../../../../" ADAPTER,root,DRIVER "/" SLOT) ||
        symlinkat("../../../bus/pci",root,ADAPTER "/subsystem") ||
        symlinkat("../../../" DRIVER,root,ADAPTER "/driver")) return -errno;
    static const char *const files[][2]={
        {ADAPTER "/vendor","0x" VENDOR "\n"},
        {ADAPTER "/device","0x" DEVICE "\n"},
        {ADAPTER "/subsystem_vendor","0x" VENDOR "\n"},
        {ADAPTER "/subsystem_device","0x" DEVICE "\n"},
        {ADAPTER "/revision","0x01\n"},
        {ADAPTER "/class","0x038000\n"},
        {ADAPTER "/modalias",MODALIAS "\n"},
        {ADAPTER "/uevent","DRIVER=shroot\nPCI_CLASS=38000\nPCI_ID=" VENDOR ":" DEVICE
            "\nPCI_SUBSYS_ID=" VENDOR ":" DEVICE "\nPCI_SLOT_NAME=" SLOT "\nMODALIAS=" MODALIAS "\n"},
    };
    for (unsigned i=0;i<sizeof(files)/sizeof(*files);++i) {
        int error=attribute(root,files[i][0],files[i][1]);
        if (error) return error;
    }
    return 0;
}
int md_render_device_sysfs(struct md_control_file file,int root) {
    unsigned number=md_render_device_minor(file);
    if (!number) return -EINVAL;
    int queue=md_render_device_has_queue(file);
    int error=queue ? pci_adapter(root) : platform_adapter(root);
    if (error) return error;

    /* Only the adapter has a bus identity. Both publish the same DRM minor. */
    const char *adapter=queue ? ADAPTER : PLATFORM;
    char node[64],target[80],path[96],value[96];
    snprintf(node,sizeof(node),"%s/drm/renderD%u",adapter,number);
    snprintf(target,sizeof(target),"../../%s",node);
    snprintf(path,sizeof(path),"%s/drm",adapter);
    if (mkdirat(root,"class/drm",0755) || mkdirat(root,path,0755) || mkdirat(root,node,0755))
        return -errno;
    snprintf(path,sizeof(path),"dev/char/226:%u",number);
    if (symlinkat(target,root,path)) return -errno;
    snprintf(path,sizeof(path),"class/drm/renderD%u",number);
    if (symlinkat(target,root,path)) return -errno;
    snprintf(path,sizeof(path),"%s/device",node);
    if (symlinkat("../..",root,path)) return -errno;
    snprintf(path,sizeof(path),"%s/subsystem",node);
    if (symlinkat("../../../../../class/drm",root,path)) return -errno;
    snprintf(path,sizeof(path),"%s/dev",node);
    snprintf(value,sizeof(value),"226:%u\n",number);
    error=attribute(root,path,value);
    if (error) return error;
    snprintf(path,sizeof(path),"%s/uevent",node);
    snprintf(value,sizeof(value),"MAJOR=226\nMINOR=%u\nDEVNAME=dri/renderD%u\nDEVTYPE=drm_minor\n",number,number);
    return attribute(root,path,value);
}
