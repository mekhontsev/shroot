/* Optional hardware qualification with the distribution's unmodified libusb.
 * Link against libusb-1.0.so.0. The host fixture withdraws the first node on
 * the third read-only open; it never disconnects the physical device. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include <libusb.h>

struct changes { libusb_device *first,*peer; int arrived,gone; };
static int changed(libusb_context *ctx,libusb_device *device,libusb_hotplug_event event,void *data) {
    (void)ctx;
    struct changes *c=data;
    if (event==LIBUSB_HOTPLUG_EVENT_DEVICE_ARRIVED) {
        assert(!c->peer && device!=c->first);
        c->peer=libusb_ref_device(device);
        c->arrived=1;
    } else {
        assert(event==LIBUSB_HOTPLUG_EVENT_DEVICE_LEFT && device==c->first);
        c->gone=1;
    }
    return 0;
}
/* No fixture server: verify that discovery and a real control transfer agree. */
static void probe(libusb_context *ctx) {
    libusb_device **devices=NULL;
    ssize_t n=libusb_get_device_list(ctx,&devices);
    assert(n>0);
    for (ssize_t i=0;i<n;++i) {
        libusb_device *device=devices[i];
        struct libusb_device_descriptor desc;
        assert(!libusb_get_device_descriptor(device,&desc));
        struct libusb_config_descriptor *config=NULL;
        assert(!libusb_get_active_config_descriptor(device,&config));
        libusb_free_config_descriptor(config);
        libusb_device_handle *handle=NULL;
        assert(!libusb_open(device,&handle));
        unsigned char data[18];
        int result=libusb_control_transfer(handle,LIBUSB_ENDPOINT_IN,LIBUSB_REQUEST_GET_DESCRIPTOR,
            LIBUSB_DT_DEVICE<<8,0,data,sizeof(data),2000);
        assert(result==sizeof(data) && data[0]==18 && data[1]==LIBUSB_DT_DEVICE);
        assert((data[8]|(data[9]<<8))==desc.idVendor && (data[10]|(data[11]<<8))==desc.idProduct);
        libusb_close(handle);
        printf("PASS GET_DESCRIPTOR %03u/%03u %04x:%04x\n",libusb_get_bus_number(device),
            libusb_get_device_address(device),desc.idVendor,desc.idProduct);
    }
    libusb_free_device_list(devices,1);
}
int main(int argc,char **argv) {
    alarm(20);
    setbuf(stdout,NULL);
    libusb_context *ctx=NULL;
    libusb_device **devices=NULL;
    assert(!libusb_init(&ctx));
    if (argc==2 && !strcmp(argv[1],"--probe")) {
        probe(ctx);
        libusb_exit(ctx);
        return 0;
    }
    assert((argc==2 || argc==3) && (!strcmp(argv[1],"--read-only") || !strcmp(argv[1],"--read-write")));
    assert(libusb_get_device_list(ctx,&devices)==1);
    libusb_device *device=devices[0];
    struct changes changes={.first=device};
    libusb_hotplug_callback_handle callback;
    assert(!libusb_hotplug_register_callback(ctx,
        LIBUSB_HOTPLUG_EVENT_DEVICE_ARRIVED|LIBUSB_HOTPLUG_EVENT_DEVICE_LEFT,0,
        LIBUSB_HOTPLUG_MATCH_ANY,LIBUSB_HOTPLUG_MATCH_ANY,LIBUSB_HOTPLUG_MATCH_ANY,
        changed,&changes,&callback));
    unsigned bus=libusb_get_bus_number(device),address=libusb_get_device_address(device);
    struct libusb_device_descriptor descriptor;
    assert(!libusb_get_device_descriptor(device,&descriptor));
    struct libusb_config_descriptor *config=NULL;
    int result=libusb_get_active_config_descriptor(device,&config);
    if (result) fprintf(stderr,"active configuration: %s\n",libusb_error_name(result));
    assert(!result && config);
    printf("PASS USB %03u/%03u: %04x:%04x, configuration %u\n",bus,address,
        descriptor.idVendor,descriptor.idProduct,config->bConfigurationValue);
    libusb_free_config_descriptor(config);
    libusb_device_handle *handle=NULL;
    int opened=libusb_open(device,&handle);
    if (!strcmp(argv[1],"--read-only")) {
        assert(opened==LIBUSB_ERROR_ACCESS && !handle);
        puts("PASS USB host refused read/write access");
    } else {
        assert(!opened && handle);
        int selected;
        assert(!libusb_get_configuration(handle,&selected) && selected>0);
        libusb_close(handle);
        puts("PASS USB read/write device opened by libusb");
    }
    char path[64];
    snprintf(path,sizeof(path),"/dev/bus/usb/%03u/%03u",bus,address);
    struct stat st;
    assert(!stat(path,&st) && S_ISCHR(st.st_mode) && major(st.st_rdev)==189);
    assert(minor(st.st_rdev)==(bus-1)*128+address-1);
    int meta=open(path,O_PATH);
    assert(meta>=0 && !close(meta));
    int a=open(path,O_RDONLY|O_CLOEXEC);
    int b=open(path,O_RDONLY|O_NONBLOCK);
    assert(a>=0 && b>=0 && !(fcntl(a,F_GETFL)&O_NONBLOCK) && (fcntl(b,F_GETFL)&O_NONBLOCK));
    assert(!fstat(a,&st) && S_ISCHR(st.st_mode) && major(st.st_rdev)==189);
    unsigned char bytes[18];
    assert(read(a,bytes,sizeof(bytes))==18 && bytes[1]==1);
    assert(read(b,bytes,sizeof(bytes))==18 && bytes[1]==1);
    if (argc==3) {
        /* EVENT_WAIT: the first data open introduces a second device. */
        while (!changes.arrived) assert(!libusb_handle_events_completed(ctx,&changes.arrived));
        libusb_device **both=NULL;
        assert(libusb_get_device_list(ctx,&both)==2);
        libusb_free_device_list(both,1);
    }
    assert(open(path,O_RDONLY)<0 && errno==ENODEV);
    /* EVENT_WAIT: withdrawal must reach the stock libudev hotplug listener. */
    while (!changes.gone) assert(!libusb_handle_events_completed(ctx,&changes.gone));
    assert(stat(path,&st)<0 && errno==ENOENT);
    if (argc==3) {
        libusb_device *peer=changes.peer;
        libusb_device **remaining=NULL;
        assert(libusb_get_device_list(ctx,&remaining)==1 && remaining[0]==peer);
        snprintf(path,sizeof(path),"/dev/bus/usb/%03u/%03u",libusb_get_bus_number(peer),
            libusb_get_device_address(peer));
        assert(!strcmp(path,argv[2]));
        int fd=open(path,O_RDONLY|O_CLOEXEC);
        assert(fd>=0 && read(fd,bytes,sizeof(bytes))==18 && !close(fd));
        libusb_free_device_list(remaining,1);
        libusb_unref_device(peer);
        puts("PASS USB peer still discoverable and openable");
    }
    assert(pread(b,bytes,sizeof(bytes),0)==18);
    assert(!close(a) && !close(b));
    libusb_hotplug_deregister_callback(ctx,callback);
    libusb_free_device_list(devices,1);
    libusb_exit(ctx);
    puts("PASS USB independent opens, libusb detach and retained description");
    return 0;
}
