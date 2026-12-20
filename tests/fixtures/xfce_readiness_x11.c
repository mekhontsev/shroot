#define main fixture_main
#include "../test_x11_desktop.c"
#undef main
#include <assert.h>

static void publish(Display *d,Window w,const char *name,Atom type,unsigned long value) {
    XChangeProperty(d,w,XInternAtom(d,name,False),type,32,PropModeReplace,(unsigned char *)&value,1);
}
int main(void) {
    Display *d=XOpenDisplay(NULL); assert(d);
    XSetErrorHandler(ignore_destroyed);
    Window r=DefaultRootWindow(d);
    Window manager=XCreateSimpleWindow(d,r,0,0,1,1,0,0,0);
    Window clients[2]={XCreateSimpleWindow(d,r,1,1,50,5,0,0,0),XCreateSimpleWindow(d,r,1,10,50,50,0,0,0)};
    const char *check="_NET_SUPPORTING_WM_CHECK";
    publish(d,r,check,XA_WINDOW,manager);
    publish(d,manager,check,XA_WINDOW,manager);
    XChangeProperty(d,r,XInternAtom(d,"_NET_CLIENT_LIST",False),XA_WINDOW,32,PropModeReplace,(unsigned char *)clients,2);
    publish(d,clients[0],"_NET_WM_WINDOW_TYPE",XA_ATOM,XInternAtom(d,"_NET_WM_WINDOW_TYPE_DOCK",False));
    publish(d,clients[1],"_NET_WM_WINDOW_TYPE",XA_ATOM,XInternAtom(d,"_NET_WM_WINDOW_TYPE_DESKTOP",False));
    XMapWindow(d,clients[0]);
    int hidden=shell_ready(d,r);
    XMapWindow(d,clients[1]);
    int mapped=shell_ready(d,r);
    publish(d,manager,check,XA_WINDOW,clients[0]);
    int wrong=shell_ready(d,r);
    publish(d,manager,check,XA_WINDOW,manager);
    publish(d,clients[1],"_NET_WM_WINDOW_TYPE",XA_WINDOW,XInternAtom(d,"_NET_WM_WINDOW_TYPE_DESKTOP",False));
    int type=shell_ready(d,r);
    publish(d,clients[1],"_NET_WM_WINDOW_TYPE",XA_ATOM,XInternAtom(d,"_NET_WM_WINDOW_TYPE_DESKTOP",False));
    XDestroyWindow(d,manager);
    int stale=shell_ready(d,r);
    printf("hidden=%d mapped=%d mismatch=%d type=%d stale=%d\n",hidden,mapped,wrong,type,stale);
    XCloseDisplay(d);
    assert(!hidden && mapped && !wrong && !type && !stale);
    return 0;
}
