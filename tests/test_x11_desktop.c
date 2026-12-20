#define _GNU_SOURCE
#include <X11/Xlib.h>
#include <X11/Xatom.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned long *property(Display *d, Window w, const char *name, Atom expected, unsigned long *size) {
    Atom type; int format; unsigned long rest; unsigned char *bytes = NULL;
    *size = 0;
    if (XGetWindowProperty(d, w, XInternAtom(d, name, False), 0, 4096, False,
            expected, &type, &format, size, &rest, &bytes) != Success ||
            type != expected || format != 32 || rest) {
        if (bytes) XFree(bytes);
        *size = 0; return NULL;
    }
    return (unsigned long *)bytes;
}
static Window window_property(Display *d, Window w, const char *name) {
    unsigned long count;
    unsigned long *ids = property(d, w, name, XA_WINDOW, &count);
    Window id = count == 1 ? ids[0] : None;
    if (ids) XFree(ids);
    return id;
}
static int manager_ready(Display *d, Window root) {
    /* A root property survives a dead WM. EWMH requires a live window
     * pointing back to itself. Watch before reading its publication. */
    const char *name = "_NET_SUPPORTING_WM_CHECK";
    Window wm = window_property(d, root, name);
    if (!wm || wm == root) return 0;
    XSelectInput(d, wm, PropertyChangeMask | StructureNotifyMask);
    return window_property(d, wm, name) == wm;
}
static int viewable(Display *d, Window w) {
    XWindowAttributes attributes;
    return XGetWindowAttributes(d, w, &attributes) && attributes.map_state == IsViewable;
}
static int shell_ready(Display *d, Window root) {
    if (!manager_ready(d, root)) return 0;
    unsigned long count;
    unsigned long *clients = property(d, root, "_NET_CLIENT_LIST", XA_WINDOW, &count);
    int dock = 0, desktop = 0;
    Atom dock_type = XInternAtom(d, "_NET_WM_WINDOW_TYPE_DOCK", False);
    Atom desktop_type = XInternAtom(d, "_NET_WM_WINDOW_TYPE_DESKTOP", False);
    for (unsigned long i = 0; i < count && !(dock && desktop); ++i) {
        if (!clients[i] || clients[i] == root) continue;
        /* Reparented clients can publish a type or map without a root event. */
        XSelectInput(d, clients[i], PropertyChangeMask | StructureNotifyMask);
        unsigned long n;
        unsigned long *types = property(d, clients[i], "_NET_WM_WINDOW_TYPE", XA_ATOM, &n);
        for (unsigned long j = 0; j < n; ++j) {
            if (types[j] != dock_type && types[j] != desktop_type) continue;
            if (viewable(d, clients[i])) {
                dock |= types[j] == dock_type;
                desktop |= types[j] == desktop_type;
            }
            break;
        }
        if (types) XFree(types);
    }
    if (clients) XFree(clients);
    return dock && desktop;
}
static unsigned long number(const char *text, int base, unsigned long limit) {
    char *end;
    errno = 0;
    unsigned long value = strtoul(text, &end, base);
    if (errno || *end || !value || value > limit) exit(2);
    return value;
}
static int ignore_destroyed(Display *d, XErrorEvent *e) {
    (void)d;
    if (e->error_code != BadWindow) {
        fprintf(stderr, "X11 error %u request %u\n", e->error_code, e->request_code);
        exit(1);
    }
    return 0;
}
int main(int argc, char **argv) {
    Display *d = XOpenDisplay(NULL);
    if (!d) { fputs("No X11 connection\n", stderr); return 1; }
    XSetErrorHandler(ignore_destroyed);
    Window root = DefaultRootWindow(d);
    XSelectInput(d, root, PropertyChangeMask | SubstructureNotifyMask);
    if (argc == 2 && !strcmp(argv[1], "manager")) {
        while (!manager_ready(d, root)) {
            // EVENT_WAIT: WM publishes its root property; the enclosing timeout fails the test.
            XEvent event; XNextEvent(d, &event);
        }
        puts("PASS X11 window manager is ready");
        XCloseDisplay(d); return 0;
    }
    if (argc == 5 && !strcmp(argv[1], "resize")) {
        Window target = number(argv[2], 0, UINT32_MAX);
        int width = (int)number(argv[3], 10, UINT16_MAX);
        int height = (int)number(argv[4], 10, UINT16_MAX);
        XSelectInput(d, target, StructureNotifyMask);
        XResizeWindow(d, target, (unsigned)width, (unsigned)height);
        for (;;) {
            XWindowAttributes attributes;
            if (!XGetWindowAttributes(d, target, &attributes)) return 1;
            if (attributes.width == width && attributes.height == height) break;
            // EVENT_WAIT: WM ConfigureNotify after resize; the enclosing timeout fails the test.
            XEvent event; XNextEvent(d, &event);
        }
        puts("PASS Xfce window resize acknowledged");
        XCloseDisplay(d); return 0;
    }
    if (argc == 3 && !strcmp(argv[1], "activate")) {
        Window target = number(argv[2], 0, UINT32_MAX);
        XSelectInput(d, target, StructureNotifyMask);
        XEvent request = {.xclient = {.type = ClientMessage, .display = d,
            .window = target, .message_type = XInternAtom(d, "_NET_ACTIVE_WINDOW", False),
            .format = 32, .data.l = {2, CurrentTime, 0, 0, 0}}};
        if (!XSendEvent(d, root, False, SubstructureRedirectMask | SubstructureNotifyMask, &request)) return 1;
        for (;;) {
            if (window_property(d, root, "_NET_ACTIVE_WINDOW") == target && viewable(d, target)) break;
            // EVENT_WAIT: WM acknowledges activation by publishing its active window.
            XEvent event; XNextEvent(d, &event);
        }
        puts("PASS Xfce activation acknowledged");
        XCloseDisplay(d); return 0;
    }
    if (argc != 1) return 2;
    while (!shell_ready(d, root)) {
        // EVENT_WAIT: root properties/maps; the enclosing command timeout fails this test.
        XEvent event; XNextEvent(d, &event);
    }
    puts("PASS Xfce shell: window manager, panel and desktop are mapped");
    XCloseDisplay(d);
    return 0;
}
