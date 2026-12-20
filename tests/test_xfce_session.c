#define _POSIX_C_SOURCE 200809L
#include <dbus/dbus.h>
#include <stdio.h>
#include <string.h>
#include "test_clock.h"

static long milliseconds(void) {
    return (long)(md_test_now_ns() / 1000000);
}
int main(void) {
    DBusError error;
    DBusMessage *snapshot = NULL;
    dbus_error_init(&error);
    DBusConnection *bus = dbus_bus_get(DBUS_BUS_SESSION, &error);
    if (!bus) goto failed;
    dbus_bus_add_match(bus, "type='signal',sender='org.xfce.SessionManager',"
        "interface='org.xfce.Session.Manager',member='StateChanged',"
        "path='/org/xfce/SessionManager'", &error);
    if (dbus_error_is_set(&error)) goto failed;
    dbus_bus_add_match(bus, "type='signal',sender='org.freedesktop.DBus',"
        "interface='org.freedesktop.DBus',member='NameOwnerChanged',path='/org/freedesktop/DBus',"
        "arg0='org.xfce.SessionManager'", &error);
    if (dbus_error_is_set(&error)) goto failed;
    DBusMessage *request = dbus_message_new_method_call("org.xfce.SessionManager",
        "/org/xfce/SessionManager", "org.xfce.Session.Manager", "GetState");
    if (!request) goto failed;
    dbus_uint32_t serial;
    int sent = dbus_connection_send(bus, request, &serial);
    dbus_message_unref(request);
    if (!sent) goto failed;
    dbus_uint32_t state = 0;
    long deadline = milliseconds() + 5000;
    for (;;) {
        DBusMessage *event;
        while ((event = dbus_connection_pop_message(bus))) {
            int valid = 1;
            /* Consume the reply in stream order: any signal queued before
             * this snapshot describes an older state. */
            if (!snapshot && dbus_message_get_reply_serial(event) == serial) {
                valid = dbus_message_get_type(event) == DBUS_MESSAGE_TYPE_METHOD_RETURN &&
                    dbus_message_get_sender(event) &&
                    dbus_message_get_args(event, &error, DBUS_TYPE_UINT32, &state, DBUS_TYPE_INVALID);
                if (valid) {
                    snapshot = dbus_message_ref(event);
                    deadline = milliseconds() + 60000;
                } else if (dbus_message_get_type(event) == DBUS_MESSAGE_TYPE_ERROR)
                    dbus_set_error_from_message(&error, event);
            } else if (snapshot && dbus_message_has_sender(event, DBUS_SERVICE_DBUS) &&
                    dbus_message_has_path(event, DBUS_PATH_DBUS) &&
                    dbus_message_is_signal(event, DBUS_INTERFACE_DBUS, "NameOwnerChanged")) {
                const char *name, *old, *owner;
                valid = dbus_message_get_args(event, &error, DBUS_TYPE_STRING, &name,
                    DBUS_TYPE_STRING, &old, DBUS_TYPE_STRING, &owner, DBUS_TYPE_INVALID);
                if (valid && !strcmp(name, "org.xfce.SessionManager") &&
                        !strcmp(old, dbus_message_get_sender(snapshot))) {
                    dbus_set_error_const(&error, DBUS_ERROR_NAME_HAS_NO_OWNER, "Session manager replaced or exited");
                    valid = 0;
                }
            } else if (snapshot && dbus_message_has_sender(event, dbus_message_get_sender(snapshot)) &&
                    dbus_message_has_path(event, "/org/xfce/SessionManager") &&
                    dbus_message_is_signal(event, "org.xfce.Session.Manager", "StateChanged")) {
                dbus_uint32_t old;
                valid = dbus_message_get_args(event, &error, DBUS_TYPE_UINT32, &old,
                    DBUS_TYPE_UINT32, &state, DBUS_TYPE_INVALID);
            }
            dbus_message_unref(event);
            if (!valid) goto failed;
        }
        if (snapshot && state == 1) break;
        long remaining = deadline - milliseconds();
        // EVENT_WAIT: GetState reply, then StateChanged(Idle); timeout/disconnection fails readiness.
        if (remaining <= 0 || !dbus_connection_read_write(bus, (int)remaining)) {
            dbus_set_error(&error, DBUS_ERROR_FAILED, "No %s (last state=%u)",
                snapshot ? "idle session" : "GetState reply", state);
            goto failed;
        }
    }
    dbus_message_unref(snapshot);
    dbus_connection_unref(bus);
    puts("PASS Xfce session manager is idle");
    return 0;
failed:
    fprintf(stderr, "Xfce readiness: %s\n", error.message ? error.message : "D-Bus error");
    dbus_error_free(&error);
    if (snapshot) dbus_message_unref(snapshot);
    if (bus) dbus_connection_unref(bus);
    return 1;
}
