#include <assert.h>
#include <dbus/dbus.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static void signal_idle(DBusConnection *bus) {
    DBusMessage *idle=dbus_message_new_signal("/org/xfce/SessionManager",
        "org.xfce.Session.Manager","StateChanged");
    dbus_uint32_t before=0,after=1;
    assert(idle && dbus_message_append_args(idle,DBUS_TYPE_UINT32,&before,
        DBUS_TYPE_UINT32,&after,DBUS_TYPE_INVALID));
    assert(dbus_connection_send(bus,idle,NULL));
    dbus_message_unref(idle);
}
int main(int argc,char **argv) {
    assert(argc==3);
    int stale=!strcmp(argv[2],"stale"),current=!strcmp(argv[2],"current");
    assert(stale || current || !strcmp(argv[2],"later"));
    DBusConnection *bus=dbus_bus_get(DBUS_BUS_SESSION,NULL);
    assert(bus && dbus_bus_request_name(bus,"org.xfce.SessionManager",0,NULL)==DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER);
    pid_t pid=fork(); assert(pid>=0);
    if (!pid) { execl(argv[1],argv[1],NULL); _exit(127); }
    DBusMessage *msg;
    /* EVENT_WAIT: receive the observer's GetState; outer timeout bounds both processes. */
    for (;;) {
        msg=dbus_connection_pop_message(bus);
        if (!msg) { assert(dbus_connection_read_write(bus,-1)); continue; }
        if (dbus_message_is_method_call(msg,"org.xfce.Session.Manager","GetState")) break;
        dbus_message_unref(msg);
    }
    if (stale) signal_idle(bus);
    DBusMessage *reply=dbus_message_new_method_return(msg);
    dbus_uint32_t state=current ? 1 : 0;
    assert(reply && dbus_message_append_args(reply,DBUS_TYPE_UINT32,&state,DBUS_TYPE_INVALID));
    assert(dbus_connection_send(bus,reply,NULL));
    dbus_message_unref(reply);
    dbus_message_unref(msg);
    if (!stale && !current) signal_idle(bus);
    if (stale) assert(dbus_bus_release_name(bus,"org.xfce.SessionManager",NULL)==DBUS_RELEASE_NAME_REPLY_RELEASED);
    dbus_connection_flush(bus);
    int status;
    assert(waitpid(pid,&status,0)==pid && WIFEXITED(status) && WEXITSTATUS(status)==(stale ? 1 : 0));
    dbus_connection_unref(bus);
    return 0;
}
