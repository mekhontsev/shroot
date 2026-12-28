#include "client_internal.h"
#include "launch_options.h"
#include "file_query.h"
#include "install_source.h"
#include <errno.h>
#include <stdio.h>

static int command(shroot_context *context, const char *name, const char *first,
        const char *second, const struct shroot_io *io, shroot_job **out) {
    struct shroot_arguments args = {0};
    shroot_argument(&args, name);
    if (first) shroot_argument(&args, first);
    if (second) shroot_argument(&args, second);
    return shroot_client_start(context, &args, io, out);
}
static int store_command(shroot_store *store, const char *name, const char *argument,
        const struct shroot_io *io, shroot_job **out) {
    if (!store) { if (out) *out = NULL; return -EINVAL; }
    return command(store->context, name, store->path, argument, io, out);
}
#define STORE_OPERATION(name, operation) \
    int name(shroot_store *store, const struct shroot_io *io, shroot_job **out) { \
        return store_command(store, operation, NULL, io, out); \
    }
STORE_OPERATION(shroot_inspect, "inspect")
STORE_OPERATION(shroot_prepare, "prepare")
STORE_OPERATION(shroot_maintain, "maintain")
STORE_OPERATION(shroot_remove, "remove")
STORE_OPERATION(shroot_sources, "sources")
STORE_OPERATION(shroot_relative_sources, "relative-sources")
STORE_OPERATION(shroot_launches, "launches")
STORE_OPERATION(shroot_applications, "applications")
STORE_OPERATION(shroot_application_roots, "application-roots")
STORE_OPERATION(shroot_os_info, "os-info")
#undef STORE_OPERATION
#define STORE_ARGUMENT(name, operation) \
    int name(shroot_store *store, const char *argument, const struct shroot_io *io, shroot_job **out) { \
        if (!argument || !*argument) { if (out) *out = NULL; return -EINVAL; } \
        return store_command(store, operation, argument, io, out); \
    }
STORE_ARGUMENT(shroot_clone, "create")
STORE_ARGUMENT(shroot_backup, "backup")
STORE_ARGUMENT(shroot_stop, "stop")
STORE_ARGUMENT(shroot_observe, "observe")
#undef STORE_ARGUMENT
int shroot_query_files(shroot_store *store,enum shroot_file_query op,unsigned limit,
        const struct shroot_file_group *groups,size_t count,const struct shroot_io *io,shroot_job **out) {
    int error = !store || !groups ? -EINVAL : md_file_query_limits(op, limit, count);
    if (error) {
        if (out) *out=NULL;
        return error;
    }
    struct shroot_arguments args={0};
    char bound[16]; snprintf(bound,sizeof(bound),"%u",limit);
    shroot_argument(&args,"files"); shroot_argument(&args,store->path);
    shroot_argument(&args,op==SHROOT_READ_FILES ? "read" : "list"); shroot_argument(&args,bound);
    size_t remaining = MD_FILE_ARGUMENTS - (count - 1);
    for (size_t i=0;i<count && !args.error;++i) {
        if (!groups[i].paths || !groups[i].count) { args.error=-EINVAL; break; }
        if (groups[i].count > remaining) { args.error=-E2BIG; break; }
        remaining -= groups[i].count;
        if (i) shroot_argument(&args,"--next");
        for (size_t j=0;j<groups[i].count && !args.error;++j) {
            const char *path=groups[i].paths[j];
            if (!path || path[0]!='/') args.error=-EINVAL;
            else shroot_argument(&args,path);
        }
    }
    return shroot_client_start(store->context,&args,io,out);
}
int shroot_import_oci(shroot_context *context, const struct shroot_oci_import *options,
        const struct shroot_io *io, shroot_job **out) {
    struct shroot_arguments args = {0};
    shroot_argument(&args, "import");
    shroot_argument(&args, options ? options->layout : NULL);
    shroot_argument(&args, options ? options->destination : NULL);
    if (options) {
        shroot_argument(&args, options->preserve_ownership ? "--preserve-ownership" : "--map-current-user");
        shroot_option(&args, "--reference", options->reference);
        shroot_option(&args, "--layers", options->layers);
        shroot_option(&args, "--blobs", options->blobs);
    }
    return shroot_client_start(context, &args, io, out);
}
int shroot_host_backup(shroot_context *context,const char *directory,const char *archive,
        const struct shroot_io *io,shroot_job **out) {
    if (!directory || !*directory || !archive || !*archive) { if (out) *out=NULL; return -EINVAL; }
    return command(context,"host-backup",directory,archive,io,out);
}
int shroot_host_restore(shroot_context *context,const char *archive,const char *directory,
        const struct shroot_io *io,shroot_job **out) {
    if (!directory || !*directory || !archive || !*archive) { if (out) *out=NULL; return -EINVAL; }
    return command(context,"host-restore",archive,directory,io,out);
}
int shroot_import_archive(shroot_context *context, enum shroot_archive_kind kind,
        const char *archive, const char *destination, const struct shroot_io *io, shroot_job **out) {
    if (!archive || !destination || !*archive || !*destination || (kind != SHROOT_ROOTFS && kind != SHROOT_BACKUP)) {
        if (out) *out = NULL;
        return -EINVAL;
    }
    return command(context, kind == SHROOT_ROOTFS ? "rootfs" : "restore", archive, destination, io, out);
}
int shroot_export_tree(shroot_store *store, const char *path, const char *destination,
        const struct shroot_io *io, shroot_job **out) {
    struct shroot_arguments args = {0};
    shroot_argument(&args, "export-tree");
    shroot_argument(&args, store ? store->path : NULL);
    shroot_argument(&args, path); shroot_argument(&args, destination);
    return shroot_client_start(store ? store->context : NULL, &args, io, out);
}
int shroot_resolver(shroot_store *store, const char *servers, int replace,
        const struct shroot_io *io, shroot_job **out) {
    struct shroot_arguments args = {0};
    shroot_argument(&args, "resolver");
    shroot_argument(&args, store ? store->path : NULL);
    shroot_argument(&args, servers);
    if (replace) shroot_argument(&args, "--replace");
    return shroot_client_start(store ? store->context : NULL, &args, io, out);
}
int shroot_recover_staging(shroot_context *context, const char *directory, const struct shroot_io *io, shroot_job **out) {
    if (!directory || !*directory) { if (out) *out = NULL; return -EINVAL; }
    return command(context, "recover-staging", directory, NULL, io, out);
}
int shroot_relocate_library(shroot_context *context, const char *source, const char *destination,
        const struct shroot_io *io, shroot_job **out) {
    if (!source || !*source || !destination || !*destination) { if (out) *out = NULL; return -EINVAL; }
    return command(context, "relocate-library", source, destination, io, out);
}
int shroot_remove_layer(shroot_context *context, const char *path, const struct shroot_io *io, shroot_job **out) {
    if (!path || !*path) { if (out) *out = NULL; return -EINVAL; }
    return command(context, "remove-layer", path, NULL, io, out);
}
int shroot_storage_format(shroot_context *context, const struct shroot_io *io, shroot_job **out) {
    return command(context, "format", NULL, NULL, io, out);
}
int shroot_import_version(shroot_context *context, const struct shroot_io *io, shroot_job **out) {
    return command(context, "import-version", NULL, NULL, io, out);
}
int shroot_rootfs_formats(shroot_context *context, const struct shroot_io *io, shroot_job **out) {
    return command(context, "rootfs-formats", NULL, NULL, io, out);
}
static void options(struct shroot_arguments *args, const char *name, const char *const *values) {
    if (values) for (size_t i = 0; values[i]; ++i) shroot_option(args, name, values[i]);
}
static int launch_command(shroot_context *context, const char *library, const char *selector,
        const struct shroot_launch_options *launch, const struct shroot_io *io, shroot_job **out) {
    struct shroot_arguments args = {0};
    const unsigned flags=SHROOT_STATISTICS|SHROOT_DIAGNOSTICS|SHROOT_SIGNAL_DIAGNOSTICS
        |SHROOT_PACKET_NETWORK|SHROOT_USB_PROVIDER|SHROOT_RENDER_PROVIDER|SHROOT_EXIT_WITH_COMMAND;
    if (!launch || launch->kind < SHROOT_RUN || launch->kind > SHROOT_LOGIN || launch->flags & ~flags
            || ((launch->flags&SHROOT_USB_PROVIDER) && (!launch->usb_provider || !*launch->usb_provider))
            || ((launch->flags&SHROOT_RENDER_PROVIDER) && (!launch->render_provider || !*launch->render_provider))
            || (launch->bind_count && !launch->binds) || (launch->route_count && !launch->routes)
            || (launch->owner_fd_count && !launch->owner_fds)) {
        if (out) *out = NULL;
        return -EINVAL;
    }
    if (library) { shroot_argument(&args,"library"); shroot_argument(&args,library); }
    shroot_argument(&args, launch->kind == SHROOT_RUN ? "run" : launch->kind == SHROOT_EXEC ? "exec" : "login");
    shroot_argument(&args, selector);
    shroot_launch_owners(&args,launch->owner_fds,launch->owner_fd_count);
    shroot_option(&args, "--user", launch->user);
    shroot_option(&args, "--cwd", launch->cwd);
    shroot_option(&args, "--entrypoint", launch->entrypoint);
    shroot_option(&args, "--hostname", launch->hostname);
    shroot_option(&args, "--path-prefix", launch->path_prefix);
    shroot_option(&args, "--gamepad-endpoint", launch->gamepad_endpoint);
    if (launch->flags&SHROOT_USB_PROVIDER) shroot_option(&args, "--usb-provider", launch->usb_provider);
    if (launch->flags&SHROOT_RENDER_PROVIDER) shroot_option(&args, "--render-provider", launch->render_provider);
    shroot_option(&args, "--network", launch->network);
    if (launch->flags & SHROOT_PACKET_NETWORK) shroot_option(&args,"--network-stack","packet");
    shroot_option(&args, "--ip", launch->ip);
    shroot_option(&args, "--ip6", launch->ip6);
    options(&args, "--subnet", launch->subnets);
    options(&args, "--gateway", launch->gateways);
    options(&args, "--env", launch->environment);
    options(&args, "--dns", launch->dns);
    options(&args, "-p", launch->ports);
    for (size_t i = 0; i < launch->bind_count; ++i) {
        const struct shroot_bind *bind = &launch->binds[i];
        if ((unsigned)bind->kind >= MD_ATTACHMENT_KINDS) { args.error = -EINVAL; break; }
        shroot_argument(&args, md_attachment_options[bind->kind].option);
        shroot_argument(&args, bind->source); shroot_argument(&args, bind->target);
    }
    for (size_t i = 0; i < launch->route_count; ++i) {
        const struct shroot_socket_route *route = &launch->routes[i];
        if ((unsigned)route->kind>=MD_SOCKET_KINDS) { args.error = -EINVAL; break; }
        shroot_argument(&args, md_socket_options[route->kind].option);
        shroot_argument(&args, route->source); shroot_argument(&args, route->target);
    }
    if (launch->flags & SHROOT_EXIT_WITH_COMMAND) shroot_argument(&args, MD_EXIT_WITH_COMMAND);
    if (launch->flags & SHROOT_STATISTICS) shroot_argument(&args, "--statistics");
    if (launch->flags & (SHROOT_DIAGNOSTICS | SHROOT_SIGNAL_DIAGNOSTICS))
        shroot_argument(&args, launch->flags & SHROOT_SIGNAL_DIAGNOSTICS ? "--diagnostics=signals" : "--diagnostics");
    shroot_argument(&args, "--");
    if (launch->arguments) for (size_t i = 0; launch->arguments[i]; ++i) shroot_argument(&args, launch->arguments[i]);
    return shroot_client_start(context, &args, io, out);
}
int shroot_launch(shroot_store *store,const struct shroot_launch_options *launch,const struct shroot_io *io,shroot_job **out) {
    return launch_command(store ? store->context : NULL,NULL,store ? store->path : NULL,launch,io,out);
}
int shroot_environment_launch(shroot_library *lib,const char *name,const struct shroot_launch_options *launch,
        const struct shroot_io *io,shroot_job **out) {
    return launch_command(lib ? lib->context : NULL,lib ? lib->path : NULL,name,launch,io,out);
}
static void library_arguments(struct shroot_arguments *args,shroot_library *lib,const char *operation) {
    shroot_argument(args,"library");
    shroot_argument(args,lib ? lib->path : NULL);
    shroot_argument(args,operation);
}
static int library_command(shroot_library *lib,const char *operation,const char *first,const char *second,
        const struct shroot_io *io,shroot_job **out) {
    struct shroot_arguments args={0};
    library_arguments(&args,lib,operation);
    if (first) shroot_argument(&args,first);
    if (second) shroot_argument(&args,second);
    return shroot_client_start(lib ? lib->context : NULL,&args,io,out);
}
#define LIBRARY_OPERATION(function,operation) \
    int function(shroot_library *lib,const struct shroot_io *io,shroot_job **out) { \
        return library_command(lib,operation,NULL,NULL,io,out); \
    }
LIBRARY_OPERATION(shroot_library_initialize,"init")
LIBRARY_OPERATION(shroot_library_list,"list")
LIBRARY_OPERATION(shroot_library_prune,"prune")
#undef LIBRARY_OPERATION
int shroot_library_list_launches(shroot_library *lib,const struct shroot_io *io,shroot_job **out) {
    return library_command(lib,"list","--launches",NULL,io,out);
}
#define ENVIRONMENT_OPERATION(function,operation) \
    int function(shroot_library *lib,const char *name,const struct shroot_io *io,shroot_job **out) { \
        if (!name || !*name) { if (out) *out=NULL; return -EINVAL; } \
        return library_command(lib,operation,name,NULL,io,out); \
    }
ENVIRONMENT_OPERATION(shroot_environment_resolve,"resolve")
ENVIRONMENT_OPERATION(shroot_environment_path,"path")
ENVIRONMENT_OPERATION(shroot_environment_remove,"remove")
#undef ENVIRONMENT_OPERATION
int shroot_environment_install(shroot_library *lib,const struct shroot_install_options *options,
        const struct shroot_io *io,shroot_job **out) {
    if (md_install_options_error(options)) {
        if (out) *out=NULL;
        return -EINVAL;
    }
    struct shroot_arguments args={0};
    library_arguments(&args,lib,"install");
    shroot_argument(&args,md_source_name(options->kind));
    shroot_argument(&args,options->source); shroot_argument(&args,options->name);
    shroot_option(&args,"--sha256",options->sha256);
    shroot_option(&args,options->replace_resolver ? "--replace-resolver" : "--resolver",options->resolver);
    shroot_option(&args,"--ca-file",options->ca_file);
    shroot_option(&args,"--ca-directory",options->ca_directory);
    return shroot_client_start(lib ? lib->context : NULL,&args,io,out);
}
int shroot_environment_restore(shroot_library *lib,const char *archive,const char *name,const struct shroot_io *io,shroot_job **out) {
    if (!archive || !name) { if (out) *out=NULL; return -EINVAL; }
    return library_command(lib,"restore",archive,name,io,out);
}
int shroot_environment_backup(shroot_library *lib,const char *name,const char *archive,const struct shroot_io *io,shroot_job **out) {
    if (!archive || !name) { if (out) *out=NULL; return -EINVAL; }
    return library_command(lib,"backup",name,archive,io,out);
}
int shroot_environment_resolver(shroot_library *lib,const char *name,const char *servers,int replace,
        const struct shroot_io *io,shroot_job **out) {
    struct shroot_arguments args={0};
    library_arguments(&args,lib,"resolver");
    shroot_argument(&args,name); shroot_argument(&args,servers);
    if (replace) shroot_argument(&args,"--replace");
    return shroot_client_start(lib ? lib->context : NULL,&args,io,out);
}
