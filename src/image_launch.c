#define _GNU_SOURCE
#include "linux_abi.h"
#include "image_launch.h"
#include "fs_open_result.h"
#include "fs_storage.h"
#include "image_io.h"
#include "image_json.h"
#include "inode_internal.h"
#include "fs_mounts.h"
#include "guest_accounts.h"
#include "host_identity.h"
#include "socket_routes.h"
#include "arguments.h"
#include "launch_resources.h"
#include "launch_path.h"
#include "network_profile.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

int md_image_config_read(struct md_inode_store *s, char **json) {
    return md_json_read_at(s->db, s->lifetime->root, "image-config.json", json);
}
int md_image_inspect(const char *path) {
    struct md_inode_store *s = NULL;
    int r = md_inode_store_open_inspect(path, &s);
    char *json = NULL, *result = NULL;
    if (!r) r = mdi_begin(s, 0);
    if (!r) {
        r = md_image_config_read(s, &json);
        sqlite3_stmt *q = NULL;
        if (!r) r = md_json_query(s->db, json, "SELECT json_object('kind',?2,'config',json(?1),'sources',"
            "(SELECT json_group_array(json_object('path',path,'device',device,'inode',inode)) "
                "FROM (SELECT DISTINCT path,device,inode FROM sources)),"
            "'guestUsers',(SELECT value FROM properties WHERE key='image-users'),"
            "'format',?3,'schemaRevision',(SELECT value FROM properties WHERE key='schema-revision'))", &q);
        if (!r) r=mdi_sql_error(sqlite3_bind_text(q, 2, s->readonly ? "image" : "instance", -1, SQLITE_STATIC));
        if (!r) r=mdi_sql_error(sqlite3_bind_int(q,3,md_inode_store_format()));
        if (!r) {
            int rc = sqlite3_step(q);
            if (rc != SQLITE_ROW) r = mdi_sql_failure(rc);
            else r = md_json_copy_text(q, 0, &result);
        }
        sqlite3_finalize(q);
        r = mdi_finish(s, r);
    }
    if (!r && puts(result) == EOF) r = -EIO;
    free(result); free(json); md_inode_store_close(s); return r;
}
static int optional(sqlite3 *db, const char *json, const char *path, char **out) {
    int r = md_json_string(db, json, path, out);
    return r == -ENOENT ? 0 : r;
}
int md_image_config_account(struct md_filesystem *fs, const char *json, const char *selected,
        struct md_identity *identity, struct md_guest_account *account, int *guest_user) {
    struct md_inode_store *s = fs->store;
    char *user = NULL;
    int preserve = 0, r = optional(s->db, json, "$.config.User", &user);
    if (!r) r = mdi_begin(s, 0);
    if (!r) {
        sqlite3_stmt *q = NULL;
        r = mdi_prepare(s, "SELECT value FROM properties WHERE key='image-users'", &q);
        if (!r) {
            int rc = mdi_step(s, q);
            if (rc == SQLITE_ROW) preserve = sqlite3_column_int(q, 0) != 0;
            else r = mdi_sql_failure(rc);
        }
        sqlite3_finalize(q); r = mdi_finish(s, r);
    }
    if (!r && user && *user && !selected && !preserve) r = -ENOTSUP;
    *guest_user = selected ? strcmp(selected, "current") != 0 : preserve;
    if (!r && *guest_user) {
        r = md_guest_user_resolve(fs, selected ? selected : user, identity);
        if (!r) s->identity = identity;
    }
    if (!r) r = md_guest_account_resolve(fs, *guest_user ? identity->uid.real : getuid(), account);
    free(user); return r;
}
const char *md_image_environment_value(char **entries, size_t count, const char *name) {
    size_t n = strlen(name);
    for (size_t i = count; i; --i) if (!strncmp(entries[i-1], name, n) && entries[i-1][n] == '=') return entries[i-1]+n+1;
    return NULL;
}
static int program_path(struct md_filesystem *fs, const char *command, const char *cwd, const char *path, char result[PATH_MAX]) {
    if (!command || !*command) return -ENOENT;
    if (strchr(command, '/')) {
        int n = command[0] == '/' ? snprintf(result, PATH_MAX, "%s", command)
            : snprintf(result, PATH_MAX, "%s/%s", cwd, command);
        return n < 0 || n >= PATH_MAX ? -ENAMETOOLONG : 0;
    }
    if (!path) path = MD_GUEST_DEFAULT_PATH;
    int denied = 0;
    for (;;) {
        const char *end = strchr(path, ':'); size_t n = end ? (size_t)(end-path) : strlen(path);
        if (n >= PATH_MAX) return -ENAMETOOLONG;
        char directory[PATH_MAX]; memcpy(directory, path, n); directory[n] = 0;
        int size = directory[0] == '/' ? snprintf(result, PATH_MAX, "%s/%s", directory, command)
            : snprintf(result, PATH_MAX, "%s/%s%s%s", cwd, directory, n ? "/" : "", command);
        if (size < 0 || size >= PATH_MAX) return -ENAMETOOLONG;
        struct md_fs_request request = {.operation=MD_FS_OPEN,.directory={-1,-1},.path={result,NULL},.flags=O_PATH | O_CLOEXEC};
        struct md_fs_result opened;
        md_fs_execute(fs, &request, &opened, NULL);
        int fd = md_fs_take_ready(&opened,-EACCES);
        if (fd >= 0) {
            struct stat st;
            int r = fstat(fd, &st) ? -errno : 0;
            if (!r && !S_ISREG(st.st_mode)) r = -EACCES;
            if (!r) {
                struct md_fs_request access = {.operation=MD_FS_ACCESS,.directory={fd,-1},.mode=X_OK,.flags=MD_AT_EACCESS};
                struct md_fs_result permission;
                md_fs_execute(fs,&access,&permission,NULL); r=permission.error;
                if (r == -EXDEV) r=syscall(SYS_faccessat2,fd,"",X_OK,MD_AT_EACCESS|AT_EMPTY_PATH) ? -errno : 0;
            }
            close(fd);
            if (!r) return 0;
            if (r != -EACCES) return r;
            denied = 1;
        } else if (fd == -EACCES) denied = 1;
        else if (fd != -ENOENT && fd != -ENOTDIR) return fd;
        if (!end) break;
        path = end+1;
    }
    return denied ? -EACCES : -ENOENT;
}
static int image_launch(enum md_image_command kind, mode_t caller_mask, int argc, char **argv,
        struct md_arguments *owners) {
    if (argc < 1) return -EINVAL;
    const char *path = argv[0], *cwd_override = NULL, *entry_override = NULL;
    /* Each override consumes two arguments; reuse only parsed argv slots. */
    char **overrides = argv + 1;
    size_t override_count = 0;
    struct md_fs_attachment attachments[MD_FS_MOUNTS_MAX]; unsigned attachment_count = 0;
    struct md_socket_routes routes = {0};
    const char *selected_user = NULL;
    const char *hostname_override = NULL;
    struct md_network_profile network = {0};
    const char *gamepad_endpoint = NULL, *usb_provider = NULL, *render_provider = NULL;
    const char *path_prefix = NULL;
    const char *diagnostics = NULL;
    int position = 1, statistics = 0, exit_with_command = 0;
    while (position < argc && strcmp(argv[position], "--")) {
        if (!strcmp(argv[position], MD_EXIT_WITH_COMMAND)) { exit_with_command = 1; position++; continue; }
        if (!strcmp(argv[position], "--statistics") && !statistics) { statistics = 1; position++; continue; }
        if ((!strcmp(argv[position], "--diagnostics") || !strcmp(argv[position], "--diagnostics=signals")) && !diagnostics) {
            diagnostics=argv[position++]; continue;
        }
        int route_kind=md_socket_kind(argv[position]);
        if (route_kind>=0) {
            if (position + 2 >= argc) return -EINVAL;
            int r = md_socket_route_add(&routes, route_kind, argv[position+1], argv[position+2]);
            if (r) return r;
            position += 3; continue;
        }
        int bind_kind=md_attachment_kind(argv[position]);
        if (bind_kind>=0) {
            if (position+2 >= argc || attachment_count == MD_FS_MOUNTS_MAX) return -EINVAL;
            attachments[attachment_count++] = (struct md_fs_attachment){.source=argv[position+1],
                .target=argv[position+2], .flags=md_attachment_options[bind_kind].flags};
            position += 3; continue;
        }
        if (position+1 >= argc) return -EINVAL;
        const char *option = argv[position++]; char *value = argv[position++];
        if (!strcmp(option, "--owner-fd")) {
            int error = md_owner_fds_add(owners, value);
            if (error) return error;
        } else if (md_network_profile_option(option)) {
            int error=md_network_profile_add(&network,option,value);
            if (error) return error;
        }
        else if (!strcmp(option, "--user") && !selected_user && *value) selected_user = value;
        else if (!strcmp(option, "--cwd") && value[0] == '/') cwd_override = value;
        else if (!strcmp(option, "--entrypoint") && kind == MD_IMAGE_RUN) entry_override = value;
        else if (!strcmp(option, "--hostname") && !hostname_override && md_hostname_valid(value)) hostname_override = value;
        else if (!strcmp(option, "--gamepad-endpoint") && !gamepad_endpoint && *value) gamepad_endpoint=value;
        else if (!strcmp(option, "--usb-provider") && !usb_provider && *value) usb_provider=value;
        else if (!strcmp(option, "--render-provider") && !render_provider && *value) render_provider=value;
        else if (!strcmp(option, "--env")) overrides[override_count++] = value;
        else if (!strcmp(option, "--path-prefix") && !path_prefix && *value) path_prefix = value;
        else return -EINVAL;
    }
    const char *network_reason;
    int network_error=md_network_profile_check(&network,&network_reason);
    if (network_error) {
        fprintf(stderr,"Shroot: %s\n",network_reason);
        return network_error;
    }
    if (position < argc) ++position;
    if (kind == MD_IMAGE_EXEC && position == argc) return -EINVAL;
    if (kind != MD_IMAGE_RUN) entry_override = "";
    struct md_inode_store *s = NULL;
    int r = md_inode_store_open(path, 0, &s);
    if (!r && s->readonly) r = -EROFS;
    struct md_fs_storage_cache storage={0};
    struct md_filesystem fs = {.store=s,.storage=&storage};
    if (!r) r = md_fs_mounts_open(&fs, attachments, attachment_count);
    char *json = NULL, *cwd = NULL;
    char **entries = NULL, **cmd = NULL, **env = NULL;
    size_t entry_count = 0, cmd_count = 0, env_count = 0;
    if (!r) r = mdi_begin(s, 0);
    if (!r) {
        r = md_image_config_read(s, &json);
        if (!r && !cwd_override && kind!=MD_IMAGE_LOGIN) r = optional(s->db, json, "$.config.WorkingDir", &cwd);
        if (!r && !entry_override) r = md_json_array(s->db, json, "$.config.Entrypoint", &entries, &entry_count);
        if (!r && kind==MD_IMAGE_RUN && position==argc) r = md_json_array(s->db, json, "$.config.Cmd", &cmd, &cmd_count);
        if (!r) r = md_json_array(s->db, json, "$.config.Env", &env, &env_count);
        r = mdi_finish(s, r);
    }
    struct md_identity identity = {0};
    struct md_guest_account account = {0};
    char identity_text[32], *group_text = NULL;
    int guest_user = 0;
    if (!r) r = md_image_config_account(&fs, json, selected_user, &identity, &account, &guest_user);
    if (!r && guest_user) {
        snprintf(identity_text,sizeof(identity_text),"%u:%u",identity.uid.real,identity.gid.real);
        if (md_identity_group_count(&identity)) r=md_guest_group_argument(&identity,&group_text);
    }
    const char *home = md_image_environment_value(overrides, override_count, "HOME");
    if (!home && kind != MD_IMAGE_LOGIN) home = md_image_environment_value(env, env_count, "HOME");
    if (!home) home = account.home;
    const char *shell = md_image_environment_value(overrides, override_count, "SHELL");
    if (!shell) shell = account.shell;
    const char *working = cwd_override ? cwd_override : kind == MD_IMAGE_LOGIN ? home : cwd && *cwd ? cwd : "/";
    if (!r && working[0] != '/') r = -EINVAL;
    size_t explicit_count = entry_override && *entry_override ? 1 : 0;
    char **command = position < argc ? argv+position : cmd;
    size_t command_count = position < argc ? (size_t)(argc-position) : cmd_count;
    char *login[] = {(char *)shell, "-l"};
    if (kind == MD_IMAGE_LOGIN && position == argc) { command = login; command_count = 2; }
    size_t total = entry_count + explicit_count + command_count;
    char user_env[1040], logname_env[1040], shell_env[PATH_MAX+8], home_env[PATH_MAX+8];
    char *account_env[]={user_env,logname_env,shell_env,home_env};
    /* Last assignment wins. Login prefers the account over the image. */
    int login_account=kind==MD_IMAGE_LOGIN;
    struct layer { char **entries; size_t count; } layers[3];
    layers[login_account]=(struct layer){account_env,sizeof(account_env)/sizeof(*account_env)};
    layers[!login_account]=(struct layer){env,env_count};
    layers[2]=(struct layer){overrides,override_count};
    size_t launch_count=3+2*owners->count+statistics+!!diagnostics+exit_with_command+2+2*!!hostname_override
        +md_network_profile_arguments(&network,NULL)+2*!!gamepad_endpoint+2*!!usb_provider+2*!!render_provider+2*guest_user+2*!!group_text
        +3*(attachment_count+routes.count)+2*!!path_prefix+1+total+1;
    for (unsigned i=0;i<3;++i) launch_count+=2*layers[i].count;
    if (!r && (!total || launch_count>MD_EXEC_POINTERS)) r = -E2BIG;
    const char *search = md_image_environment_value(overrides, override_count, "PATH");
    if (!search) search = md_image_environment_value(env, env_count, "PATH");
    char *search_env = NULL;
    if (!r && path_prefix) { r = (int)md_launch_path(path_prefix, search, &search_env); if (!r) search = search_env + 5; }
    char executable[PATH_MAX], runner[PATH_MAX];
    const char *first = explicit_count ? entry_override : entry_count ? entries[0] : command_count ? command[0] : NULL;
    if (!r) r = program_path(&fs, first, working, search, executable);
    if (!r) {
        ssize_t n = readlink("/proc/self/exe", runner, sizeof(runner)-1);
        if (n < 0) r = -errno;
        else if (!n) r = -EIO;
        else if (n >= (ssize_t)sizeof(runner)-1) r = -ENAMETOOLONG;
        else {
            runner[n] = 0; char *last = strrchr(runner, '/');
            if (!last || (size_t)(last-runner)+sizeof("/libshroot_guest_run.so") > sizeof(runner)) r = -ENAMETOOLONG;
            else strcpy(last, "/libshroot_guest_run.so");
        }
    }
    char **launch = !r ? calloc(launch_count, sizeof(*launch)) : NULL;
    if (!r && !launch) r = -ENOMEM;
    if (!r) {
        snprintf(user_env, sizeof(user_env), "USER=%s", account.name);
        snprintf(logname_env, sizeof(logname_env), "LOGNAME=%s", account.name);
        if (snprintf(shell_env, sizeof(shell_env), "SHELL=%s", shell) >= (int)sizeof(shell_env)
                || snprintf(home_env, sizeof(home_env), "HOME=%s", home) >= (int)sizeof(home_env)) r = -E2BIG;
    }
    if (!r) {
        size_t n = 0;
        launch[n++] = runner; launch[n++] = "--store"; launch[n++] = (char *)path;
        for (size_t i = 0; i < owners->count; ++i) {
            launch[n++] = "--owner-fd";
            launch[n++] = owners->values[i];
        }
        if (exit_with_command) launch[n++] = MD_EXIT_WITH_COMMAND;
        if (statistics) launch[n++] = "--statistics";
        if (diagnostics) launch[n++] = (char *)diagnostics;
        launch[n++] = "--cwd"; launch[n++] = (char *)working;
        if (hostname_override) { launch[n++] = "--hostname"; launch[n++] = (char *)hostname_override; }
        n+=md_network_profile_arguments(&network,launch+n);
        if (gamepad_endpoint) { launch[n++]="--gamepad-endpoint"; launch[n++]=(char *)gamepad_endpoint; }
        if (usb_provider) { launch[n++]="--usb-provider"; launch[n++]=(char *)usb_provider; }
        if (render_provider) { launch[n++]="--render-provider"; launch[n++]=(char *)render_provider; }
        for (unsigned i = 0; i < routes.count; ++i) {
            launch[n++] = (char *)md_socket_route_option(&routes.entries[i]);
            launch[n++] = routes.entries[i].source; launch[n++] = routes.entries[i].destination;
        }
        if (guest_user) {
            launch[n++]="--user"; launch[n++]=identity_text;
            if (group_text) { launch[n++]="--groups"; launch[n++]=group_text; }
        }
        for (unsigned i = 0; i < attachment_count; ++i) {
            launch[n++] = (char *)md_attachment_option(attachments[i].flags);
            launch[n++] = (char *)attachments[i].source; launch[n++] = (char *)attachments[i].target;
        }
        for (unsigned layer=0;layer<3;++layer) for (size_t i=0;i<layers[layer].count;++i) {
            launch[n++]="--env"; launch[n++]=layers[layer].entries[i];
        }
        if (search_env) { launch[n++] = "--env"; launch[n++] = search_env; }
        launch[n++] = "--"; size_t start = n;
        if (explicit_count) launch[n++] = (char *)entry_override;
        for (size_t i = 0; i < entry_count; ++i) launch[n++] = entries[i];
        for (size_t i = 0; i < command_count; ++i) launch[n++] = command[i];
        launch[start] = executable;
        /* The ordinary launch guardian owns the process tree and cancellation. */
        md_fs_mounts_close(&fs); md_fs_storage_close(&storage); md_inode_store_close(s); s = NULL;
        if (caller_mask) umask(caller_mask);
        execv(runner, launch); r = -errno;
        if (caller_mask) umask(0);
    }
    free(launch); free(json); free(cwd);
    if (search_env) munmap(search_env, strlen(search_env) + 1);
    free(group_text); md_identity_release(&identity);
    md_json_array_free(entries, entry_count); md_json_array_free(cmd, cmd_count); md_json_array_free(env, env_count);
    md_fs_mounts_close(&fs); md_fs_storage_close(&storage); md_inode_store_close(s); return r;
}
int md_image_launch(enum md_image_command kind, mode_t caller_mask, int argc, char **argv) {
    struct md_arguments owners;
    md_arguments_init(&owners);
    int error = image_launch(kind, caller_mask, argc, argv, &owners);
    md_arguments_close(&owners);
    return error;
}
