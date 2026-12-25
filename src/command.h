#ifndef MD_COMMAND_H
#define MD_COMMAND_H
#include "command_image.h"
#include "arguments.h"
/* Storage remains live until the loader takes ownership of argv strings. */
struct md_command {
    char path[PATH_MAX], object[33];
    char mapped_loader[PATH_MAX];
    char scripts[MD_SCRIPT_DEPTH][PATH_MAX];
    char lines[MD_SCRIPT_DEPTH][MD_BINFMT_REGISTER_MAX];
    struct md_arguments args;
    int fd, interpreter_fd, execfd;
};
int md_command_arguments(struct md_command *, const char *, char *const []);
int md_command_apply_recipe(struct md_command *, const struct md_command_recipe *);
/* Prepare after md_command_arguments. The caller closes the command on
 * either outcome; an empty direct path borrows base rather than consuming it. */
int md_command_initial(const struct md_fs *, struct md_command *);
int md_command_direct(const struct md_fs *, struct md_command *, int base,
    const char *path, int flags, int inaccessible);
int md_command_take_images(struct md_command *,int loader,int execfd);
void md_command_close_images(struct md_command *);
void md_command_close(struct md_command *);
#endif
