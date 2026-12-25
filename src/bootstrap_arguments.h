#ifndef MD_BOOTSTRAP_ARGUMENTS_H
#define MD_BOOTSTRAP_ARGUMENTS_H
#include "host_interpreters.h"
#include "raw.h"

struct md_bootstrap_arguments {
    const char *cwd, *root;
    char *const *command;
    enum md_host_mode host;
    struct md_interpreters interpreters;
    int namespaced, observe_code_writes;
};

/* The supervisor borrows the launch coordinates. Only the bootstrap
 * installs routes. Their operands and all program arguments are opaque. */
static inline int md_bootstrap_arguments(struct md_bootstrap_arguments *plan,
        char *const args[], int inherited, int (*route)(unsigned, const char *, const char *)) {
    *plan=(struct md_bootstrap_arguments){.cwd="/"};
    if (*args) plan->host=md_host_mode(*args);
    if (plan->host) {
        ++args;
        while (*args && md_equal(*args,MD_INTERPRETER_OPTION)) {
            if (!args[1] || !args[2]) return -EINVAL;
            int error=md_interpreter_add(&plan->interpreters,args[1],args[2]);
            if (error) return error;
            args+=3;
        }
        if (*args && md_equal(*args,"--")) ++args;
        /* First launch and replacement both supply file, argv[0], ... .
         * A shell can resolve PATH without changing the invocation name. */
        if (!args[0] || !*args[0] || !args[1]) return -EINVAL;
        plan->cwd=NULL;
        plan->command=args;
        return 0;
    }
    if (!inherited && *args && md_equal(*args,"--observe-code-writes")) {
        plan->observe_code_writes=1;
        ++args;
    }
    if (!inherited && *args && md_equal(*args,"--cwd")) {
        if (!args[1] || args[1][0]!='/') return -EINVAL;
        plan->cwd=args[1];
        args+=2;
    }
    while (*args) {
        int kind=md_socket_kind(*args);
        if (kind<0) break;
        if (!args[1] || !args[2]) return -EINVAL;
        if (route) {
            int error=route((unsigned)kind,args[1],args[2]);
            if (error) return error;
        }
        args+=3;
    }
    if (*args && md_equal(*args,"--namespace")) {
        plan->namespaced=1;
        ++args;
    }
    if (!*args || !args[1] || (inherited && !args[2])) return -EINVAL;
    plan->root=*args;
    plan->command=args+1;
    return 0;
}
#endif
