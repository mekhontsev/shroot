#define _GNU_SOURCE
#include "launch_environment.h"
#include "launch_path.h"
#include "raw.h"
#include <errno.h>

static int retain(const char *entry) {
#ifdef MD_KERNEL_TESTING
    if (md_prefix(entry,"SHROOT_TEST_KERNEL_PROFILE=")) return 1;
#endif
    const char *names[] = {"TERM=", "COLORTERM=", "LANG=", "LC_", "WAYLAND_SOCKET=", "WAYLAND_DISPLAY=",
        "DISPLAY=", "XAUTHORITY=", "XDG_SESSION_TYPE=", "GDK_", "GTK_", "QT_", "SDL_",
        "GSETTINGS_BACKEND=", "LIBGL_", "MESA_", "VK_", "SHROOT_GUEST_LABEL="};
    for (unsigned i = 0; i < sizeof(names) / sizeof(*names); ++i)
        if (md_prefix(entry, names[i])) return 1;
    return 0;
}
/* Index the final vector by name only while building it. Replacements retain
 * their original position, even when the argument vector moves. */
struct environment_index {
    struct md_arguments *entries;
    unsigned *slots;
    size_t mask;
};
static int set(struct environment_index *index, char *entry, int explicit) {
    unsigned hash = 2166136261u;
    size_t key = 0;
    while (entry[key] && entry[key] != '=') {
        unsigned char c = (unsigned char)entry[key];
        if (explicit && !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
                || (key && c >= '0' && c <= '9'))) return -EINVAL;
        hash = (hash ^ c) * 16777619u;
        if (++key > 1024 && explicit) return -E2BIG;
    }
    if (!key || entry[key] != '=') return explicit ? -EINVAL : 0;
    size_t slot = hash & index->mask;
    while (index->slots[slot]) {
        char **current = &index->entries->values[index->slots[slot] - 1];
        size_t i = 0;
        while (i < key && (*current)[i] == entry[i]) ++i;
        if (i == key && (*current)[i] == '=') {
            if (explicit) *current = entry;
            return 0;
        }
        slot = (slot + 1) & index->mask;
    }
    int error = md_arguments_push(index->entries, entry);
    if (!error) index->slots[slot] = (unsigned)index->entries->count;
    return error;
}

static int set_user(struct environment_index *index, struct md_launch_environment *out, const char *selection) {
    char name[1025];
    size_t n = 0;
    while (selection[n] && selection[n] != ':') {
        if (n == sizeof(name)-1) return -E2BIG;
        name[n] = selection[n]; ++n;
    }
    if (!n) return -EINVAL;
    name[n] = 0;
    const char *value = md_equal(name, "0") ? "root" : name;
    if (md_copy(out->user, sizeof(out->user), "USER=") || md_append(out->user, sizeof(out->user), value)
            || md_copy(out->logname, sizeof(out->logname), "LOGNAME=")
            || md_append(out->logname, sizeof(out->logname), value)) return -E2BIG;
    int r = set(index, out->user, 1);
    return r < 0 ? r : set(index, out->logname, 1);
}
long md_launch_environment(struct md_launch_environment *out, const char *home, const char *user,
        char **inherited, char **overrides, size_t count, const char *path_prefix) {
    md_arguments_init(&out->entries);
    if (md_copy(out->home, sizeof(out->home), "HOME=") || md_append(out->home, sizeof(out->home), home))
        return -ENAMETOOLONG;
    int root = RAW0(getuid) == 0;
    char *defaults[] = {out->home, "PATH=" MD_GUEST_DEFAULT_PATH, "SHELL=/bin/sh",
        root ? "USER=root" : "USER=shell", root ? "LOGNAME=root" : "LOGNAME=shell", "TMPDIR=/tmp"};
    size_t base = sizeof(defaults) / sizeof(*defaults);
    size_t inherited_count = 0;
    while (inherited[inherited_count]) ++inherited_count;
    if (count > MD_EXEC_POINTERS || inherited_count > MD_EXEC_POINTERS) return -E2BIG;
    unsigned local[256] = {0};
    size_t size = sizeof(local) / sizeof(*local);
    while (size < 2 * (base + inherited_count + count)) size *= 2;
    struct environment_index index = {&out->entries, local, size - 1};
    if (size > sizeof(local) / sizeof(*local)) {
        long memory = RAW6(mmap, 0, size * sizeof(*local), PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (memory < 0) return memory;
        index.slots = (unsigned *)memory;
    }
    int r = 0;
    for (size_t i = 0; !r && i < base; ++i) r = set(&index, defaults[i], 1);
    /* The guest owns its runtime-directory policy; Android's private XDG paths never cross this boundary. */
    for (size_t i = 0; !r && i < inherited_count; ++i)
        if (retain(inherited[i])) r = set(&index, inherited[i], 0);
    if (!r && user) r = set_user(&index, out, user);
    for (size_t i = 0; !r && i < count; ++i) r = set(&index, overrides[i], 1);
    if (index.slots != local) RAW2(munmap, index.slots, size * sizeof(*local));
    if (!r && path_prefix) {
        for (size_t i = 0; i < out->entries.count; ++i) {
            char **entry = &out->entries.values[i];
            if (md_prefix(*entry, "PATH=")) return md_launch_path(path_prefix, *entry + 5, entry);
        }
    }
    return r;
}
