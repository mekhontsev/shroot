#define _GNU_SOURCE
#include "guest_accounts.h"
#include "fs_engine.h"
#include "fs_open_result.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int id_prefix(const char **cursor,uint32_t *out) {
    const char *s=*cursor;
    if (*s<'0' || *s>'9') return 0;
    uint64_t n = 0;
    do {
        n = n * 10 + (unsigned)(*s++ - '0');
        if (n >= UINT32_MAX) return -EINVAL;
    } while (*s>='0' && *s<='9');
    *cursor=s;
    *out = (uint32_t)n; return 1;
}
static int number(const char *s,uint32_t *out) {
    uint32_t value;
    int parsed=id_prefix(&s,&value);
    if (parsed!=1 || *s) return parsed<0 ? parsed : 0;
    *out=value; return 1;
}
int md_guest_user_parse(const char *s,uint32_t *uid,uint32_t *gid) {
    uint32_t user,group;
    if (id_prefix(&s,&user)!=1 || *s!=':') return -EINVAL;
    ++s;
    if (id_prefix(&s,&group)!=1 || *s) return -EINVAL;
    *uid=user; *gid=group; return 0;
}
struct group_list { uint32_t *ids; unsigned count,capacity; };
static int add_group(struct group_list *list,uint32_t gid) {
    if (list->count==MD_IDENTITY_GROUPS_MAX) return -E2BIG;
    if (list->count==list->capacity) {
        unsigned capacity=list->capacity ? 2*list->capacity : 16;
        uint32_t *ids=realloc(list->ids,capacity*sizeof(*ids));
        if (!ids) return -ENOMEM;
        list->ids=ids; list->capacity=capacity;
    }
    list->ids[list->count++]=gid;
    return 0;
}
int md_guest_groups_parse(struct md_identity *identity,const char *s) {
    struct group_list groups={0};
    int error=0;
    while (*s) {
        uint32_t gid;
        if (id_prefix(&s,&gid)!=1 || (*s && (*s!=',' || !s[1]))) { error=-EINVAL; break; }
        error=add_group(&groups,gid);
        if (error || !*s) break;
        ++s;
    }
    if (!error) error=md_identity_groups(identity,groups.ids,groups.count);
    free(groups.ids);
    return error;
}
static int accounts(struct md_filesystem *fs, const char *path, char **out) {
    *out = NULL;
    struct md_fs_request q = {.operation=MD_FS_OPEN,.directory={-1,-1},.path={path,NULL},
        .flags=O_RDONLY|O_CLOEXEC|O_NONBLOCK};
    struct md_fs_result opened;
    md_fs_execute(fs,&q,&opened,NULL);
    struct stat st;
    int fd=md_fs_take_regular(&opened,&st);
    if (fd<0) return fd==-ENOENT ? 0 : fd;
    int r = st.st_size < 0 || st.st_size > 1024*1024 ? -E2BIG : 0;
    char *text = !r ? malloc((size_t)st.st_size+1) : NULL;
    if (!r && !text) r = -ENOMEM;
    size_t at = 0;
    while (!r && at < (size_t)st.st_size) {
        ssize_t n = read(fd,text+at,(size_t)st.st_size-at);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { r = n < 0 ? -errno : -ESTALE; break; }
        at += (size_t)n;
    }
    close(fd);
    if (!r && memchr(text,0,at)) r = -EINVAL;
    if (r) free(text); else { text[at]=0; *out=text; }
    return r;
}
static int fields(char *line, char **out, unsigned count) {
    for (unsigned i=0;i<count;i++) { out[i]=strsep(&line,":"); if (!out[i]) return 0; }
    return !line;
}
int md_guest_account_resolve(struct md_filesystem *fs, uint32_t uid, struct md_guest_account *out) {
    memset(out, 0, sizeof(*out));
    snprintf(out->name, sizeof(out->name), "%u", uid);
    strcpy(out->home, "/");
    strcpy(out->shell, "/bin/sh");
    char *passwd = NULL;
    int r = accounts(fs, "/etc/passwd", &passwd);
    for (char *cursor = passwd, *line; !r && cursor && (line = strsep(&cursor, "\n"));) {
        char *f[7]; uint32_t candidate;
        if (!fields(line, f, 7) || number(f[2], &candidate) != 1 || candidate != uid) continue;
        const char *home = *f[5] ? f[5] : "/", *shell = *f[6] ? f[6] : "/bin/sh";
        if (!*f[0] || strlen(f[0]) >= sizeof(out->name) || home[0] != '/' || shell[0] != '/'
                || strlen(home) >= sizeof(out->home) || strlen(shell) >= sizeof(out->shell)) r = -EINVAL;
        else { strcpy(out->name, f[0]); strcpy(out->home, home); strcpy(out->shell, shell); }
        break;
    }
    free(passwd);
    return r;
}
int md_guest_user_resolve(struct md_filesystem *fs, const char *selection, struct md_identity *out) {
    if (!selection || !*selection) selection="0";
    if (strlen(selection)>1024) return -E2BIG;
    uint32_t direct_uid, direct_gid;
    if (!md_guest_user_parse(selection, &direct_uid, &direct_gid)) {
        *out = md_identity_new(direct_uid, direct_gid);
        return 0;
    }
    char *owned=strdup(selection); if (!owned) return -ENOMEM;
    char *group=strchr(owned,':'); if (group) *group++=0;
    uint32_t uid=0,gid=0;
    int numeric=number(owned,&uid), r=numeric<0 ? numeric : 0;
    char *passwd=NULL,*groups=NULL,*username=NULL;
    if (!r && (!numeric || !group)) r=accounts(fs,"/etc/passwd",&passwd);
    for (char *cursor=passwd,*line; !r && cursor && (line=strsep(&cursor,"\n"));) {
        char *f[7]; uint32_t candidate,primary;
        if (!fields(line,f,7) || number(f[2],&candidate)!=1 || number(f[3],&primary)!=1) continue;
        if (numeric ? candidate!=uid : strcmp(f[0],owned)) continue;
        uid=candidate; gid=primary; username=f[0];
        break;
    }
    if (!r && !numeric && !username) r=-ENOENT;
    int group_number=group ? number(group,&gid) : 0;
    if (!r && group && (!*group || group_number<0)) r=-EINVAL;
    if (!r && (group ? !group_number : username!=NULL)) r=accounts(fs,"/etc/group",&groups);
    struct group_list members={0};
    int found=!group || group_number==1;
    for (char *cursor=groups,*line; !r && cursor && (line=strsep(&cursor,"\n"));) {
        char *f[4]; uint32_t candidate;
        if (!fields(line,f,4) || number(f[2],&candidate)!=1) continue;
        if (group && !group_number && !strcmp(f[0],group)) { gid=candidate; found=1; }
        if (!group && username) for (char *member,*rest=f[3];(member=strsep(&rest,","));) {
            if (strcmp(member,username)) continue;
            r=add_group(&members,candidate);
            break;
        }
    }
    if (!r && !found) r=-ENOENT;
    if (!r) { *out=md_identity_new(uid,gid); r=md_identity_groups(out,members.ids,members.count); }
    free(members.ids); free(groups); free(passwd); free(owned); return r;
}
int md_guest_group_argument(const struct md_identity *identity, char **out) {
    unsigned count=md_identity_group_count(identity);
    char *text=malloc((size_t)count*11+1); if (!text) return -ENOMEM;
    size_t at=0; const uint32_t *ids=md_identity_group_data(identity);
    for (unsigned i=0;i<count;i++) at+=(size_t)sprintf(text+at,"%s%u",i ? "," : "",ids[i]);
    text[at]=0; *out=text; return 0;
}
