#define _GNU_SOURCE
#include "proc_paths.h"
#include "kernel_policy.h"
#include "native_identity.h"
#include "raw.h"
#include "path_number.h"
#include "path_cursor.h"

static int word(const char **p, const char *name) {
    const char *s=md_path_skip_dots(*p);
    while (*name) {
        if (*s++!=*name) return 0;
        if (*name++=='/') s=md_path_skip_dots(s);
    }
    if (*s && *s!='/') return 0;
    *p=s;
    return 1;
}
const char *const md_proc_catalogue_names[]={
    [MD_PROC_DEVICES-MD_PROC_DEVICES]="devices",
    [MD_PROC_FILESYSTEMS-MD_PROC_DEVICES]="filesystems",
    [MD_PROC_SWAPS-MD_PROC_DEVICES]="swaps",
    [MD_PROC_KERNEL_CMDLINE-MD_PROC_DEVICES]="cmdline",
    [MD_PROC_DISKSTATS-MD_PROC_DEVICES]="diskstats",
    [MD_PROC_MODULES-MD_PROC_DEVICES]="modules",
    [MD_PROC_CGROUPS-MD_PROC_DEVICES]="cgroups"
};
int md_host_path(const char *p) {
    if (*p != '/') return 0;
    if (word(&p, "dev")) return !md_path_dev_shm(p);
    return word(&p, "proc");
}
static enum md_proc_kind network_table(const char **p) {
    if (word(p,"tcp")) return MD_PROC_NET_TCP;
    if (word(p,"tcp6")) return MD_PROC_NET_TCP6;
    if (word(p,"udp")) return MD_PROC_NET_UDP;
    if (word(p,"udp6")) return MD_PROC_NET_UDP6;
    if (word(p,"if_inet6")) return MD_PROC_NET_IF_INET6;
    if (word(p,"route")) return MD_PROC_NET_ROUTE;
    if (word(p,"ipv6_route")) return MD_PROC_NET_ROUTE6;
    return MD_PROC_NONE;
}
/* Lookup, directory projection and typed control dispatch share this list. */
const struct md_proc_net_branch md_proc_net_branches[]={
    {"ipv4",(const struct md_proc_net_leaf[]){
        {"ip_unprivileged_port_start",MD_NET_UNPRIVILEGED_PORT},{"ping_group_range",MD_NET_PING_GROUPS},
        {"ip_local_port_range",MD_NET_LOCAL_PORTS},{"ip_forward",MD_NET_IPV4_FORWARD},
        {"tcp_keepalive_time",MD_NET_TCP_KEEPIDLE},{"tcp_keepalive_intvl",MD_NET_TCP_KEEPINTVL},
        {"tcp_keepalive_probes",MD_NET_TCP_KEEPCNT},{0}},
        (const struct md_proc_net_leaf[]){
        {"route_localnet",MD_NET_ROUTE_LOCALNET},{"rp_filter",MD_NET_RP_FILTER},
        {"src_valid_mark",MD_NET_SRC_VALID_MARK},{"arp_notify",MD_NET_ARP_NOTIFY},{0}}},
    {"ipv6",(const struct md_proc_net_leaf[]){{"bindv6only",MD_NET_IPV6_BINDONLY},{0}},
        (const struct md_proc_net_leaf[]){
        {"forwarding",MD_NET_IPV6_FORWARD},{"disable_ipv6",MD_NET_IPV6_DISABLE},
        {"accept_dad",MD_NET_IPV6_DAD},{"accept_ra",MD_NET_IPV6_RA},{"autoconf",MD_NET_IPV6_AUTOCONF},
        {"mtu",MD_NET_IPV6_MTU},{"hop_limit",MD_NET_IPV6_HOPS},{"addr_gen_mode",MD_NET_IPV6_ADDRGEN},
        {"use_tempaddr",MD_NET_IPV6_PRIVACY},{0}}},
    {"bridge",(const struct md_proc_net_leaf[]){
        {"bridge-nf-call-iptables",MD_NET_BRIDGE_FILTER},{"bridge-nf-call-ip6tables",MD_NET_BRIDGE_FILTER6},{0}},NULL},
    {"netfilter",(const struct md_proc_net_leaf[]){
        {"nf_conntrack_tcp_timeout_established",MD_NET_CT_TCP_ESTABLISHED},
        {"nf_conntrack_tcp_timeout_close_wait",MD_NET_CT_TCP_CLOSE_WAIT},{0}},NULL},
    {0}
};
static int network_setting(const char **cursor,struct md_proc_path *out) {
    const char *p=*cursor;
    const struct md_proc_net_branch *b=md_proc_net_branches;
    while (b->name && !word(&p,b->name)) ++b;
    if (!b->name) return 0;
    const struct md_proc_net_leaf *leaf=b->global;
    const char *name=NULL;
    size_t length=0;
    if (b->interface && word(&p,"conf")) {
        name=md_path_skip_dots(p);
        while (name[length] && name[length]!='/') ++length;
        if (!length || length>=sizeof(out->interface)) return 0;
        p=name+length;
        leaf=b->interface;
    }
    for (;leaf->name;++leaf) if (word(&p,leaf->name)) {
        out->kind=(enum md_proc_kind)(MD_PROC_NET_SYSCTL_FIRST+leaf->parameter);
        if (name) memcpy(out->interface,name,length);
        *cursor=p;
        return 1;
    }
    return 0;
}
struct md_proc_path md_proc_path_for(const char *path,int tid,int tgid) {
    struct md_proc_path out = {.descriptor=-1};
    if (*path != '/') return out;
    const char *p = path;
    int foreign = 0;
    if (word(&p, "dev")) {
        if (word(&p, "fd")) {
            out.descriptor=md_path_number(md_path_skip_dots(p),&p);
            if (out.descriptor < 0) return out;
        } else if (word(&p, "stdin")) { out.ordinary_link=1; out.descriptor=0; }
        else if (word(&p, "stdout")) { out.ordinary_link=1; out.descriptor=1; }
        else if (word(&p, "stderr")) { out.ordinary_link=1; out.descriptor=2; }
        else return out;
        out.process=tgid;
        out.kind = MD_PROC_FD;
    } else if (word(&p, "proc")) {
        char first=*md_path_skip_dots(p);
        for (unsigned i=0;i<MD_PROC_CATALOGUE_COUNT;++i) {
            const char *name=md_proc_catalogue_names[i];
            if (first!=*name || !word(&p,name)) continue;
            out.kind=(enum md_proc_kind)(MD_PROC_DEVICES+i); out.process=tid;
            out.tail=p; out.anchor_length=(size_t)(p-path); return out;
        }
        if (word(&p,"net")) {
            out.ordinary_link=!*p;
            out.kind=network_table(&p); out.process=tid;
            out.tail=p; out.anchor_length=(size_t)(p-path); return out;
        }
        if (word(&p,"mounts")) {
            out.ordinary_link=!*p;
            out.kind=MD_PROC_MOUNTS; out.tail=p; out.anchor_length=(size_t)(p-path); return out;
        }
        if (word(&p,"sys")) {
            for (unsigned i=0;i<MD_KERNEL_POLICY_COUNT;++i) {
                const char *at=p;
                if (!word(&at,md_kernel_policy_specs[i].path+4)) continue;
                out.kind=MD_PROC_KERNEL_POLICY; out.parameter=i; out.process=tid;
                out.tail=at; out.anchor_length=(size_t)(at-path); return out;
            }
            if (word(&p,"fs")) {
                if (word(&p,"nr_open")) {
                    out.kind=MD_PROC_NR_OPEN;
                    out.process=tid; out.tail=p; out.anchor_length=(size_t)(p-path); return out;
                }
                if (!word(&p,"inotify")) return out;
                if (word(&p,"max_user_instances")) out.kind=MD_PROC_INOTIFY_INSTANCES;
                else if (word(&p,"max_user_watches")) out.kind=MD_PROC_INOTIFY_WATCHES;
                else if (word(&p,"max_queued_events")) out.kind=MD_PROC_INOTIFY_QUEUE;
                out.process=tid; out.tail=p; out.anchor_length=(size_t)(p-path); return out;
            }
            if (word(&p,"user")) {
                if (word(&p,"max_user_namespaces")) out.kind=MD_PROC_MAX_USER_NAMESPACES;
                out.process=tid; out.tail=p; out.anchor_length=(size_t)(p-path); return out;
            }
            if (word(&p,"net")) {
                if (!network_setting(&p,&out)) return out;
                out.process=tid; out.tail=p; out.anchor_length=(size_t)(p-path); return out;
            }
            if (!word(&p,"kernel")) return out;
            if (word(&p,"hostname")) out.kind=MD_PROC_HOSTNAME;
            else if (word(&p,"domainname")) out.kind=MD_PROC_DOMAINNAME;
            else if (word(&p,"ostype")) out.kind=MD_PROC_OSTYPE;
            else if (word(&p,"osrelease")) out.kind=MD_PROC_OSRELEASE;
            else if (word(&p,"version")) out.kind=MD_PROC_VERSION;
            else if (word(&p,"overflowuid")) out.kind=MD_PROC_OVERFLOWUID;
            else if (word(&p,"overflowgid")) out.kind=MD_PROC_OVERFLOWGID;
            else if (word(&p,"cap_last_cap")) out.kind=MD_PROC_CAP_LAST;
            else if (word(&p,"pid_max")) out.kind=MD_PROC_PID_MAX;
            else return out;
            out.process=tid;
            out.tail=p; out.anchor_length=(size_t)(p-path); return out;
        }
        if (word(&p,"self")) { out.process=tgid; out.ordinary_link=!*p; }
        else if (word(&p,"thread-self")) {
            out.process=tid; out.ordinary_link=!*p;
            const char *next=p;
            if (word(&next,"task")) return out;
        }
        else {
            int pid=md_proc_pid(md_path_skip_dots(p),&p);
            if (!pid) return out;
            foreign = pid != tgid && pid != tid;
            out.process=pid;
        }
        if (word(&p, "task")) {
            /* Only the group leader's proc directory contains task/. */
            if (out.process == tid && out.process != tgid) return out;
            int selected=md_proc_pid(md_path_skip_dots(p),&p);
            if (!selected) return out;
            foreign |= selected != tid;
            out.process=selected;
        }
        if (!*md_path_skip_dots(p)) { out.kind=MD_PROC_PROCESS_DIRECTORY; p=md_path_skip_dots(p); }
        else if (word(&p, "fd")) {
            out.descriptor=md_path_number(md_path_skip_dots(p),&p);
            if (out.descriptor < 0) return out;
            out.kind = MD_PROC_FD;
        } else if (word(&p, "fdinfo")) {
            out.descriptor=md_path_number(md_path_skip_dots(p),&p);
            if (out.descriptor < 0) return out;
            out.kind=MD_PROC_FDINFO;
        } else if (word(&p, "cwd")) out.kind = MD_PROC_CWD;
        else if (word(&p, "root")) out.kind = MD_PROC_ROOT;
        else if (word(&p, "exe")) out.kind = MD_PROC_EXE;
        else if (word(&p, "cmdline")) out.kind = MD_PROC_CMDLINE;
        else if (word(&p, "auxv")) out.kind = MD_PROC_AUXV;
        else if (word(&p, "mem")) out.kind = MD_PROC_MEMORY;
        else if (word(&p,"status")) out.kind=MD_PROC_STATUS;
        else if (word(&p,"stat")) out.kind=MD_PROC_STAT;
        else if (word(&p,"limits")) out.kind=MD_PROC_LIMITS;
        else if (word(&p,"oom_score_adj")) out.kind=MD_PROC_OOM_SCORE_ADJ;
        else if (word(&p,"oom_adj")) out.kind=MD_PROC_OOM_ADJ;
        else if (word(&p,"io")) out.kind=MD_PROC_IO;
        else if (word(&p,"wchan")) out.kind=MD_PROC_WCHAN;
        else if (word(&p,"syscall")) out.kind=MD_PROC_SYSCALL;
        else if (word(&p,"stack")) out.kind=MD_PROC_STACK;
        else if (word(&p,"cgroup")) out.kind=MD_PROC_CGROUP;
        else if (word(&p,"net")) out.kind=network_table(&p);
        else if (word(&p, "mounts")) out.kind = MD_PROC_MOUNTS;
        else if (word(&p, "mountinfo")) out.kind = MD_PROC_MOUNTINFO;
        else if (word(&p, "uid_map")) out.kind = MD_PROC_UID_MAP;
        else if (word(&p, "gid_map")) out.kind = MD_PROC_GID_MAP;
        else if (word(&p, "setgroups")) out.kind = MD_PROC_SETGROUPS;
        else if (word(&p,"ns")) {
            if (word(&p,"user")) out.kind=MD_PROC_NS_USER;
            else if (word(&p,"mnt")) out.kind=MD_PROC_NS_MOUNT;
            else if (word(&p,"uts")) out.kind=MD_PROC_NS_UTS;
            else if (word(&p,"ipc")) out.kind=MD_PROC_NS_IPC;
            else if (word(&p,"pid")) out.kind=MD_PROC_NS_PID;
            else if (word(&p,"pid_for_children")) out.kind=MD_PROC_NS_PID_CHILDREN;
            else if (word(&p,"net")) out.kind=MD_PROC_NS_NETWORK;
            else if (word(&p,"cgroup")) out.kind=MD_PROC_NS_CGROUP;
            else if (*md_path_skip_dots(p)) { out.kind=MD_PROC_NS_UNSUPPORTED; p+=md_length(p); }
            else { out.kind=MD_PROC_NS_DIRECTORY; p=md_path_skip_dots(p); }
        }
        else return out;
    } else return out;
    /* A thread group need not share CLONE_FILES or CLONE_FS. A leader's proc
     * alias selects that task, not the calling thread's descriptor/cwd table. */
    if (out.process!=tid && (md_proc_path_anchor(out.kind) || out.kind==MD_PROC_FDINFO)) foreign=1;
    if (foreign) { out.foreign_kind=out.kind; out.kind=MD_PROC_FOREIGN; }
    out.anchor_length = (size_t)(p - path);
    out.tail = p;
    return out;
}
struct md_proc_path md_proc_path(const char *path) {
    if (!md_host_path(path)) return (struct md_proc_path){.descriptor=-1};
    uint64_t ids=md_native_ids();
    return md_proc_path_for(path,(int)(uint32_t)ids,(int)(ids>>32));
}
int md_proc_task_path(const char *path, char *out, size_t capacity) {
    const char *p=path;
    if (*p!='/' || !word(&p,"proc") || !word(&p,"thread-self"))
        return md_copy(out,capacity,path);
    char prefix[64]="/proc/";
    uint64_t ids=md_native_ids();
    md_decimal(prefix+md_length(prefix),(unsigned)(ids>>32));
    md_append(prefix,sizeof(prefix),"/task/");
    md_decimal(prefix+md_length(prefix),(unsigned)ids);
    int error=md_copy(out,capacity,prefix);
    return error ? error : md_append(out,capacity,p);
}
