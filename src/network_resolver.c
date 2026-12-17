#define _GNU_SOURCE
#include "network_resolver.h"
#include "network_profile.h"
#include "fs_service.h"
#include "fs_mounts.h"
#include "fs_mount_internal.h"
#include "file_open.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static const char resolver[]="/etc/resolv.conf";

static int installed_resolver(struct md_filesystem *fs) {
    struct md_view_location source;
    int error=md_view_walk(fs,MD_INODE_ROOT,NULL,resolver,1,0,0,&source);
    if (error) return error;
    struct stat st;
    error=md_view_location_stat(&source,&st);
    if (!error && !S_ISREG(st.st_mode)) error=-EINVAL;
    int fd=error ? error : md_open_pinned(source.fd,O_RDONLY|O_CLOEXEC);
    md_view_location_close(&source);
    if (fd<0) return fd;
    char contents[16384];
    ssize_t n;
    do { n=pread(fd,contents,sizeof(contents),0); } while (n<0 && errno==EINTR);
    error=n<0 ? -errno : n==(ssize_t)sizeof(contents) ? -E2BIG : 0;
    close(fd);
    if (error) return error;
    contents[n]=0;

    /* Only delete lines. Preserve the exact spelling and order of everything else. */
    char *out=contents;
    unsigned servers=0;
    for (char *line=contents;*line;) {
        char *end=strchr(line,'\n');
        size_t length=end ? (size_t)(end-line)+1 : strlen(line);
        char *word=line+strspn(line," \t");
        int keep=1;
        if (!strncmp(word,"nameserver",10) && (word[10]==' ' || word[10]=='\t')) {
            word+=10;
            word+=strspn(word," \t");
            size_t count=strcspn(word," \t\r\n#;");
            char delimiter=word[count];
            word[count]=0;
            struct md_ip_address ip;
            keep=count<INET6_ADDRSTRLEN && !md_network_profile_nameserver(word,&ip);
            word[count]=delimiter;
            if (keep) ++servers;
        }
        if (keep) {
            if (out!=line) memmove(out,line,length);
            out+=length;
        }
        line+=length;
    }
    /* Never substitute a public DNS service for an unusable local stub. */
    if (!servers) return -EDESTADDRREQ;
    return md_fs_mount_contents(fs,resolver,contents,(size_t)(out-contents));
}

int md_network_resolver_prepare(struct md_filesystem *fs,const struct md_network_profile *profile) {
    if (!profile) return 0;
    if (!profile->dns_count) return profile->policy==MD_NETWORK_BRIDGE ? installed_resolver(fs) : 0;
    if (profile->dns_count>MD_NETWORK_DNS_MAX) return -EINVAL;
    char contents[MD_NETWORK_DNS_MAX*(sizeof("nameserver ")-1+INET6_ADDRSTRLEN)+1];
    size_t size=0;
    for (unsigned i=0;i<profile->dns_count;++i) {
        int n=snprintf(contents+size,sizeof(contents)-size,"nameserver %s\n",profile->dns[i]);
        if (n<0 || (size_t)n>=sizeof(contents)-size) return -E2BIG;
        size+=(size_t)n;
    }
    return md_fs_mount_contents(fs,resolver,contents,size);
}
