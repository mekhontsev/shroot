#include "descriptor_path.h"
#include "path_number.h"
#include <errno.h>
#include <string.h>

unsigned md_descriptor_directory(char path[64],unsigned task) {
    if (!task) {
        __builtin_memcpy(path,MD_LOCAL_FD_DIRECTORY,sizeof(MD_LOCAL_FD_DIRECTORY));
        return sizeof(MD_LOCAL_FD_DIRECTORY)-1;
    }
    unsigned at=sizeof("/proc/")-1;
    __builtin_memcpy(path,"/proc/",at);
    at+=md_decimal(path+at,task);
    __builtin_memcpy(path+at,"/fd",sizeof("/fd"));
    return at+sizeof("/fd")-1;
}

unsigned md_descriptor_path(char path[64],unsigned task,unsigned fd) {
    unsigned at=md_descriptor_directory(path,task);
    path[at++]='/';
    return at+md_decimal(path+at,fd);
}

unsigned md_descriptor_info_path(char path[64],unsigned task,unsigned fd) {
    unsigned at=md_descriptor_directory(path,task);
    __builtin_memcpy(path+at,"info/",sizeof("info/")-1);
    at+=sizeof("info/")-1;
    return at+md_decimal(path+at,fd);
}

int md_descriptor_at(char *out,size_t size,unsigned task,unsigned fd,const char *name) {
    char small[64];
    char *prefix=size<sizeof(small) ? small : out;
    size_t n=md_descriptor_path(prefix,task,fd);
    if (n>=size) return -ENAMETOOLONG;
    if (prefix!=out) memcpy(out,prefix,n+1);
    if (!*name) return 0;
    out[n++]='/';
    while (*name && n<size) out[n++]=*name++;
    if (n==size) return -ENAMETOOLONG;
    out[n]=0;
    return 0;
}
