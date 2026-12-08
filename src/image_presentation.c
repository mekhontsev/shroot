#define _GNU_SOURCE
#include "image_presentation.h"
#include "image_io.h"
#include "inode_internal.h"
#include "directory_record.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum icon_format { ICON_PNG, ICON_SVG, ICON_SVGZ };

/* Application PNGs keep their historical bound; scalable artwork may use the caller's buffer. */
#define APPLICATION_PNG_LIMIT 16384
#define ICON_THEME_LIMIT 64
#define THEME_ENTRY_LIMIT 128

static int icon_valid(const unsigned char *data,size_t size,enum icon_format format) {
    if (format==ICON_PNG) return size>=8 && !memcmp(data,"\211PNG\r\n\032\n",8);
    if (format==ICON_SVGZ) return size>=2 && data[0]==0x1f && data[1]==0x8b;
    return memmem(data,size<4096 ? size : 4096,"<svg",4)!=NULL;
}

static int read_icon(struct md_inode_store *s,const char *path,void *data,size_t limit,enum icon_format format) {
    struct stat st;
    if (md_inode_stat(s,-1,path,0,&st) || !S_ISREG(st.st_mode) || st.st_size<8 || (uint64_t)st.st_size>limit) return 0;
    int fd=md_inode_open(s,-1,path,O_RDONLY|O_CLOEXEC|O_NONBLOCK,0);
    if (fd<0) return 0;
    int size=0;
    if (!fstat(fd,&st) && S_ISREG(st.st_mode) && st.st_size>=8 && (uint64_t)st.st_size<=limit
            && pread(fd,data,st.st_size,0)==st.st_size && icon_valid(data,st.st_size,format)) size=(int)st.st_size;
    close(fd); return size;
}

static int has_suffix(const char *name,const char *suffix) {
    size_t n=strlen(name),m=strlen(suffix);
    return n>=m && !strcmp(name+n-m,suffix);
}

static int compare_names(const void *a,const void *b) { return strcmp(a,b); }

/* Names in one guest directory without dot entries, or -1 when it cannot be opened.
 * *complete is cleared when some names were unreadable or did not fit. */
static int directory_names(struct md_inode_store *s,const char *path,char (*names)[NAME_MAX+1],
        unsigned capacity,int *complete) {
    *complete=1;
    int fd=md_inode_open(s,-1,path,O_RDONLY|O_DIRECTORY|O_CLOEXEC,0);
    if (fd<0) return -1;
    char buffer[8192]; unsigned count=0; int done=0;
    while (!done) {
        ssize_t got=md_inode_getdents(s,fd,buffer,sizeof(buffer));
        if (got<=0) { if (got<0) *complete=0; break; }
        for (size_t at=0;at<(size_t)got;) {
            struct md_directory_entry *e=(void *)(buffer+at);
            if (!e->size || e->size>(size_t)got-at) { *complete=0; done=1; break; }
            at+=e->size;
            if (e->name[0]=='.' || strlen(e->name)>NAME_MAX) continue;
            if (count<capacity) strcpy(names[count++],e->name);
            else *complete=0;
        }
    }
    close(fd); return (int)count;
}

/* Installed icon themes below one data root, in name order for a deterministic choice.
 * hicolor is searched separately; locolor and the default alias add no artwork. */
static unsigned icon_themes(struct md_inode_store *s,const char *root,char (*names)[NAME_MAX+1],unsigned capacity) {
    char path[PATH_MAX];
    int complete=0,n=snprintf(path,sizeof(path),"%s/icons",root);
    if (n<=0 || n>=(int)sizeof(path)) return 0;
    int total=directory_names(s,path,names,capacity,&complete);
    unsigned count=0;
    for (int i=0;i<total;++i)
        if (strcmp(names[i],"hicolor") && strcmp(names[i],"locolor") && strcmp(names[i],"default"))
            memmove(names[count++],names[i],sizeof(*names));
    qsort(names,count,sizeof(*names),compare_names);
    return count;
}

/* Theme directories in search order: application artwork at common sizes, then the other
 * contexts applications name, such as categories and preferences. Themes use either the
 * SIZExSIZE/CONTEXT layout or Breeze's CONTEXT/SIZE layout. */
static int theme_directory(unsigned index,char *out,size_t size) {
    static const char *const apps[]={"48x48/apps","64x64/apps","96x96/apps","128x128/apps","apps/48","apps/64",
        "apps/96","apps/128","scalable/apps","256x256/apps","32x32/apps","apps/32"};
    static const char *const contexts[]={"categories","preferences","devices","places","mimetypes","status",
        "applets","actions"};
    static const struct { const char *before,*after; } layouts[]={{"","/48"},{"","/64"},{"","/32"},
        {"48x48/",""},{"64x64/",""},{"scalable/",""},{"32x32/",""}};
    const unsigned app_count=sizeof(apps)/sizeof(*apps),layout_count=sizeof(layouts)/sizeof(*layouts);
    if (index<app_count) return snprintf(out,size,"%s",apps[index]);
    index-=app_count;
    if (index>=layout_count*(sizeof(contexts)/sizeof(*contexts))) return -1;
    return snprintf(out,size,"%s%s%s",layouts[index%layout_count].before,contexts[index/layout_count],
            layouts[index%layout_count].after);
}

static int has_entry(char (*names)[NAME_MAX+1],unsigned count,const char *directory) {
    size_t length=strcspn(directory,"/");
    for (unsigned i=0;i<count;++i) if (strlen(names[i])==length && !memcmp(names[i],directory,length)) return 1;
    return 0;
}

/* Many desktop applications ship scalable artwork only, or name an icon that an installed
 * theme such as Breeze or Adwaita supplies. A theme's first-level directories bound the
 * candidates probed in it. */
static int themed_icon(struct md_inode_store *s,const char **roots,unsigned count,const char *name,
        void *data,size_t limit) {
    static const struct { const char *ext; enum icon_format format; } kinds[]={
        {".png",ICON_PNG},{".svg",ICON_SVG},{".svgz",ICON_SVGZ}};
    const size_t png=limit<APPLICATION_PNG_LIMIT ? limit : APPLICATION_PNG_LIMIT;
    char path[PATH_MAX],directory[64];
    for (unsigned root=0;root<count;++root) for (unsigned k=1;k<3;++k) {
        int n=snprintf(path,sizeof(path),"%s/icons/hicolor/scalable/apps/%s%s",roots[root],name,kinds[k].ext);
        int size=n>0 && n<(int)sizeof(path) ? read_icon(s,path,data,limit,kinds[k].format) : 0;
        if (size) return size;
    }
    char (*themes)[NAME_MAX+1]=malloc((ICON_THEME_LIMIT+THEME_ENTRY_LIMIT)*sizeof(*themes));
    if (!themes) return 0;
    char (*entries)[NAME_MAX+1]=themes+ICON_THEME_LIMIT;
    int size=0;
    for (unsigned root=0;root<count && !size;++root) {
        unsigned total=icon_themes(s,roots[root],themes,ICON_THEME_LIMIT);
        for (unsigned t=0;t<total && !size;++t) {
            int complete=0,n=snprintf(path,sizeof(path),"%s/icons/%s",roots[root],themes[t]);
            int listed=n>0 && n<(int)sizeof(path) ? directory_names(s,path,entries,THEME_ENTRY_LIMIT,&complete) : -1;
            if (listed<0) continue;
            for (unsigned d=0;!size && theme_directory(d,directory,sizeof(directory))>0;++d) {
                if (complete && !has_entry(entries,(unsigned)listed,directory)) continue;
                for (unsigned k=0;k<sizeof(kinds)/sizeof(*kinds) && !size;++k) {
                    n=snprintf(path,sizeof(path),"%s/icons/%s/%s/%s%s",roots[root],themes[t],directory,name,kinds[k].ext);
                    if (n>0 && n<(int)sizeof(path))
                        size=read_icon(s,path,data,kinds[k].format==ICON_PNG ? png : limit,kinds[k].format);
                }
            }
        }
    }
    free(themes); return size;
}

static int read_text(struct md_inode_store *s,const char *path,size_t limit,char **out) {
    struct stat st;
    int r=md_inode_stat(s,-1,path,0,&st);
    if (r) return r;
    if (!S_ISREG(st.st_mode) || st.st_size<0 || (uint64_t)st.st_size>limit) return -EFBIG;
    int fd=md_inode_open(s,-1,path,O_RDONLY|O_CLOEXEC|O_NONBLOCK,0);
    if (fd<0) return fd;
    r=md_image_read(fd,limit,out); close(fd); return r;
}

/* Installed icon themes may declare nonstandard directory names and scaled
 * assets. Read the first hicolor index, but search its entries across roots. */
static int indexed_icon(struct md_inode_store *s,const char **roots,unsigned count,const char *name,
        const char *ext,void *data,size_t limit) {
    char path[PATH_MAX],*index=NULL;
    for (unsigned i=0;i<count && !index;++i) {
        int n=snprintf(path,sizeof(path),"%s/icons/hicolor/index.theme",roots[i]);
        if (n>0 && n<(int)sizeof(path)) read_text(s,path,128*1024,&index);
    }
    char *cursor=index,*line; int section=0,size=0; unsigned remaining=1024;
    while (cursor && remaining && !size && (line=strsep(&cursor,"\n"))) {
        line[strcspn(line,"\r")]=0;
        if (*line=='[') section=!strcmp(line,"[Icon Theme]");
        if (!section) continue;
        char *dirs=NULL;
        if (!strncmp(line,"Directories=",12)) dirs=line+12;
        if (!strncmp(line,"ScaledDirectories=",18)) dirs=line+18;
        char *dir;
        while (dirs && remaining && !size && (dir=strsep(&dirs,","))) {
            --remaining;
            if (!*dir || *dir=='/' || strstr(dir,"..") || strlen(dir)>255) continue;
            for (unsigned i=0;i<count && !size;++i) {
                int n=snprintf(path,sizeof(path),"%s/icons/hicolor/%s/%s%s",roots[i],dir,name,ext);
                if (n>0 && n<(int)sizeof(path)) size=read_icon(s,path,data,limit,ICON_PNG);
            }
        }
    }
    free(index); return size;
}

int md_image_find_icon(struct md_inode_store *s,const char **roots,unsigned count,const char *name,int branding,
        void *data,size_t limit) {
    if (!name || !*name) return 0;
    // Branding logos keep the caller's PNG bound; application PNGs keep theirs.
    const size_t png=branding || limit<APPLICATION_PNG_LIMIT ? limit : APPLICATION_PNG_LIMIT;
    if (*name=='/' && !branding) return read_icon(s,name,data,has_suffix(name,".svg") || has_suffix(name,".svgz")
            ? limit : png,has_suffix(name,".svg") ? ICON_SVG : has_suffix(name,".svgz") ? ICON_SVGZ : ICON_PNG);
    if (strchr(name,'/')) return 0;
    const char *ext=has_suffix(name,".png") ? "" : ".png";
    const int sizes[]={96,64,48,128,32,256,24,16};
    const int launcher[]={192,256,128,96,64,48,32,24,16};
    const char *contexts[]={"apps","places","categories","emblems"};
    char path[PATH_MAX];
    for (unsigned root=0;root<count;++root) {
        int n=snprintf(path,sizeof(path),"%s/icons/hicolor",roots[root]);
        struct stat st;
        if (n>0 && n<(int)sizeof(path) && !md_inode_stat(s,-1,path,0,&st) && S_ISDIR(st.st_mode))
            for (unsigned i=0;i<(branding ? sizeof(launcher)/sizeof(*launcher) : sizeof(sizes)/sizeof(*sizes));++i)
                for (unsigned j=0;j<(branding ? sizeof(contexts)/sizeof(*contexts) : 1);++j) {
                    int pixels=branding ? launcher[i] : sizes[i];
                    n=snprintf(path,sizeof(path),"%s/icons/hicolor/%dx%d/%s/%s%s",roots[root],pixels,pixels,contexts[j],name,ext);
                    int bytes=n>0 && n<(int)sizeof(path) ? read_icon(s,path,data,png,ICON_PNG) : 0;
                    if (bytes) return bytes;
                }
        if (!branding) {
            n=snprintf(path,sizeof(path),"%s/pixmaps/%s%s",roots[root],name,ext);
            int size=n>0 && n<(int)sizeof(path) ? read_icon(s,path,data,png,ICON_PNG) : 0;
            if (size) return size;
        }
    }
    // An explicit PNG name has no scalable or themed alternative.
    if (!branding) return *ext ? themed_icon(s,roots,count,name,data,limit) : 0;
    int size=indexed_icon(s,roots,count,name,ext,data,limit);
    if (size) return size;
    const char *fallback[]={"icons","pixmaps"};
    for (unsigned i=0;i<count;++i) for (unsigned j=0;j<2;++j) {
        int n=snprintf(path,sizeof(path),"%s/%s/%s%s",roots[i],fallback[j],name,ext);
        int bytes=n>0 && n<(int)sizeof(path) ? read_icon(s,path,data,limit,ICON_PNG) : 0;
        if (bytes) return bytes;
    }
    return 0;
}

static char *release_value(char *v) {
    v+=strspn(v," \t"); size_t n=strlen(v);
    while (n && strchr(" \t\r",v[n-1])) v[--n]=0;
    char quote=*v=='\'' || *v=='"' ? *v++ : 0;
    char *start=v,*out=v;
    for (;*v;++v) {
        if (quote && *v==quote) { if (v[1]) return NULL; *out=0; return start; }
        if (*v=='\\' && quote!='\'' && v[1] && (!quote || strchr("\\\"`$",v[1]))) ++v;
        if ((unsigned char)*v<32) return NULL;
        *out++=*v;
    }
    *out=0; return quote ? NULL : start;
}

int md_image_os_info(const char *path) {
    struct md_inode_store *s=NULL;
    int r=md_inode_store_open_inspect(path,&s);
    if (r) return r;
    char *text=NULL,*pretty="",*version="",*logo="";
    const char *files[]={"/etc/os-release","/usr/lib/os-release"};
    for (unsigned i=0;i<2;++i) {
        if (read_text(s,files[i],16384,&text)!=-ENOENT) break;
    }
    char *cursor=text,*line;
    while (cursor && (line=strsep(&cursor,"\n"))) {
        char *eq=strchr(line,'='); if (!eq) continue;
        *eq++=0;
        char **field=!strcmp(line,"PRETTY_NAME") ? &pretty : !strcmp(line,"VERSION_ID") ? &version
            : !strcmp(line,"LOGO") ? &logo : NULL;
        if (!field) continue;
        char *v=release_value(eq);
        if (v && strlen(v)<=255) *field=v;
    }
    const char *roots[]={"/usr/local/share","/usr/share"};
    unsigned char *data=*logo ? malloc(128*1024) : NULL;
    int bytes=data ? md_image_find_icon(s,roots,2,logo,1,data,128*1024) : 0;
    sqlite3_stmt *q=NULL;
    r=mdi_prepare(s,"SELECT json_object('prettyName',?1,'versionId',?2,'png',lower(hex(?3)))",&q);
    if (!r) {
        sqlite3_bind_text(q,1,pretty,-1,SQLITE_STATIC); sqlite3_bind_text(q,2,version,-1,SQLITE_STATIC);
        sqlite3_bind_blob(q,3,data,bytes,SQLITE_STATIC);
        r=sqlite3_step(q)==SQLITE_ROW && puts((const char *)sqlite3_column_text(q,0))!=EOF ? 0 : -EIO;
    }
    sqlite3_finalize(q); free(data); free(text); md_inode_store_close(s); return r;
}
