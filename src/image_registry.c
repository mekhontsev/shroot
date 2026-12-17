#define _GNU_SOURCE
#include "host_open.h"
#include "image_registry.h"
#include "image_oci.h"
#include "image_io.h"
#include "image_json.h"
#include <ctype.h>
#include "private_tree.h"
#include "private_stage.h"
#include "host_random.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static const char manifest_accept[]="application/vnd.oci.image.index.v1+json, "
    "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, "
    "application/vnd.docker.distribution.manifest.v2+json";
static int matches(const char *text,const char *pattern) {
    regex_t regex;
    if (regcomp(&regex,pattern,REG_EXTENDED|REG_NOSUB)) return 0;
    int yes=!regexec(&regex,text,0,NULL,0);
    regfree(&regex); return yes;
}
int md_oci_reference_parse(const char *text,struct md_oci_reference *ref) {
    memset(ref,0,sizeof(*ref));
    if (!text || !*text || strlen(text)>512 || strstr(text,"://")) return -EINVAL;
    char input[513]; strcpy(input,text);
    char *selector=strchr(input,'@');
    if (selector) {
        *selector++=0;
        if (!md_image_digest_valid(selector)) return -EINVAL;
    } else {
        char *slash=strrchr(input,'/'),*colon=strrchr(input,':');
        if (colon && (!slash || colon>slash)) { *colon=0; selector=colon+1; }
        else selector="latest";
        if (!matches(selector,"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")) return -EINVAL;
    }
    strcpy(ref->selector,selector);
    char *slash=strchr(input,'/'),*repository=input,*host="registry-1.docker.io";
    if (slash) {
        *slash=0;
        if (strchr(input,'.') || strchr(input,':') || !strcmp(input,"localhost")) {
            host=input; repository=slash+1;
        } else *slash='/';
    }
    if (!strcmp(host,"docker.io") || !strcmp(host,"index.docker.io")) host="registry-1.docker.io";
    if (strspn(host,"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-:[]")!=strlen(host)) return -EINVAL;
    char raw[600],*canonical=NULL;
    snprintf(raw,sizeof(raw),"https://%s/",host);
    int r=md_http_url(raw,&canonical);
    if (!r && strlen(canonical)>=sizeof(ref->origin)) r=-EINVAL;
    if (!r) {
        strcpy(ref->origin,canonical);
        size_t n=strlen(ref->origin);
        if (n && ref->origin[n-1]=='/') ref->origin[n-1]=0;
    }
    free(canonical);
    if (!r && !matches(repository,"^[a-z0-9]+(([._]|__|-+)[a-z0-9]+)*(/[a-z0-9]+(([._]|__|-+)[a-z0-9]+)*)*$")) r=-EINVAL;
    if (!r && snprintf(ref->repository,sizeof(ref->repository),"%s%s",
            !strcmp(host,"registry-1.docker.io") && !strchr(repository,'/') ? "library/" : "",repository)>=(int)sizeof(ref->repository)) r=-EINVAL;
    return r;
}
struct registry {
    sqlite3 *json;
    struct md_http *http;
    struct md_oci_reference reference;
    int cache;
    char *token;
};
static const char prefix[]=".download-";
struct download {
    int fd;
    struct stat identity;
    char name[sizeof(prefix)+32], hash[65];
};
int md_registry_download_name(const char *name) {
    return md_stage_name(name,prefix);
}
static int download_open(struct registry *reg,struct download *out) {
    strcpy(out->name,prefix);
    int r=md_random_id(out->name+sizeof(prefix)-1);
    if (r) return r;
    out->fd=openat(reg->cache,out->name,O_CREAT|O_EXCL|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600);
    return out->fd<0 ? -errno : 0;
}
static void download_close(struct registry *reg,struct download *download,int *take) {
    if (*download->name && md_name_retained(reg->cache,download->name,download->fd))
        unlinkat(reg->cache,download->name,0);
    if (take) *take=download->fd;
    else close(download->fd);
}
static int recover_download(int cache,const char *name,void *unused) {
    (void)unused;
    if (!md_registry_download_name(name)) return 0;
    struct stat st;
    if (fstatat(cache,name,&st,AT_SYMLINK_NOFOLLOW)) return -errno;
    if (!S_ISREG(st.st_mode)) return -EINVAL;
    return unlinkat(cache,name,0) ? -errno : 0;
}
/* RFC 6750 challenges use quoted parameters; reject duplicates and ambiguous
 * lists rather than choosing one endpoint from attacker-controlled syntax. */
static int challenge(const char *text,char **realm,char **service) {
    *realm=*service=NULL;
    if (strncasecmp(text,"Bearer",6) || (text[6]!=' ' && text[6]!='\t')) return -ENOTSUP;
    const char *p=text+6;
    unsigned seen=0;
    int r=0;
    while (!r) {
        while (*p==' ' || *p=='\t') ++p;
        const char *begin=p;
        while (isalnum((unsigned char)*p) || *p=='_' || *p=='-') ++p;
        size_t n=(size_t)(p-begin);
        unsigned field=n==5 && !strncasecmp(begin,"realm",5) ? 1
            : n==7 && !strncasecmp(begin,"service",7) ? 2
            : n==5 && !strncasecmp(begin,"scope",5) ? 4 : 0;
        if (!field || (seen&field)) { r=-EPROTO; break; }
        seen|=field;
        while (*p==' ' || *p=='\t') ++p;
        if (*p++!='=') { r=-EPROTO; break; }
        while (*p==' ' || *p=='\t') ++p;
        if (*p++!='"') { r=-EPROTO; break; }
        char *value=malloc(strlen(p)+1);
        if (!value) { r=-ENOMEM; break; }
        size_t used=0;
        while (*p && *p!='"') {
            if (*p=='\\') ++p;
            if ((unsigned char)*p<32 || *p==127) { r=-EPROTO; break; }
            value[used++]=*p++;
        }
        value[used]=0;
        if (r || *p!='"') { free(value); r=-EPROTO; break; }
        ++p;
        if (field==1) *realm=value;
        else if (field==2) *service=value;
        else free(value);
        while (*p==' ' || *p=='\t') ++p;
        if (!*p) break;
        if (*p++!=',') { r=-EPROTO; break; }
    }
    if (!r && (!*realm || !**realm)) r=-EPROTO;
    if (r) { free(*realm); free(*service); *realm=*service=NULL; }
    return r;
}
static int authorize(struct registry *reg,const char *header) {
    char *realm=NULL,*service=NULL,*url=NULL,*next=NULL,*json=NULL,*token=NULL,*access=NULL;
    int r=challenge(header,&realm,&service);
    if (!r) r=md_http_url(realm,&url);
    if (!r && service) {
        r=md_http_query(url,"service",service,&next);
        free(url); url=next; next=NULL;
    }
    char scope[540]; snprintf(scope,sizeof(scope),"repository:%s:pull",reg->reference.repository);
    if (!r) {
        r=md_http_query(url,"scope",scope,&next);
        free(url); url=next; next=NULL;
    }
    int fd=-1;
    if (!r && (fd=(int)md_host_temporary(reg->cache,".",0600))<0) r=fd;
    struct md_http_response response={0};
    if (!r) r=md_http_get(reg->http,url,"application/json",NULL,NULL,fd,MD_IMAGE_JSON_LIMIT,&response,NULL);
    if (!r) r=md_http_status_error(response.status);
    if (!r) r=md_json_read(reg->json,fd,&json);
    if (!r) { r=md_json_string(reg->json,json,"$.token",&token); if (r==-ENOENT) r=0; }
    if (!r) { r=md_json_string(reg->json,json,"$.access_token",&access); if (r==-ENOENT) r=0; }
    if (!r && token && access && strcmp(token,access)) r=-EPROTO;
    if (!token) { token=access; access=NULL; }
    if (!r && (!token || !*token || strlen(token)>65536)) r=-EPROTO;
    if (!r) for (const unsigned char *p=(unsigned char *)token; *p; ++p)
        if (*p<=32 || *p>=127) { r=-EPROTO; break; }
    if (!r) { free(reg->token); reg->token=token; token=NULL; }
    if (fd>=0) close(fd);
    free(response.challenge); free(realm); free(service); free(url); free(json); free(token); free(access);
    return r;
}
static int request(struct registry *reg,const char *kind,const char *id,struct download *download,uint64_t limit) {
    char *url=NULL;
    if (asprintf(&url,"%s/v2/%s/%s/%s",reg->reference.origin,reg->reference.repository,kind,id)<0) return -ENOMEM;
    int r=0;
    for (unsigned attempt=0; attempt<2; ++attempt) {
        struct md_http_response response={0};
        r=md_http_get(reg->http,url,manifest_accept,reg->reference.origin,reg->token,
            download->fd,limit,&response,download->hash);
        int retry=!r && !attempt && response.status==401 && response.challenge;
        if (retry) r=authorize(reg,response.challenge);
        else if (!r) {
            r=md_http_status_error(response.status);
            if (r) fprintf(stderr,"shroot: registry %s: HTTP %ld\n",kind,response.status);
        }
        free(response.challenge);
        if (r || !retry) break;
    }
    if (!r && fstat(download->fd,&download->identity)) r=-errno;
    free(url); return r;
}
/* Cached bytes have no live transfer digest. Verify every reuse. */
static int cached(struct registry *reg,const char *digest,uint64_t size,int *out) {
    int fd=openat(reg->cache,digest+7,O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
    if (fd<0) return -errno;
    char hash[65];
    struct stat st;
    int r=fstat(fd,&st) ? -errno : 0;
    if (!r && (!S_ISREG(st.st_mode) || (uint64_t)st.st_size!=size)) r=-EBADMSG;
    if (!r) r=md_image_hash(fd,size,hash);
    if (!r && strcmp(digest+7,hash)) r=-EBADMSG;
    if (r || !out) close(fd); else *out=fd;
    return r;
}
static int cache_publish(struct registry *reg,struct download *download,const char *digest) {
    if (fsync(download->fd)) return -errno;
    int r=md_name_check(reg->cache,download->name,&download->identity);
    if (r) return r;
    r=(int)md_host_rename(reg->cache,download->name,reg->cache,digest+7,RENAME_NOREPLACE);
    if (r==-EEXIST) return cached(reg,digest,(uint64_t)download->identity.st_size,NULL);
    if (r) return r;
    *download->name=0;
    return fsync(reg->cache) ? -errno : 0;
}
static int fetch(struct registry *reg,const struct md_image_descriptor *d,uint64_t limit,int *out) {
    if (out) *out=-1;
    if (d->size>limit) return -EFBIG;
    int r=cached(reg,d->digest,d->size,out);
    if (r!=-ENOENT) return r;
    printf("Downloading %s (%llu bytes)\n",d->digest,(unsigned long long)d->size);
    fflush(stdout);
    struct download download;
    r=download_open(reg,&download);
    if (r) return r;
    /* A small blob may first receive a larger authentication error document. */
    r=request(reg,"blobs",d->digest,&download,d->size>MD_IMAGE_JSON_LIMIT ? d->size : MD_IMAGE_JSON_LIMIT);
    if (!r && ((uint64_t)download.identity.st_size!=d->size || strcmp(download.hash,d->digest+7))) r=-EBADMSG;
    if (!r) r=cache_publish(reg,&download,d->digest);
    download_close(reg,&download,r ? NULL : out);
    return r;
}
static int manifest(struct registry *reg,char **out,struct md_image_descriptor *identity) {
    *out=NULL; memset(identity,0,sizeof(*identity));
    struct md_image_descriptor expected={0};
    char selector[140]; strcpy(selector,reg->reference.selector);
    int r=0;
    for (unsigned depth=0; !r; ++depth) {
        if (depth==MD_IMAGE_MAX_MANIFEST_DEPTH) { r=-ELOOP; break; }
        struct download download;
        r=download_open(reg,&download);
        if (r) break;
        r=request(reg,"manifests",selector,&download,MD_IMAGE_JSON_LIMIT);
        char digest[72],*json=NULL,*media=NULL;
        uint64_t size=r ? 0 : (uint64_t)download.identity.st_size;
        if (!r && expected.media && size!=expected.size) r=-EBADMSG;
        if (!r && !strncmp(selector,"sha256:",7) && strcmp(selector+7,download.hash)) r=-EBADMSG;
        if (!r) snprintf(digest,sizeof(digest),"sha256:%s",download.hash);
        if (!r) r=md_json_read(reg->json,download.fd,&json);
        if (!r) r=md_image_schema(reg->json,json);
        if (!r) r=md_json_string(reg->json,json,"$.mediaType",&media);
        if (!r && expected.media && strcmp(expected.media,media)) r=-EBADMSG;
        int index=0;
        if (!r) r=md_image_manifest_kind(media,&index);
        if (!r) r=cache_publish(reg,&download,digest);
        download_close(reg,&download,NULL);
        md_image_descriptor_free(&expected);
        if (!r && index) r=md_image_index_descriptor(reg->json,json,NULL,&expected);
        if (!r && index) strcpy(selector,expected.digest);
        if (!r && !index) {
            *out=json; identity->media=media; identity->size=size; strcpy(identity->digest,digest);
            break;
        }
        free(json); free(media);
    }
    md_image_descriptor_free(&expected); return r;
}
static int save_json(int directory,const char *name,const char *text) {
    int fd=openat(directory,name,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if (fd<0) return -errno;
    int r=md_image_write(fd,text,strlen(text));
    if (close(fd) && !r) r=-errno;
    return r;
}
int md_registry_pull(sqlite3 *json,const char *reference,int cache,int layout,
        const struct md_http_trust *trust,char digest[72]) {
    struct registry reg={.json=json,.cache=cache};
    int r=md_oci_reference_parse(reference,&reg.reference);
    if (!r) { printf("Resolving OCI image %s\n",reference); fflush(stdout); }
    /* The catalog mutation lock is held for the entire pull. */
    if (!r) r=md_directory_each(cache,recover_download,NULL);
    if (!r) r=md_http_open(trust,&reg.http);
    char *document=NULL,*config=NULL;
    struct md_image_descriptor identity={0},descriptor={0};
    if (!r) r=manifest(&reg,&document,&identity);
    if (!r) r=md_image_config_descriptor(json,document,&descriptor);
    int fd=-1;
    if (!r) r=fetch(&reg,&descriptor,MD_IMAGE_JSON_LIMIT,&fd);
    if (!r) r=md_json_read(json,fd,&config);
    if (!r) r=md_image_config_validate(json,config);
    if (fd>=0) close(fd);
    md_image_descriptor_free(&descriptor);
    struct md_image_layers layers={0};
    if (!r) r=md_image_layers_open(json,document,config,256,&layers);
    uint64_t total=0;
    for (size_t i=0; !r && i<layers.count; ++i) {
        r=md_image_layers_next(&layers,&descriptor,NULL);
        if (!r && descriptor.size>MD_IMAGE_MAX_BYTES-total) r=-EFBIG;
        if (!r) total+=descriptor.size;
        if (!r) r=fetch(&reg,&descriptor,MD_IMAGE_MAX_BYTES,NULL);
        md_image_descriptor_free(&descriptor);
    }
    md_image_layers_close(&layers);
    sqlite3_stmt *q=NULL;
    if (!r) r=md_json_query(json,document,
        "SELECT json_object('schemaVersion',2,'manifests',json_array(json_object("
        "'mediaType',json_extract(?1,'$.mediaType'),'digest',?2,'size',?3)))",&q);
    if (!r && (sqlite3_bind_text(q,2,identity.digest,-1,SQLITE_STATIC)!=SQLITE_OK
            || sqlite3_bind_int64(q,3,(sqlite3_int64)identity.size)!=SQLITE_OK)) r=-ENOMEM;
    if (!r && sqlite3_step(q)!=SQLITE_ROW) r=-EIO;
    if (!r) r=save_json(layout,"index.json",(const char *)sqlite3_column_text(q,0));
    if (!r) r=save_json(layout,"oci-layout","{\"imageLayoutVersion\":\"1.0.0\"}");
    if (!r) strcpy(digest,identity.digest);
    sqlite3_finalize(q); md_image_descriptor_free(&identity);
    free(document); free(config); free(reg.token); md_http_close(reg.http);
    return r;
}
