#define _GNU_SOURCE
#include "host_open.h"
#include "install_source.h"
#include "image_library.h"
#include "image_io.h"
#include "file_write.h"
#include "image_json.h"
#include "image_import.h"
#include "image_registry.h"
#include "image_publish.h"
#include "image_backup.h"
#include "image_maintenance.h"
#include "image_prepare.h"
#include "image_launch.h"
#include "launch_registry.h"
#include "inode_store.h"
#include "storage_paths.h"
#include "storage_database.h"
#include "private_tree.h"
#include "host_random.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static int valid_name(const char *name) {
    return name && *name && strlen(name) <= 64
        && strspn(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-") == strlen(name)
        && strchr("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", *name);
}
static int uuid_valid(const char *id) {
    if (!id || strlen(id) != 36) return 0;
    for (int i=0; i<36; ++i) {
        if (i==8 || i==13 || i==18 || i==23) { if (id[i]!='-') return 0; }
        else if (!strchr("0123456789abcdef", id[i])) return 0;
    }
    return 1;
}
static int uuid(char out[37]) {
    unsigned char data[16];
    int r=md_random_bytes(data,sizeof(data));
    if (r) return r;
    data[6]=(data[6]&15)|64; data[8]=(data[8]&63)|128;
    size_t at=0;
    for (size_t i=0; i<sizeof(data); ++i) {
        if (i==4 || i==6 || i==8 || i==10) out[at++]='-';
        out[at++]="0123456789abcdef"[data[i]>>4]; out[at++]="0123456789abcdef"[data[i]&15];
    }
    out[at]=0; return 0;
}
int md_library_path(const struct md_library *lib, const char *group, const char *name, char out[PATH_MAX]) {
    int n=snprintf(out, PATH_MAX, "%s/%s%s%s", lib->path, group, name ? "/" : "", name ? name : "");
    return n<0 || n>=PATH_MAX ? -ENAMETOOLONG : 0;
}
int md_library_lock(int root) {
    int fd=openat(root, "library.lock", O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC, 0600);
    if (fd<0) return -errno;
    struct stat st;
    int r=fstat(fd,&st) ? -errno : !S_ISREG(st.st_mode) ? -EINVAL : 0;
    /* POSIX lock interoperates with existing catalog writers and relocation. */
    struct flock lock={.l_type=F_WRLCK, .l_whence=SEEK_SET};
    if (!r && fcntl(fd,F_SETLK,&lock)) r=errno==EAGAIN || errno==EACCES ? -EBUSY : -errno;
    if (r) { close(fd); return r; }
    return fd;
}
static void close_library(struct md_library *lib) {
    sqlite3_finalize(lib->read_record);
    if (lib->json) sqlite3_close(lib->json);
    if (lib->names>=0) close(lib->names);
    if (lib->lock>=0) close(lib->lock);
    if (lib->root>=0) close(lib->root);
}
static int open_library(const char *path, int create, int locked, struct md_library *lib) {
    *lib=(struct md_library){.root=-1, .names=-1, .lock=-1};
    if (create && mkdir(path,0700) && errno!=EEXIST) return -errno;
    lib->root=open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (lib->root<0) return -errno;
    int r=md_storage_directory_path(lib->root,lib->path,sizeof(lib->path));
    if (!r && locked && (lib->lock=md_library_lock(lib->root))<0) r=lib->lock;
    const char *groups[]={"names","instances","images","layers","cache","work"};
    for (size_t i=0; !r && i<sizeof(groups)/sizeof(*groups); ++i) {
        if (create && mkdirat(lib->root,groups[i],0700) && errno!=EEXIST) { r=-errno; break; }
        int fd=openat(lib->root,groups[i],O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        if (fd<0) r=-errno;
        else if (!i) lib->names=fd;
        else close(fd);
    }
    if (!r && create && fsync(lib->root)) r=-errno;
    if (!r && sqlite3_open(":memory:",&lib->json)!=SQLITE_OK) r=-ENOMEM;
    return r;
}

static int md_library_read(struct md_library *lib, const char *name, struct md_environment *out) {
    memset(out,0,sizeof(*out));
    if (!valid_name(name)) return -EINVAL;
    char file[70]; snprintf(file,sizeof(file),"%s.json",name);
    char *text=NULL;
    int r=md_json_read_at(lib->json,lib->names,file,&text);
    if (r) return r;
    /* Check JSON types before extracting. SQLite represents true as 1 and
     * an extracted object as TEXT; neither is a valid catalog scalar. */
    if (!lib->read_record) r=md_database_result(sqlite3_prepare_v2(lib->json,
        "SELECT json_extract(?1,'$.format'),json_extract(?1,'$.name'),json_extract(?1,'$.id'),"
        "json_extract(?1,'$.image'),json_extract(?1,'$.source'),json_extract(?1,'$.store'),"
        "json_type(?1,'$.name')='text' AND json_type(?1,'$.id')='text' "
        "AND json_type(?1,'$.image')='text' AND json_type(?1,'$.source')='text' "
        "AND (json_extract(?1,'$.format')=1 OR json_type(?1,'$.store')='text') "
        "WHERE json_type(?1,'$.format')='integer'",-1,&lib->read_record,NULL));
    sqlite3_stmt *q=lib->read_record;
    if (!r) r=md_database_result(sqlite3_bind_text(q,1,text,-1,SQLITE_STATIC));
    if (!r) {
        int step=md_database_step(q);
        if (step!=SQLITE_ROW) r=step<0 ? step : -EINVAL;
    }
    if (!r) {
        sqlite3_int64 version=sqlite3_column_int64(q,0);
        const char *record=(const char *)sqlite3_column_text(q,1);
        const char *id=(const char *)sqlite3_column_text(q,2);
        const char *image=(const char *)sqlite3_column_text(q,3);
        const char *key=version==1 ? id : (const char *)sqlite3_column_text(q,5);
        if (version!=1 && version!=2) r=-EPROTONOSUPPORT;
        else if (!sqlite3_column_int(q,6) || !record || strcmp(record,name) || !uuid_valid(id)
                || !uuid_valid(key) || !image || strlen(image)>=sizeof(out->image)
                || (*image && (!strchr("abcdefghijklmnopqrstuvwxyz0123456789",*image)
                    || strspn(image,"abcdefghijklmnopqrstuvwxyz0123456789-")!=strlen(image)))) r=-EINVAL;
        else {
            strcpy(out->name,name); strcpy(out->id,id); strcpy(out->key,key); strcpy(out->image,image);
            r=md_json_copy_text(q,4,&out->source);
        }
    }
    if (q) { sqlite3_reset(q); sqlite3_clear_bindings(q); }
    free(text); return r;
}
struct record_visit { struct md_library *lib; int (*visit)(struct md_library *,const struct md_environment *,void *); void *data; };
static int visit_record(int directory, const char *name, void *opaque) {
    (void)directory;
    struct record_visit *visit=opaque;
    if (!strncmp(name,".publish-",9)) return 0;
    size_t n=strlen(name);
    if (n<=5 || n>69 || strcmp(name+n-5,".json")) return -EINVAL;
    char key[65]; memcpy(key,name,n-5); key[n-5]=0;
    struct md_environment item;
    int r=md_library_read(visit->lib,key,&item);
    if (!r) r=visit->visit(visit->lib,&item,visit->data);
    free(item.source); return r;
}
int md_library_records(struct md_library *lib, int (*visit)(struct md_library *,const struct md_environment *,void *), void *data) {
    struct record_visit state={lib,visit,data};
    return md_directory_each(lib->names,visit_record,&state);
}
static int bind_record(sqlite3_stmt *q,const struct md_environment *item,const char *store) {
    const char *values[]={item->name,item->id,store,item->image,item->source};
    for (int i=0;i<5;++i) {
        int r=md_database_result(sqlite3_bind_text(q,i+1,values[i],-1,SQLITE_STATIC));
        if (r) return r;
    }
    return 0;
}
static int record_json(struct md_library *lib,const struct md_environment *item,int stored,char **out) {
    *out=NULL;
    char path[PATH_MAX];
    int r=stored ? 0 : md_library_path(lib,"instances",item->key,path);
    sqlite3_stmt *q=NULL;
    const char *sql=stored ? "SELECT json_object('format',2,'name',?1,'id',?2,'store',?3,'image',?4,'source',?5)"
        : "SELECT json_object('name',?1,'id',?2,'store',?3,'image',?4,'source',?5)";
    if (!r) r=md_database_result(sqlite3_prepare_v2(lib->json,sql,-1,&q,NULL));
    if (!r) r=bind_record(q,item,stored ? item->key : path);
    if (!r && sqlite3_step(q)!=SQLITE_ROW) r=-EIO;
    if (!r) r=md_json_copy_text(q,0,out);
    sqlite3_finalize(q); return r;
}
static int output_record(struct md_library *lib, const struct md_environment *item) {
    char *json=NULL;
    int r=record_json(lib,item,0,&json);
    if (!r && puts(json)==EOF) r=-EIO;
    free(json); return r;
}
struct listing { sqlite3_stmt *insert; int launches; };
static int collect_record(struct md_library *lib,const struct md_environment *item,void *opaque) {
    const struct listing *listing=opaque;
    sqlite3_stmt *q=listing->insert;
    char path[PATH_MAX];
    int r=md_library_path(lib,"instances",item->key,path);
    if (!r) r=bind_record(q,item,path);
    if (!r && listing->launches) {
        int count=md_launch_count(path);
        /* Failed observations leave the parameter NULL; the environment is still usable. */
        if (count>=0) r=md_database_result(sqlite3_bind_int(q,6,count));
    }
    if (!r) r=md_database_result(sqlite3_step(q));
    sqlite3_reset(q); sqlite3_clear_bindings(q);
    return r;
}
static int list(struct md_library *lib,int launches) {
    int r=md_database_result(sqlite3_exec(lib->json,
        "CREATE TABLE records(name TEXT PRIMARY KEY,id,store,image,source,active) WITHOUT ROWID",NULL,NULL,NULL));
    sqlite3_stmt *q=NULL;
    if (!r) r=md_database_result(sqlite3_prepare_v2(lib->json,
        "INSERT INTO records VALUES(?1,?2,?3,?4,?5,?6)",-1,&q,NULL));
    struct listing listing={q,launches};
    if (!r) r=md_library_records(lib,collect_record,&listing);
    sqlite3_finalize(q); q=NULL;
    const char *sql=launches ?
        "SELECT json_group_array(json_object('name',name,'id',id,'store',store,'image',image,'source',source,"
        "'activeLaunches',active)) FROM (SELECT * FROM records ORDER BY name)" :
        "SELECT json_group_array(json_object('name',name,'id',id,'store',store,'image',image,'source',source)) "
        "FROM (SELECT * FROM records ORDER BY name)";
    if (!r) r=md_database_result(sqlite3_prepare_v2(lib->json,sql,-1,&q,NULL));
    if (!r && sqlite3_step(q)!=SQLITE_ROW) r=-EIO;
    if (!r) {
        const char *text=(const char *)sqlite3_column_text(q,0);
        if (!text) r=-ENOMEM;
        else if (puts(text)==EOF) r=-EIO;
    }
    sqlite3_finalize(q); return r;
}
static int require_new(struct md_library *lib,const char *name) {
    if (!valid_name(name)) return -EINVAL;
    char file[70]; snprintf(file,sizeof(file),"%s.json",name);
    struct stat st;
    return !fstatat(lib->names,file,&st,AT_SYMLINK_NOFOLLOW) ? -EEXIST : errno==ENOENT ? 0 : -errno;
}
static int publish(struct md_library *lib,const struct md_environment *item) {
    char id[37]={0},stage[50],name[70],*json=NULL;
    int r=uuid(id);
    snprintf(stage,sizeof(stage),".publish-%s",id);
    snprintf(name,sizeof(name),"%s.json",item->name);
    if (!r) r=record_json(lib,item,1,&json);
    int fd=-1;
    if (!r && (fd=openat(lib->names,stage,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600))<0) r=-errno;
    if (fd>=0) {
        struct stat identity;
        if (fstat(fd,&identity)) r=md_image_finish_file(fd,-errno);
        else {
            r=md_image_finish_file(fd,md_file_write_all(fd,json,strlen(json)));
            r=md_publish_closed_file(lib->names,stage,&identity,lib->names,name,r);
        }
    }
    /* After rename, a sync failure is an uncertain outcome, never rollback. */
    if (!r && fsync(lib->names)) r=-errno;
    free(json); return r;
}
static int prepare_base(const char *path) {
    struct md_inode_store *store=NULL;
    int r=md_inode_store_open(path,0,&store);
    if (!r && !md_inode_store_readonly(store)) r=-EINVAL;
    md_inode_store_close(store); return r;
}
static int rootfs_snapshot(struct md_library *lib,const struct shroot_install_options *options,
        const struct md_http_trust *trust,int *snapshot,char digest[65]) {
    int work=openat(lib->root,"work",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (work<0) return -errno;
    int r=0;
    if (md_rootfs_https(options)) {
        *snapshot=(int)md_host_temporary(work,".",0600);
        if (*snapshot<0) r=*snapshot;
        else {
            fprintf(stderr,"shroot: downloading rootfs (SHA-256 %s)\n",options->sha256);
            r=md_http_download(trust,options->source,*snapshot,MD_IMAGE_MAX_BYTES,digest);
        }
    } else {
        int fd=open(options->source,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
        if (fd<0) r=-errno;
        else { r=md_image_snapshot(fd,work,MD_IMAGE_MAX_BYTES,snapshot,digest); close(fd); }
    }
    close(work);
    if (!r && options->sha256 && strcasecmp(options->sha256,digest)) {
        fprintf(stderr,"shroot: rootfs SHA-256 mismatch (expected %s, received %s)\n",options->sha256,digest);
        r=-EBADMSG;
    }
    return r;
}
static int install(struct md_library *lib,const struct shroot_install_options *options,int restore) {
    const char *source=options->source,*name=options->name;
    struct md_http_trust trust={.file=options->ca_file,.directory=options->ca_directory};
    int r=require_new(lib,name);
    struct md_environment item={0};
    if (!r) { strcpy(item.name,name); item.source=(char *)source; r=uuid(item.id); }
    if (!r) r=uuid(item.key);
    char store[PATH_MAX],base[PATH_MAX],layers[PATH_MAX],input[PATH_MAX];
    if (!r) r=md_library_path(lib,"instances",item.key,store);
    int snapshot=-1,cache=-1,layout=-1;
    char source_digest[72];
    char cache_path[PATH_MAX];
    struct md_image_publish staging={.stage=-1,.parent=-1};
    if (!r && restore) r=md_image_archive_import(source,store,MD_ARCHIVE_BACKUP);
    else if (!r && md_rootfs_archive(options->kind)) {
        char digest[65];
        r=rootfs_snapshot(lib,options,&trust,&snapshot,digest);
        if (!r) {
            snprintf(item.image,sizeof(item.image),"import-v%d-%s-%s",MD_IMAGE_IMPORT_VERSION,md_source_name(options->kind),digest);
            if (md_rootfs_https(options)) {
                /* Signed URLs may contain credentials. Only the digest belongs in the catalog. */
                snprintf(source_digest,sizeof(source_digest),"sha256:%s",digest);
                item.source=source_digest;
            }
        }
    } else if (!r && options->kind==SHROOT_SOURCE_OCI) {
        char id[37]; r=uuid(id);
        if (!r) snprintf(item.image,sizeof(item.image),"import-v%d-local-%s",MD_IMAGE_IMPORT_VERSION,id);
        struct stat st;
        if (!r && lstat(source,&st)) r=-errno;
        if (!r && !S_ISDIR(st.st_mode) && !S_ISREG(st.st_mode)) r=-EINVAL;
        if (!r && !realpath(source,input)) r=-errno;
    } else if (!r && options->kind==SHROOT_SOURCE_REGISTRY) {
        r=md_library_path(lib,"work","registry",input);
        if (!r) r=md_image_publish_begin(input,&staging);
        if (!r && mkdirat(staging.stage,"store",0700)) r=-errno;
        if (!r && (layout=openat(staging.stage,"store",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC))<0) r=-errno;
        if (!r && (cache=openat(lib->root,"cache",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC))<0) r=-errno;
        char digest[72];
        if (!r) r=md_registry_pull(lib->json,source,cache,layout,&trust,digest);
        if (!r) {
            strcpy(input,staging.path);
            snprintf(item.image,sizeof(item.image),"import-v%d-oci-%s",MD_IMAGE_IMPORT_VERSION,digest+7);
            r=md_library_path(lib,"cache",NULL,cache_path);
        }
    }
    if (!r && !restore) {
        r=md_library_path(lib,"images",item.image,base);
        struct stat st;
        if (!r && !lstat(base,&st)) r=S_ISDIR(st.st_mode) ? prepare_base(base) : -EINVAL;
        else if (!r && errno!=ENOENT) r=-errno;
        else if (!r && md_rootfs_archive(options->kind)) r=md_image_archive_snapshot(snapshot,base,
            options->kind==SHROOT_SOURCE_PROOT_DISTRO ? MD_ARCHIVE_PROOT_DISTRO : MD_ARCHIVE_ROOTFS);
        else if (!r) {
            r=md_library_path(lib,"layers",NULL,layers);
            if (!r) r=md_image_import(input,base,NULL,1,layers,cache>=0 ? cache_path : NULL);
        }
        if (!r) r=md_image_create(base,store);
    }
    if (snapshot>=0) close(snapshot);
    if (cache>=0) close(cache);
    if (layout>=0) close(layout);
    md_image_publish_close(&staging);
    if (!r && options->resolver) r=md_image_resolver(store,options->resolver,options->replace_resolver);
    if (!r) r=publish(lib,&item);
    if (!r && !restore && options->kind==SHROOT_SOURCE_PROOT_DISTRO)
        fprintf(stderr,"shroot: PRoot-Distro backups discard original owners. Check home and service data ownership before use.\n");
    if (!r) r=output_record(lib,&item);
    /* Failed unpublished instances are collected by the dependency-aware prune. */
    return r;
}
static int remove_environment(struct md_library *lib,const struct md_environment *item) {
    int r=md_library_check_remove(lib,item);
    char store[PATH_MAX];
    if (!r) r=md_library_path(lib,"instances",item->key,store);
    if (!r) { r=md_image_remove(store,0); if (r==-ENOENT) r=0; }
    char file[70]; snprintf(file,sizeof(file),"%s.json",item->name);
    if (!r && unlinkat(lib->names,file,0)) r=-errno;
    if (!r && fsync(lib->names)) r=-errno;
    return r;
}
int md_library_command(mode_t caller_mask, int argc, char **argv) {
    if (argc<2 || !*argv[0]) return -EINVAL;
    const char *operation=argv[1];
    int install_command=!strcmp(operation,"install"),restore=!strcmp(operation,"restore");
    int r=0;
    struct shroot_install_options options={0};
    if (install_command) {
        if (argc<5) return -EINVAL;
        if (!md_source_parse(argv[2],&options.kind)) return -EINVAL;
        options.source=argv[3]; options.name=argv[4];
        for (int i=5; i<argc; i+=2) {
            int replace=!strcmp(argv[i],"--replace-resolver");
            const char **field=replace || !strcmp(argv[i],"--resolver") ? &options.resolver
                : !strcmp(argv[i],"--sha256") ? &options.sha256
                : !strcmp(argv[i],"--ca-file") ? &options.ca_file
                : !strcmp(argv[i],"--ca-directory") ? &options.ca_directory : NULL;
            if (!field || *field || i+1>=argc) return -EINVAL;
            *field=argv[i+1];
            if (replace) options.replace_resolver=1;
        }
        if (md_install_options_error(&options)) return -EINVAL;
    }
    if (restore) {
        if (argc!=4) return -EINVAL;
        options.source=argv[2]; options.name=argv[3];
    }
    int init=!strcmp(operation,"init"),prune=!strcmp(operation,"prune"),remove=!strcmp(operation,"remove");
    if (init && argc!=2) return -EINVAL;
    struct md_library lib;
    int path_only=!strcmp(operation,"path"), resolve=path_only || !strcmp(operation,"resolve");
    /* Serialize catalog writers, not users of an already published record.
     * Selection reads one atomic record; the store lease arbitrates admission.
     * A removed store can disappear, but its UUID is never reassigned. */
    int create=init || install_command || restore;
    r=open_library(argv[0],create,create || remove || prune,&lib);
    if (r) fprintf(stderr,"shroot: library %s: %s\n",argv[0],strerror(-r));
    if (!r && init) { }
    else if (!r && (install_command || restore)) r=install(&lib,&options,restore);
    else if (!r && !strcmp(operation,"list")) {
        if (argc==2 || (argc==3 && !strcmp(argv[2],"--launches"))) r=list(&lib,argc==3);
        else r=-EINVAL;
    }
    else if (!r && argc==2 && prune) r=md_library_prune(&lib);
    else if (!r && argc>=3) {
        struct md_environment item;
        r=md_library_read(&lib,argv[2],&item);
        char store[PATH_MAX];
        if (!r) r=md_library_path(&lib,"instances",item.key,store);
        if (!r && argc==3 && resolve) {
            int fd=open(store,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
            if (fd<0) r=-errno;
            else { close(fd); r=path_only ? (puts(store)<0 ? -EIO : 0) : output_record(&lib,&item); }
        }
        else if (!r && argc==3 && remove) r=remove_environment(&lib,&item);
        else if (!r && argc==4 && !strcmp(operation,"backup")) r=md_image_backup(store,argv[3]);
        else if (!r && (argc==4 || (argc==5 && !strcmp(argv[4],"--replace"))) && !strcmp(operation,"resolver"))
            r=md_image_resolver(store,argv[3],argc==5);
        else if (!r && (!strcmp(operation,"run") || !strcmp(operation,"exec") || !strcmp(operation,"login"))) {
            argv[2]=store;
            enum md_image_command kind = !strcmp(operation,"run") ? MD_IMAGE_RUN :
                !strcmp(operation,"exec") ? MD_IMAGE_EXEC : MD_IMAGE_LOGIN;
            r=md_image_launch(kind, caller_mask, argc-2, argv+2);
        } else if (!r) r=-EINVAL;
        free(item.source);
    } else if (!r) r=-EINVAL;
    close_library(&lib); return r;
}
