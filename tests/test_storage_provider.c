#define _GNU_SOURCE
#include "storage_database.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

void test_storage_database(void);
static int (*unix_open)(const char *,int,int);
static int (*unix_stat)(const char *,struct stat *);
static int (*unix_unlink)(const char *);
static unsigned absolute_opens,absolute_stats,absolute_unlinks,temporary_opens;
static int absolute_db_path(const char *path) {
    static const char prefix[]="/proc/thread-self/fd/";
    return path && !strncmp(path,prefix,sizeof(prefix)-1);
}
static int count_open(const char *path,int flags,int mode) {
    if (absolute_db_path(path)) ++absolute_opens;
    if ((flags&(O_CREAT|O_EXCL))==(O_CREAT|O_EXCL)) ++temporary_opens;
    return unix_open(path,flags,mode);
}
static int count_stat(const char *path,struct stat *st) {
    if (absolute_db_path(path)) ++absolute_stats;
    return unix_stat(path,st);
}
static int count_unlink(const char *path) {
    if (absolute_db_path(path)) ++absolute_unlinks;
    return unix_unlink(path);
}
static void statement_rollback(sqlite3 *db) {
    /* One row per 4 KiB page. A late constraint error must undo only the
     * failing statement, whether the statement journal spills or not. */
    assert(sqlite3_exec(db,"CREATE TABLE pages(v INTEGER CHECK(v>=0),body BLOB);"
        "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<64) "
        "INSERT INTO pages SELECT 1,zeroblob(3000) FROM n",NULL,NULL,NULL)==SQLITE_OK);
    for (unsigned large=0;large<2;++large) {
        assert(sqlite3_exec(db,"BEGIN; UPDATE pages SET v=0",NULL,NULL,NULL)==SQLITE_OK);
        unsigned before=temporary_opens;
        const char *sql=large ? "UPDATE pages SET v=CASE WHEN rowid=64 THEN -1 ELSE 1 END"
            : "UPDATE pages SET v=CASE WHEN rowid=21 THEN -1 ELSE 1 END";
        assert((sqlite3_exec(db,sql,NULL,NULL,NULL)&255)==SQLITE_CONSTRAINT);
        unsigned opens=temporary_opens-before;
        assert(!sqlite3_get_autocommit(db));
        sqlite3_stmt *q=NULL;
        assert(sqlite3_prepare_v2(db,"SELECT count(*) FROM pages WHERE v=0",-1,&q,NULL)==SQLITE_OK);
        assert(sqlite3_step(q)==SQLITE_ROW && sqlite3_column_int(q,0)==64);
        assert(sqlite3_finalize(q)==SQLITE_OK);
        assert(sqlite3_exec(db,"ROLLBACK",NULL,NULL,NULL)==SQLITE_OK);
        fprintf(stderr,"statement rollback (%s): %u temporary opens\n",large ? "large" : "ordinary",opens);
#ifdef MD_BUNDLED_SQLITE
        assert((opens!=0)==large);
#endif
    }
}
static void directory_io(void) {
    char path[]="database-relative-XXXXXX"; assert(mkdtemp(path));
    int root=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(root>=0);
    sqlite3_vfs *unixv=sqlite3_vfs_find("unix"); assert(unixv);
    unix_open=(int(*)(const char*,int,int))unixv->xGetSystemCall(unixv,"open"); assert(unix_open);
    unix_stat=(int(*)(const char*,struct stat*))unixv->xGetSystemCall(unixv,"stat"); assert(unix_stat);
    unix_unlink=(int(*)(const char*))unixv->xGetSystemCall(unixv,"unlink"); assert(unix_unlink);
    assert(unixv->xSetSystemCall(unixv,"open",(sqlite3_syscall_ptr)count_open)==SQLITE_OK);
    assert(unixv->xSetSystemCall(unixv,"stat",(sqlite3_syscall_ptr)count_stat)==SQLITE_OK);
    assert(unixv->xSetSystemCall(unixv,"unlink",(sqlite3_syscall_ptr)count_unlink)==SQLITE_OK);
    sqlite3 *db=NULL;
    assert(!md_database_open(root,"data.db",1,&db));
    assert(sqlite3_exec(db,"PRAGMA page_size=4096; PRAGMA journal_mode=WAL; CREATE TABLE t(i); INSERT INTO t VALUES(1)",
        NULL,NULL,NULL)==SQLITE_OK);
    int moved=-1;
    assert(sqlite3_file_control(db,"main",SQLITE_FCNTL_HAS_MOVED,&moved)==SQLITE_OK && !moved);
    assert(sqlite3_exec(db,"PRAGMA journal_mode=DELETE; INSERT INTO t VALUES(2)",NULL,NULL,NULL)==SQLITE_OK);
    char *absolute=realpath(path,NULL); assert(absolute);
    assert(!md_database_temporary_directory(absolute)); free(absolute);
    statement_rollback(db);
    assert(!md_database_temporary_directory(NULL));
    assert(sqlite3_close(db)==SQLITE_OK);
    unsigned private_opens=absolute_opens;
    unsigned private_stats=absolute_stats,private_unlinks=absolute_unlinks;
    /* The default Unix VFS still owns its lookup, even for identical spelling. */
    char name[128]={0}; snprintf(name,sizeof(name),"/proc/thread-self/fd/%d/data.db",root);
    sqlite3_file *f=calloc(1,(size_t)unixv->szOsFile); assert(f);
    assert(unixv->xOpen(unixv,name,f,SQLITE_OPEN_MAIN_DB|SQLITE_OPEN_READWRITE,NULL)==SQLITE_OK);
    assert(f->pMethods->xClose(f)==SQLITE_OK && absolute_opens>private_opens);
    free(f); assert(!unlinkat(root,"data.db",0) && !close(root) && !rmdir(path));
    fprintf(stderr,"retained absolute open/stat/unlink: %u/%u/%u, plain Unix VFS opens: %u\n",
        private_opens,private_stats,private_unlinks,absolute_opens-private_opens);
    assert(!private_opens && !private_stats && !private_unlinks);
    puts("PASS retained database and sidecar opens use the directory; ordinary SQLite uses its own VFS");
}
int main(int argc,char **argv) {
    if (argc==2 && !strcmp(argv[1],"--directory-io")) directory_io();
    else if (argc==2 && !strcmp(argv[1],"--reject")) {
        int directory=open(".",O_RDONLY|O_DIRECTORY|O_CLOEXEC); assert(directory>=0);
        assert(faccessat(directory,"unsupported.db",F_OK,0)<0 && errno==ENOENT);
        sqlite3 *db=NULL;
        assert(md_database_open(directory,"unsupported.db",1,&db)==-ENOTSUP && !db);
        assert(md_database_open_readonly(directory,"unsupported.db",&db)==-ENOTSUP && !db);
        assert(md_database_temporary_directory(NULL)==-ENOTSUP);
        assert(faccessat(directory,"unsupported.db",F_OK,0)<0 && errno==ENOENT);
        close(directory);
        puts("PASS incompatible SQLite rejected before persistent storage changes");
    } else {
        assert(argc==1);
        test_storage_database();
    }
    return 0;
}
