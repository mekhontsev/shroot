#ifndef MD_TEST_SQL_PLAN_H
#define MD_TEST_SQL_PLAN_H
#include <assert.h>
#include <sqlite3.h>
#include <stdio.h>
#include <string.h>

static inline unsigned test_sql_indexed_lookup(sqlite3 *db,const char *sql) {
    char *explain=sqlite3_mprintf("EXPLAIN QUERY PLAN %s",sql);
    assert(explain);
    sqlite3_stmt *q=NULL;
    assert(sqlite3_prepare_v2(db,explain,-1,&q,NULL)==SQLITE_OK);
    sqlite3_free(explain);
    int next,search=0;
    unsigned steps=0;
    while ((next=sqlite3_step(q))==SQLITE_ROW) {
        const char *detail=(const char *)sqlite3_column_text(q,3);
        assert(detail);
        ++steps;
        if (!strncmp(detail,"SEARCH ",7)) search=1;
        int unbounded=(!strncmp(detail,"SCAN ",5) && strcmp(detail,"SCAN CONSTANT ROW"))
            || strstr(detail,"USE TEMP B-TREE") || strstr(detail," USING AUTOMATIC ");
        if (unbounded) fprintf(stderr,"Unbounded lookup: %s\n%s\n",sql,detail);
        assert(!unbounded);
    }
    assert(next==SQLITE_DONE); sqlite3_finalize(q);
    if (!search) fprintf(stderr,"No indexed search: %s\n",sql);
    assert(search);
    return steps;
}
#endif
