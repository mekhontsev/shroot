#define _DEFAULT_SOURCE 1
#include "test_directory_record.h"
#include <assert.h>
#include <dirent.h>
#include <limits.h>
#include <stdio.h>
#include <sys/stat.h>

static void check_types(void) {
    const struct { mode_t mode; uint8_t type; } cases[]={
        {0,DT_UNKNOWN}, {S_IFIFO,DT_FIFO}, {S_IFCHR,DT_CHR}, {S_IFDIR,DT_DIR},
        {S_IFBLK,DT_BLK}, {S_IFREG,DT_REG}, {S_IFLNK,DT_LNK}, {S_IFSOCK,DT_SOCK}
    };
    for (size_t i=0;i<sizeof(cases)/sizeof(*cases);++i) {
        assert(md_directory_record_type(cases[i].mode)==cases[i].type);
        assert(md_directory_record_type(cases[i].mode|07777)==cases[i].type);
    }
}

static void check_fixture_names(void) {
    /* A NUL in the next record cannot terminate this one. Hand-encode the
     * first header independently of the runtime writer. */
    unsigned char data[48]={[16]=24,[18]=DT_REG,[19]='n',[20]='0',[21]='1',[22]='x',[23]='x'};
    struct md_directory_entry entry;
    assert(!md_test_directory_record(data,sizeof(data),&entry));
    data[22]=0;
    const char *name=md_test_directory_record(data,sizeof(data),&entry);
    assert(name && entry.size==24 && entry.type==DT_REG && md_test_directory_index(name,"n",2)==1);
    assert(md_test_directory_index("entry-095","entry-",3)==95);
    const char *invalid[]={"n","n1","n+1","n01x","n 1","n000","x00"};
    for (size_t i=0;i<sizeof(invalid)/sizeof(*invalid);++i)
        assert(md_test_directory_index(invalid[i],"n",2)==UINT_MAX);
    assert(md_test_directory_index("4294967296","",10)==UINT_MAX);
}
int main(void) {
    check_types();
    check_fixture_names();
    unsigned char bytes[320]; char name[NAME_MAX+1];
    memset(name,'n',sizeof(name));
    const size_t header=offsetof(struct md_directory_entry,name);
    for (size_t shift=0;shift<8;++shift) for (size_t length=1;length<=NAME_MAX;++length) {
        size_t size=md_directory_record_size(length);
        assert(size>=header+length+1 && !(size%8));
        memset(bytes,0xa5,sizeof(bytes));
        assert(!md_directory_record_write(bytes+shift,size-1,name,length,UINT64_MAX,INT64_MIN,255));
        for (size_t i=0;i<sizeof(bytes);++i) assert(bytes[i]==0xa5);
        assert(md_directory_record_write(bytes+shift,size,name,length,UINT64_MAX,INT64_MIN,255)==size);
        struct md_directory_entry entry;
        for (size_t limit=0;limit<size;++limit) assert(!md_directory_record_read(bytes+shift,limit,&entry));
        assert(md_directory_record_read(bytes+shift,size,&entry)==length);
        assert(entry.inode==UINT64_MAX && entry.next==INT64_MIN && entry.type==255 && entry.size==size);
        assert(!memcmp(bytes+shift+header,name,length));
        for (size_t i=header+length;i<size;++i) assert(!bytes[shift+i]);
        for (size_t i=0;i<shift;++i) assert(bytes[i]==0xa5);
        for (size_t i=shift+size;i<sizeof(bytes);++i) assert(bytes[i]==0xa5);
    }
    assert(!md_directory_record_size(SIZE_MAX));
    assert(!md_directory_record_size(UINT16_MAX));
    for (unsigned length=0;length<=UINT16_MAX;++length) {
        size_t size=md_directory_record_size(length);
        assert(!size || (size<=UINT16_MAX && size>=header+length+1 && !(size%8)));
    }
    for (unsigned length=0;length<sizeof(bytes);++length) {
        struct md_directory_entry entry={.size=(uint16_t)length};
        memset(bytes,0,sizeof(bytes)); memcpy(bytes,&entry,header); bytes[header]='n';
        assert(md_directory_record_read(bytes,sizeof(bytes),&entry)==(length>=24 && !(length%8)));
    }
    size_t size=md_directory_record_write(bytes,sizeof(bytes),"ok",2,7,0,8);
    struct md_directory_entry entry;
    assert(md_directory_record_read(bytes,size,&entry) && !entry.next);
    bytes[header]='/'; assert(!md_directory_record_read(bytes,size,&entry));
    bytes[header]=0; assert(!md_directory_record_read(bytes,size,&entry));
    memset(bytes+header,'n',size-header); assert(!md_directory_record_read(bytes,size,&entry));
    puts("PASS directory records: unaligned IO, exact bounds, padding, overflow, malformed names and independent cookies");
    return 0;
}
