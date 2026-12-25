#define _GNU_SOURCE
#include "elf.h"
#include "elf_entry.h"
#include "elf_auxv.h"
#include "arguments.h"
#include "raw.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static unsigned char *bytes;
static size_t image_size;
static int descriptor;
static Elf64_Ehdr *header;
static Elf64_Phdr *segments;
static void page_size(size_t page) {
    assert(page && !(page&(page-1)) && page<=SIZE_MAX/2);
    md_page_size=page;
    image_size=2*page;
    free(bytes); bytes=malloc(image_size); assert(bytes);
    assert(!ftruncate(descriptor,(off_t)image_size));
}
static void seed(void) {
    memset(bytes, 0, image_size);
    header = (void *)bytes;
    *header = (Elf64_Ehdr){.e_type = ET_DYN, .e_machine = EM_AARCH64, .e_version = EV_CURRENT,
        .e_entry = 256, .e_phoff = sizeof(*header), .e_ehsize = sizeof(*header),
        .e_phentsize = sizeof(Elf64_Phdr), .e_phnum = 3};
    memcpy(header->e_ident, ELFMAG, SELFMAG);
    header->e_ident[EI_CLASS] = ELFCLASS64; header->e_ident[EI_DATA] = ELFDATA2LSB;
    header->e_ident[EI_VERSION] = EV_CURRENT;
    segments = (void *)(bytes + sizeof(*header));
    segments[0] = (Elf64_Phdr){.p_type = PT_LOAD, .p_flags = PF_R | PF_X,
        .p_filesz = md_page_size, .p_memsz = md_page_size};
    const char *path = "/opt/another-libc/loader.so";
    strcpy((char *)bytes + 512, path);
    segments[1] = (Elf64_Phdr){.p_type = PT_INTERP, .p_offset = 512, .p_filesz = strlen(path) + 1};
    segments[2] = (Elf64_Phdr){.p_type = PT_LOAD, .p_flags = PF_R | PF_W,
        .p_offset = md_page_size, .p_vaddr = md_page_size,
        .p_filesz = md_page_size, .p_memsz = md_page_size};
}
static void check(int error, int loader) {
    assert(pwrite(descriptor,bytes,image_size,0)==(ssize_t)image_size);
    int r = md_elf_validate(descriptor, loader);
    if (r != error) fprintf(stderr, "ELF page=%zu: expected=%d actual=%d\n", md_page_size, error, r);
    assert(r == error);
    struct md_elf_layout description;
    assert(md_elf_layout_read(descriptor,loader,&description)==error);
    if (!error) {
        assert(!memcmp(&description.header,header,sizeof(*header)));
        assert(!memcmp(description.segments,segments,header->e_phnum*sizeof(*segments)));
        assert(description.low<description.high && header->e_entry>=description.low
            && header->e_entry<description.high);
        uintptr_t alignment=md_page_size;
        for (unsigned i=0;i<header->e_phnum;++i)
            if (segments[i].p_type==PT_LOAD && segments[i].p_memsz && segments[i].p_align>alignment)
                alignment=segments[i].p_align;
        assert(description.alignment==alignment);
    }
    if (error) {
        struct md_image image;
        assert(md_elf_load(descriptor, loader, &image) == error);
    }
}
static void interpreter_entry(const char *path,int transfer_fd) {
    char name[PATH_MAX];
    int n = snprintf(name,sizeof(name),"%s.loader",path);
    assert(n>0 && (size_t)n<sizeof(name));
    int loader = open(name,O_CREAT|O_EXCL|O_RDWR,0700);
    assert(loader>=0 && !unlink(name));
    seed();
    segments[1].p_type = PT_NULL;
    assert(write(loader,bytes,image_size)==(ssize_t)image_size);

    /* Each failed preparation must release this exact nonzero reservation.
     * The next attempt would otherwise collide with its predecessor. */
    void *slot = mmap(NULL,image_size,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(slot!=MAP_FAILED && !munmap(slot,image_size));
    seed();
    header->e_type = ET_EXEC;
    header->e_entry += (uintptr_t)slot;
    segments[0].p_vaddr += (uintptr_t)slot;
    segments[2].p_vaddr += (uintptr_t)slot;
    check(0,0);

    char *args[] = {"alias","with space",NULL};
    /* A previous loader's private key can occur more than once. Neither
     * stale value nor its executable descriptor belongs to this image. */
    const unsigned key=0x12340001;
    Elf64_auxv_t aux[] = {{.a_type=AT_PHDR},{.a_type=AT_PHNUM},{.a_type=AT_ENTRY},
        {.a_type=key,.a_un.a_val=11},{.a_type=AT_EXECFD,.a_un.a_val=12},
        {.a_type=AT_BASE},{.a_type=AT_EXECFN},{.a_type=AT_PAGESZ,.a_un.a_val=md_page_size},
        {.a_type=key,.a_un.a_val=13},
        /* The new image has no cooperative channel at all. */
        {.a_type=MD_AT_COOPERATIVE,.a_un.a_val=14},
        {.a_type=MD_AT_INTERPRETER,.a_un.a_val=16},
        {.a_type=MD_AT_COOPERATIVE,.a_un.a_val=15}};
    Elf64_auxv_t extra[] = {{.a_type=key,.a_un.a_val=41},{.a_type=AT_EXECFD,.a_un.a_val=42}};
    struct md_elf_launch launch = {.argv=args,.argc=2,.execfn="/original",
        .auxv=aux,.auxc=sizeof(aux)/sizeof(*aux),.extra=extra,.extra_count=1+transfer_fd};
    struct md_elf_entry entry;
    struct md_elf_layout program;
    assert(!md_elf_layout_read(descriptor,0,&program));
    assert(md_elf_prepare(&launch,&program,-1,&entry)==-ENOEXEC);
    assert(md_elf_prepare(&launch,&program,descriptor,&entry)==-ENOEXEC);
    launch.argc = MD_EXEC_POINTERS+1;
    assert(md_elf_prepare(&launch,&program,loader,&entry)==-E2BIG);
    launch.argc = 2;
    assert(!md_elf_prepare(&launch,&program,loader,&entry));
    assert(!close(loader));
    const uintptr_t *sp = (const uintptr_t *)entry.stack;
    assert(!(entry.stack&15) && sp[0]==2 && !sp[3] && !sp[4]);
    assert((const char *)sp[1]==entry.arguments && !strcmp((const char *)sp[2],args[1]));
    assert(entry.argument_bytes==sizeof("alias")+sizeof("with space") && !entry.environment_bytes);
    const Elf64_auxv_t *v = entry.auxv;
    assert(v==(const Elf64_auxv_t *)(sp+5) && entry.auxc==6+launch.extra_count && v[entry.auxc].a_type==AT_NULL);
    assert(v[0].a_un.a_val==(uintptr_t)slot+header->e_phoff && v[1].a_un.a_val==header->e_phnum);
    assert(v[2].a_un.a_val==entry.program && entry.program==header->e_entry);
    assert(v[3].a_un.a_val && entry.entry==v[3].a_un.a_val+256 && entry.entry!=entry.program);
    assert(!strcmp((const char *)v[4].a_un.a_val,launch.execfn));
    assert(v[5].a_un.a_val==md_page_size && v[6].a_type==key && v[6].a_un.a_val==41);
    if (transfer_fd) assert(v[7].a_type==AT_EXECFD && v[7].a_un.a_val==42);
    assert(!aux[2].a_un.a_val && !aux[5].a_un.a_val && aux[3].a_un.a_val==11 && aux[4].a_un.a_val==12);
    puts("PASS independent ELF preparation: interpreter, initial stack, auxiliary data and rollback");
}

int main(int argc, char **argv) {
    assert(argc == 2);
    descriptor = open(argv[1], O_CREAT | O_EXCL | O_RDWR, 0700); assert(descriptor >= 0);
    for (size_t page = 4096; page <= 65536; page *= 4) {
        page_size(page);
        seed(); check(0, 0);
        char path[MD_INTERPRETER_MAX]; assert(!md_elf_interpreter(descriptor, path));
        assert(!strcmp(path, "/opt/another-libc/loader.so"));
        check(-ENOEXEC, 1);
        seed(); header->e_phnum = 1; check(0, 1); check(0, 0);
        seed(); bytes[512] = 'x'; check(-ENOEXEC, 0);
        seed(); bytes[513] = 0; check(-ENOEXEC, 0);
        seed(); segments[1].p_filesz = PATH_MAX + 1; check(-ENOEXEC, 0);
        seed(); segments[0].p_flags |= PF_W; check(-ENOEXEC, 0);
        seed(); segments[2].p_vaddr = 0; check(-ENOEXEC, 0);
        seed(); segments[2].p_filesz++; check(-ENOEXEC, 0);
        seed(); segments[2].p_memsz=0; check(-ENOEXEC,0);
        segments[2].p_filesz=0; check(0,0);
        seed(); segments[2].p_offset++; check(-ENOEXEC, 0);
        seed(); header->e_entry = page; check(-ENOEXEC, 0);
        seed(); header->e_type = ET_EXEC; check(0, 0); check(-ENOEXEC, 1);
        seed(); header->e_type = ET_EXEC; header->e_entry += 0x40000000;
        segments[0].p_vaddr += 0x40000000; segments[2].p_vaddr += 0x40000000;
        check(0, 0);
        seed(); segments[2].p_vaddr = UINT64_MAX - page + 1; check(-ENOEXEC, 0);
        seed(); header->e_machine = EM_X86_64; check(-ENOEXEC, 0);
        seed(); header->e_phnum = 129; check(-ENOEXEC, 0);
        seed(); header->e_phoff = UINT64_MAX; check(-ENOEXEC, 0);
        seed(); segments[2].p_memsz = UINT64_MAX; check(-ENOEXEC, 0);
        seed(); header->e_phnum = 1;
        segments[0].p_memsz = UINT64_MAX - page + 2; check(-ENOEXEC, 0);
        seed(); header->e_phnum = 1;
        segments[0].p_memsz = (UINT64_C(1) << 63) + page;
        segments[0].p_align = UINT64_C(1) << 63; check(-ENOEXEC, 0);
        seed(); segments[2] = segments[1]; check(-ENOEXEC, 0);
        seed(); bytes[512 + segments[1].p_filesz - 1] = 'x'; check(-ENOEXEC, 0);
        seed(); header->e_phoff = image_size - sizeof(Elf64_Phdr); check(-ENOEXEC, 0);
        seed(); segments[0].p_align = 3 * page; check(-ENOEXEC, 0);
        seed(); segments[2].p_align = 2 * page;
        segments[2].p_vaddr += page; check(-ENOEXEC, 0);
        seed(); segments[0].p_align = 2 * 1024 * 1024; check(0, 0);
        seed(); segments[2].p_memsz = 512UL * 1024 * 1024; check(0, 0);
        seed(); header->e_phnum = 1; segments[0].p_offset = page;
        check(0, 0);
    }
    page_size((size_t)sysconf(_SC_PAGESIZE));
    seed(); segments[0].p_align = 2 * 1024 * 1024; check(0, 0);
    struct md_image aligned;
    assert(!md_elf_load(descriptor, 0, &aligned));
    assert(aligned.base % segments[0].p_align == 0);
    assert(!memcmp((void *)aligned.base, bytes, md_page_size));
    assert(!munmap((void *)aligned.base, 2 * md_page_size));
    seed();
    memset(bytes + md_page_size, 0xa5, md_page_size);
    segments[2].p_filesz = 17; segments[2].p_memsz = 2 * md_page_size;
    check(0, 0); assert(!md_elf_load(descriptor, 0, &aligned));
    unsigned char *bss = (void *)(aligned.base + md_page_size);
    for (size_t i = 0; i < 2 * md_page_size; i++) assert(bss[i] == (i < 17 ? 0xa5 : 0));
    assert(!munmap((void *)aligned.base, 3 * md_page_size));
    unsigned char *owned = mmap(NULL, 2 * md_page_size, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(owned != MAP_FAILED); owned[0] = 0x5a; owned[md_page_size] = 0xa5;
    seed(); header->e_type = ET_EXEC; header->e_entry += (uintptr_t)owned;
    segments[0].p_vaddr += (uintptr_t)owned; segments[2].p_vaddr += (uintptr_t)owned;
    check(0, 0);
    struct md_image image;
    assert(md_elf_load(descriptor, 0, &image) == -EEXIST);
    assert(owned[0] == 0x5a && owned[md_page_size] == 0xa5);
    assert(!munmap(owned, 2 * md_page_size));
    interpreter_entry(argv[1],0);
    interpreter_entry(argv[1],1);
    free(bytes); close(descriptor); assert(!unlink(argv[1]));
    puts("PASS ELF preflight: generic interpreter, ABI, segments, entry and malformed ranges at 4/16/64 KiB alignment");
    return 0;
}
