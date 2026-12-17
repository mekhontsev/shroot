#ifndef MD_FD_NUMBERS_H
#define MD_FD_NUMBERS_H

/* Installed numbers in a single rights message normally increase. Accept a
 * different order without sorting the caller's mapping or allocating memory. */
static inline int md_fd_numbers_distinct(const int *numbers,unsigned count) {
    int highest=-1;
    for (unsigned i=0;i<count;++i) {
        int fd=numbers[i];
        if (fd>highest) { highest=fd; continue; }
        if (fd<0 || fd==highest) return 0;
        for (unsigned j=0;j<i;++j) if (numbers[j]==fd) return 0;
    }
    return 1;
}
#endif
