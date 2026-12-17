#ifndef MD_HEX_ID_H
#define MD_HEX_ID_H
/* The canonical encoding of a 128-bit internal identifier. Some records
 * store the digits as a fixed field instead of a terminated string. */
static inline int md_hex_id_field(const char *id) {
    if (!id) return 0;
    for (unsigned i=0;i<32;++i)
        if (!((id[i]>='0' && id[i]<='9') || (id[i]>='a' && id[i]<='f'))) return 0;
    return 1;
}
static inline int md_hex_id(const char *id) {
    return md_hex_id_field(id) && !id[32];
}
#endif
