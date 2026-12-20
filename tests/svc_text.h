#ifndef MD_SVC_TEXT_H
#define MD_SVC_TEXT_H
#include <stdint.h>

/* Install the signal fixture's branch at its own pristine SVC before fork. */
int md_test_svc_install_branch(uint32_t branch);
#endif
