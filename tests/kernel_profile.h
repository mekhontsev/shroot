#ifndef MD_TEST_KERNEL_PROFILE_H
#define MD_TEST_KERNEL_PROFILE_H

/* Test-only host capability ceiling, not a guest ABI or kernel emulator. */
enum {
    MD_TEST_PROFILE_5_15=1,
    MD_TEST_PROFILE_CAPTURE=2,
    MD_TEST_PROFILE_5_4=4,
    MD_TEST_PROFILE_5_10=8
};
/* Set once before the supervisor starts its workers. */
extern unsigned md_test_addfd_unsupported;
enum { MD_TEST_CAPTURE_FD=900 };
int md_test_kernel_profile_prepare(int argc, char **argv, int default_profile);
int md_test_kernel_profile_install(int profile);

#endif
