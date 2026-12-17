#ifndef MD_TEST_MOUNT_FAULT_H
#define MD_TEST_MOUNT_FAULT_H
/* Fail calloc after this many successes; a negative count disables injection. */
void test_mount_allocation_failure_after(int count);
/* Refuse allocations on the calling thread while checking a local fast path. */
void test_mount_block_heap(int block);
/* Deny reservation of a new namespace-sized mount array. */
void test_mount_reservation_failure(int enabled);
#endif
