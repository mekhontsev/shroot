#ifndef MD_TEST_RESOURCE_ALLOCATION_H
#define MD_TEST_RESOURCE_ALLOCATION_H
/* Shared by test_task_resources cases. Fail caller allocations after this
 * many successes; a negative count disables injection. */
extern _Thread_local int allocation_budget;
#endif
