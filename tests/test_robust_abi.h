#ifndef SHROOT_TEST_ROBUST_ABI_H
#define SHROOT_TEST_ROBUST_ABI_H
#include "interception.h"

extern char md_guest_compare_exchange[],md_guest_exchanged[];
extern char md_test_task_call[],md_test_task_return[],md_test_task_completed[];

static inline struct md_interception_abi retained_abi(void) {
    return (struct md_interception_abi){.compare_exchange=(uintptr_t)md_guest_compare_exchange,
        .exchanged=(uintptr_t)md_guest_exchanged,.task_call=(uintptr_t)md_test_task_call,
        .task_return=(uintptr_t)md_test_task_return,.task_completed=(uintptr_t)md_test_task_completed};
}
#endif
