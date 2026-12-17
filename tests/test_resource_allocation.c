#include "test_resource_allocation.h"
#include <errno.h>

_Thread_local int allocation_budget=-1;
static int md_test_allocation_requested(void) {
    if (!allocation_budget) { errno=ENOMEM; return 1; }
    if (allocation_budget>0) --allocation_budget;
    return 0;
}
#include "test_allocation.h"
