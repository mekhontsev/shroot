#ifndef MD_TASK_CALL_ARGUMENTS_H
#define MD_TASK_CALL_ARGUMENTS_H

/* A native effect, independent of the resident/stopped execution transport. */
enum {
    MD_TASK_CALL_INTERRUPTIBLE=1,
    /* A fresh task-gate invocation cannot execute before its TRACE stop.
     * Only for operations guaranteed to use that route by the installed filter.
     * Resident execution uses its own journal, independent of ptrace stops. */
    MD_TASK_CALL_TRACED=2
};
struct md_task_call_arguments { long number; unsigned long value[6]; unsigned flags; };

#endif
