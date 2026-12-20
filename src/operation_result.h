#ifndef MD_OPERATION_RESULT_H
#define MD_OPERATION_RESULT_H
/* Internal control results, outside Linux's errno range. Provider errors
 * never imply a transfer. Never publish these as syscall or wire errors. */
enum {
    MD_OPERATION_PENDING = -4096,
    MD_FS_HOST_PATH = -4097,
    MD_EXEC_CAPTURE_PROC = -4098,
    MD_OPEN_PLAN_DECLINED = -4099,
    MD_FS_HOST_FD = -4100
};
#endif
