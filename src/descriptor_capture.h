#ifndef MD_DESCRIPTOR_CAPTURE_H
#define MD_DESCRIPTOR_CAPTURE_H
struct md_fd_capture_frame;
struct md_task_call_arguments;
struct md_descriptor_capture_protocol {
    unsigned admit,ready,sent,observed;
    long complete;
    const struct md_task_call_arguments *replay;
};
/* Under the source table turn, before allocating a persistent endpoint.
 * A warm transfer validates its inputs in sendmsg itself. */
long md_descriptor_capture_validate(const int *numbers,unsigned count);
/* Task-affine export of exact open descriptions under the owner's table turn.
 * The enclosing operation supplies its typed control protocol. */
long md_descriptor_capture_inputs(long,struct md_fd_capture_frame *,const int *,unsigned,
    const struct md_descriptor_capture_protocol *);
#endif
