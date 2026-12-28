# Guest Process Lifetime

The namespace launcher retains its filesystem service for the complete guest
tree, not merely the initial executable. This native ownership contract is
independent of Android terminal windows, graphical hosts and Desktop sessions.

## Owners

`namespace_run.c` creates a guest guardian. The native supervisor starts its
namespace worker after forking the guest, before acknowledging guest readiness.
The worker opens its store, image catalogue and RPC endpoint on its own thread.
An eventfd publishes readiness or an exact startup error. A completed
[preparation stage](filesystem-service.md#ownership) renews the 30-second
stall deadline. No SQLite connection is inherited by the guest.

After fork the supervisor owns the attach socket before allocating the first
task record. Until it acknowledges readiness, the child cannot enter the
bootstrap. On failure the supervisor closes its endpoint before reaping,
so even an unregistered child can leave the handshake. Only the supervisor
installs the process-tree cleanup handler.

`process_owner.c` implements the guardian as a Linux child subreaper. Headless
launches create a separate session; an inherited controlling PTY is retained so
the guest shell can own foreground job control. It starts the native syscall
supervisor, which traces and reaps its own guest tree. The namespace worker is
part of that supervisor, not a child counted by the guardian's
`wait4(..., __WALL)` quiescence check. The root guest's exit
status is retained, but returned only after `ECHILD` proves that the entire tree
has ended. By default, background processes can keep a launch alive indefinitely.
With `--exit-with-command`, reaping the initial process triggers normal
[cancellation](#cancellation) of any remaining guest tasks, preserving the
initial process's status. An earlier cancellation keeps its own result.
The initial headless guest has a separate process group from its guardians, so
an application's group-wide shutdown does not cancel supervision. A controlling
PTY retains the caller's foreground group and ordinary shell job control.

The supervisor retains the namespace worker until tracees have been reaped.
Shutdown first cancels task-owned continuations while their shared services and
peer records remain live. It signals the worker's stop eventfd and joins it before
destroying broker operations, request storage or mapped task channels. Ordinary
per-task retirement is not used to discard an unfinished broker request during
whole-launch teardown. Completion and shutdown share operation-resource disposal.
A ten-second failure bound terminates the supervisor instead of freeing live
worker memory. Supervisors close unrelated inherited descriptors before starting
the worker; only the guest retains caller-supplied application FDs.

The frontend catches cancellation with signalfd and forwards it to the guardian.
A parent-death signal and parent-PID race check also cover frontend SIGKILL:
the guardian remains alive to drain the tree and namespace owner. Worker failure
wakes the supervisor through an eventfd. Unexpected supervisor death cancels
its remaining descendants and reports supervision failure.

The runner retains a private request socket for [locked SysV segments](shared-memory.md#locked-segments).
Only a lock request starts a resident, outside the guardian's tree. It retains
no application descriptors, guest attachments or launch leases. A single
reader serves successive requests until all its mappings are released. Each
request carries its own reply endpoint, so reader death cannot misdeliver an
acknowledgement to a later request. The runner reaps idle residents while
active; a still-locked segment can outlive the runner itself.

## Cancellation

`task_wait.c` owns nonblocking trace-event collection. SIGCHLD and recent TIDs
are bounded hints, not proof of readiness. Signal batches are consumed only by
the shared readiness dispatcher, not speculatively before each kernel wait.
The event-count budget bounds hint refresh and cancellation even with a
continuously runnable trace queue. In larger trees a separate round-robin
cursor checks one member on two of every three discovery passes. This bounds
discovery of unnotified stops without requiring an idle probe on every pass.
General waits collect a bounded batch before any of its tasks resumes; buffered
statuses transfer exactly once, including during cancellation. Only an empty
general wait establishes a drained queue, invalidated by SIGCHLD. Buffered
delivery needs no extra signal read; the shared event loop still services all
signal and resource sources within its progress budget.

A pidfd can report exit before the kernel has handed the terminal status from
the tracer to the child's real parent. Before a nonblocking wait for a specific
child, the supervisor collects its own already-available terminal status and
queues it for normal lifecycle processing. The parent's original kernel wait
still owns selection, status, accounting and reaping. A live child or debugger
stop is not consumed; blocking waits do not need this handoff.
Productive shared-memory turns may defer a general scan within the same finite
discovery budget. The caller must flush that discovery before parking; deferral
neither proves an empty queue nor loses untracked births or terminal statuses.

Pending selector installations use the shared intrusive continuation queue,
not a scan of all tracees. Completion and cancellation remove their owned
nodes; callbacks can cancel peers or queue a later pass. Temporary descriptor
retirements retain their separate custody list and scheduling priority.

Supervisors use signalfd, pidfds and ppoll. The caller's original signal mask and
watched dispositions are restored in the guest before exec. There are no
signal-handler locks or periodic process scans. The syscall supervisor maintains
explicit thread/address-space records on clone/exec/exit events; waiting itself
does not allocate per poll iteration. The PID index and live task list retire
a record together. Its storage can be reused without making subsequent walks
visit empty slots from an earlier peak. A resource disposal failure is reported
after retirement so launch cleanup cannot act on a reaped task a second time.

The first stop of a new task and the parent's clone event can arrive in
either order. An early stop reserves a TID for wait collection, not a guest
identity, address space or descriptor table. The parent identifies the child
as a private helper or publishes its inherited guest resources. Neither a
group stop nor a subsequent `SIGCONT` permits execution before that handoff.
If group exit overtakes a clone return, its pending child reservation stays
with the terminal handler. A displaced vfork completion cannot report the
exit status as a child PID, even if the numeric values coincide.
A task already in `PTRACE_LISTEN` is quiescent; a barrier must not wait for
another stop or resume it on release.

A private helper can exit before the supervisor handles the parent's return
from `clone`. The terminal wait immediately removes the helper from event,
notification and memory lookup. Its former TID remains only for checking the
clone result. The request keeps the stack, buffer and result until both sides
finish or the parent detaches and the helper has been reaped.

On nonleader exec, the leader PID survives but its former task does not.
The supervisor retires that task's pending operations against their original
resources before adopting the executing thread's state. In particular,
[SysV IPC waits](sysv-ipc.md#waiting-and-lifetime) belong to the namespace
that registered them, not necessarily the new image's namespace.

Guest `CLONE_UNTRACED` suppresses automatic attachment by a guest debugger,
not runtime supervision. The native clone omits that flag while the retained
guest flags still control debugger birth publication and resource inheritance.
`event_wait.c` shares freestanding monotonic descriptor waits with filesystem RPC;
deadlines remain absolute across EINTR.
Readiness snapshots are consumed before their callbacks retire descriptor owners.
The supervisor rebuilds its wait set after dispatch, so bootstrap socket HUP
cannot leave a closed descriptor in the next wait for child exit.

Cancellation sends SIGTERM followed by SIGCONT to owned guest processes. After a
two-second grace bound it escalates to SIGKILL, with ten seconds for reaping.
The supervisor selects its explicit guest membership, including births published
during cancellation. Private memory and IO helpers remain under their respective
owners until guest exit cleanup releases them. Double-fork, setsid and changed
process groups do not remove guest membership.

The guardian signals its known supervisor first. Only if that subreaper has
exited and children remain does it enumerate `/proc` to discover adoptees.
`waitid(P_PIDFD)` proves direct-child ownership before
signalling each candidate; a matching UID or name is never sufficient. Pidfds
exclude PID reuse. The optional `/proc/.../children` interface is not used.
A positive candidate rejected by flags-zero `pidfd_open` as missing or not a
process leader is ignored; discovery does not retain PID identity. Descriptor
resource errors and failed ownership operations still fail cleanup explicitly.
A scan never proves quiescence; only the final wait result does. At the
reap deadline the guardian drains already-terminal children without a new wait budget.

The frontend returns the root application's status after normal completion,
`128 + signal` for requested cancellation, and 125 for supervision/service failure.
The guardian records the supervisor's original fatal signal or failure status
before normalizing that result to 125.
A cleanup deadline expiring is failure, not successful termination. Service
shutdown has its own bounded join and process-failure path.

## Robust Mutex Ownership

Android app-UID launches and tasks in logical PID namespaces use managed
`set_robust_list`/`get_robust_list`:
the owner TID in a guest mutex need not match the native TID, and Android may
deny native registration. Other tasks, including ordinary Linux and Android
Shell launches in the native PID view, keep the kernel path.
Original guest seccomp admission and process-inspection checks
still apply. Ordinary futex waits and wakes are not intercepted for this feature;
priority inheritance is a separate unsupported contract in logical PID views.

Managed registration and query use the same task record even when the host
accepts both syscalls. A host denial is not the trigger for registration.
Registrations waiting for a private actor share its creation turn. A terminal
event withdraws only that task's request. The last withdrawal releases an
unstarted turn; a submitted creation retains ownership until completion.

One private `task_retained` actor per participating address space retains the old
mm across thread exit, SIGKILL and exec, including exec from a nonleader. The
supervisor's retained-memory owner shares this actor between managed robust
cleanup and private-memory repair. It is created on demand, not for ordinary
Shell futex operations or native mappings. It is not a guest thread and has no
guest stack, TLS or shared descriptor table.

Before `setsid` and publication, the actor clears its inherited descriptors
using the [private-table cleanup rules](kernel-compatibility.md#syscall-entry-and-fd-publication).
Only the local capacity probe needs scratch memory. Under the creator's mapping
turn the actor maps zero-filled anonymous memory for the timeout and descriptor
set. The ARM64 compare-exchange entry writes and reads the padding bit without
using a guest stack. The actor must successfully unmap the scratch before
growing it or starting the bounded scan. It retries an interrupted `pselect6`.
On a final syscall error from that probe, an invalid marker or a synchronous
exchange fault (`EFAULT`), it attempts `munmap` and preserves the first error.
If the probe succeeded, a failed `munmap` supplies the error. Neither failure
permits publication.

`MAP_PRIVATE` does not give a `CLONE_VM` actor a separate address space.
If the creator exits or execs during the probe, the supervisor holds its
terminal event and the mapping turn while the actor finishes the outstanding
step and releases scratch. It then replays the original event, without
starting a scan or publishing the actor. If the actor dies first, the
borrowed creator can release a confirmed mapping under the same turn after
its clone result is verified. Neither path retries a submitted `munmap`.

Reaping alone does not remove a mapping from a surviving mm. If both tasks
are lost, the mapping result is unknown or release fails, scratch can remain
until explicitly unmapped or the last user releases that mm. Once the mapping
turn is released, the address alone cannot identify the mapping for a retry.

Failed creation leaves any child PID with the retirement owner. Until the
actor is ready, retirement of a live child depends on observing its current
`PPid` in procfs. A hidden status file can therefore delay retirement even
after the caller has received the setup error.

`robust_futex` bounds list traversal to 2048 nodes; `task_robust` yields after
32 read steps, atomically replaces the matching owner word with OWNER_DIED
and wakes a native waiter. Invalid lists and inaccessible words terminate their
cleanup without invoking a guest SIGSEGV handler. Each address space queues
terminal events in arrival order. If a final wait overtakes an exit stop,
it replaces the saved status and resource usage without restarting cleanup.
The task record stays live until cleanup returns that receipt to the event
loop once, in completion order. There is no resume after a final wait.
The PID index identifies private actors; a separate parent list tracks
adoption independently of address-space membership.

If an idle actor receives a fatal signal, its ptrace exit stop still holds the
original address space. Read-only robust cleanup can finish there without
resuming it. A subsequent registration or private-memory repair can create a
replacement; registrations and queued exits transfer only after it is ready.
The old child is reaped through the usual parent wait path. Loss during an
in-flight effect, or a required atomic update or wake without a live executor,
is a supervision failure, never a successful cleanup.
When the kernel is collecting a core dump across address-space peers, the
helper must leave its exit stop: keeping it there can block the faulting task
before its own exit. Read-only cleanup then uses the guest's actual pre-exit
stop, never a post-exec image. The parent receives its child's native signal.
Registration, cleanup and pending terminal replay retain exclusive custody of
the guest continuation. The shared task-action admission excludes that task
from filter installation, FD capture and temporary-FD retirement, even when
it originated the request. Its files remain live until normal exit processing;
another eligible table holder may still retire the descriptor.
Pending cleanup in the same address space also excludes acquiring a new
running actor. An uncommitted task action releases its own interrupt barrier
when that cleanup becomes pending, retaining the exact request and FD custody
for retry. A mapping's already-stopped continuation remains usable to retire
its temporary FD before releasing the outer barrier. Committed effects are
not retried through this admission path.
An interrupt rejected with ESRCH makes that continuation unavailable for
borrowing, not a synthetic exit. Quiescence does not wait for an impossible
acknowledgement; real lifecycle events still reach their ordinary owner once.
Resource retries and filesystem completions use the same continuation gate;
terminal replay reopens completion dispatch only after normal lifecycle handling.
Deferred FIFO-open children also publish through that completion gate. Reaping
their exact PID retains the result without invoking a held caller; cancellation
can release it without waiting for caller admission.

Guest proc/debugger inventories exclude private actors. The common
[wait owner](debugging.md#waits-and-process-identity) filters them only when they
would match an application's wait. The kernel remains authoritative for real
children, wait classes, thread-specific waits and WNOWAIT.

An open guest proc-memory descriptor follows its original address space across
exit and exec. When its last guest member leaves, a retained actor must drop
that memory before the exit or new image is observable. The wait owner can
observe the actor's native terminal status with `WNOWAIT` without publishing
it to its real parent. Ordinary memory reads remain native.

After the final mm member detaches, `task_child_reap` retires the exact private
PID and preserves real or directed SIGCHLD. Retirement acquires its memory turn
and waits for existing helper and exit owners before stopping the real parent
group and its direct children. A Base sender already continued into a racing
native SIGCHLD send joins this barrier rather than taking a syscall-exit stop
on every send; unrelated processes remain runnable.
Debugger notifications for that parent group are coalesced separately while
the private SIGCHLD is being removed, then published before releasing the group.
Guest SIGCHLD sends keep their native sender and siginfo. An in-flight send
finishes before private retirement; a conflicting later send resumes after
signal cleanup. This exclusion follows the private child across a change of
borrowed thread. Group sends and unresolved pidfd targets conservatively overlap
any private retirement. Other signals, ordinary child exits and waits need no
additional kernel observation. This orders guest operations, not signals sent
by unrelated host processes.
Each retirement pass checks each blocked parent group once before searching for a
borrowable continuation. Ready groups try their indexed leader first, then other
members. Many adopted private children therefore do not multiply the same blocked
group's thread traversal. A resumed exit, including a zombie leader awaiting its
other threads, cannot acknowledge
a new ptrace interrupt. Execution barriers exclude such tasks only after
the final exit continuation succeeds; until then the debugger, file closure
or retained-memory cleanup can still own the stop. Reaping remains a separate
lifecycle obligation. Retirement must not stop those remaining threads while
waiting for that leader's final event. Admitted broker operations also finish
before this cross-process barrier: a filesystem continuation can require a FUSE
server among the selected children. If admission races an interrupt and the
broker retains its stop, retirement releases the pre-kill barrier and retries
after that operation progresses. The broker retains the exact event and output
ownership; an already committed private-child removal cannot take this abort.
Creation and retirement share quiescence admission with mapping repair, policy
changes and task-affine calls. Deferred memory events retain their exact stop and
terminal-event owner.
A parked signal wait lends its native continuation without transferring or
resetting the outer checkpoint ownership. A parent exit/exec cancels the borrowed
context and returns the terminal event to its owner, not to stale registers. Adoption
transfers reaping to the next real parent or the supervisor. This does not add
ordinary read/write interception, periodic scans or synthetic child notices.

`test_thread_identity_runtime.py BUILD STORE --case robust` tests eleven cases both directly
and in a logical PID namespace with stock glibc/musl. `--native-control` compares
the same static fixture outside Shroot. On the qualified 6.12.23 device, native
nonleader exec does not publish owner death for the tested process-shared mutex;
the native Shell path retains this limitation, while managed cleanup passes.
The `robust-futex` component suite additionally covers private-child birth,
reaping, blocked wait/signalfd readers, coalesced/directed notifications,
SA_NOCLDWAIT and cleanup faults. See
[host execution](tests/host-execution.md#robust-mutex-qualification).
`supervisor-state` covers pre-commit barrier release for pending broker work,
resumption of stopped providers, exact event replay and exclusion of an already
committed retirement. `fs-dispatch` checks broker admission and stop custody
while a competing descriptor-table owner remains held.

## Verification And Limits

`test_device.py` runs the host driver and guest fixture from `test_lifecycle.c`
under the selected [Android executor](tests/README.md#fixture-transports).
The driver observes the guest from outside its namespace. SCM_RIGHTS passes
pidfds for exact exit checks; socket and child-stop handshakes establish checkpoints
without sleeps. Tests cover double-fork/setsid descendants using the namespace
after root exit, root exit/signal status, concurrent launches, rapid orphaning,
ignored SIGTERM, acknowledged SIGSTOP, escalation, frontend/namespace-owner SIGKILL,
failed launches, unrelated-process isolation, descriptor release and final ECHILD.
The capability fixture checks both rejection of the supervisor's descriptor
budget and repeated bootstrap admission failures. An outer subreaper verifies
that neither leaves descendants. Missing guest-only kernel operations must not
become supervisor or shared-shell failures.

Process supervision is not cgroup containment. Hostile guests, killing the
guardian itself, uninterruptible kernel IO,
resource exhaustion and deliberate ancestry escape are not guaranteed to clean up.
Failures never trigger broad UID/process-group kills or privilege escalation.
The terminal host owns the PTY. Detaching a window while retaining its PTY
must not cancel a launch. Check terminal integration separately: verify the
guest TTY, suspend a job with Ctrl+Z, resume it with `fg`, interrupt it with
Ctrl+C and exit to the host shell.

References: [subreapers](https://man7.org/linux/man-pages/man2/PR_SET_CHILD_SUBREAPER.2const.html),
[pidfd-aware waits](https://man7.org/linux/man-pages/man2/waitpid.2.html),
[parent-death signals](https://man7.org/linux/man-pages/man2/PR_SET_PDEATHSIG.2const.html),
[proc children limitations](https://man7.org/linux/man-pages/man5/proc_tid_children.5.html).
