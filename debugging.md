# Guest Debugging

- [Ownership And Admission](#ownership-and-admission)
- [Stops And Events](#stops-and-events)
- [Waits And Process Identity](#waits-and-process-identity)
- [Native Observation And Cleanup](#native-observation-and-cleanup)
- [Limitations](#limitations)
- [Regression Coverage](#regression-coverage)
- [Tool Compatibility](#tool-compatibility)

## Ownership And Admission

The launch supervisor remains the only kernel ptracer. `guest_debugger` models
an explicitly requested guest debugger/inferior relationship inside that launch;
it never attaches to Android processes or transfers the supervisor's authority
to the debugger. Ordinary execution allocates no inferior or debugger-wait records.

`PTRACE_TRACEME` selects the guest parent; `ATTACH` and `SEIZE` select an existing
inferior in the same supervised launch. Attach admission validates launch membership,
guest real/effective/saved UID and GID, logical dumpability and the debugger's domain.
Voluntary `TRACEME` checks the parent's capability authority without requiring
the child to be dumpable. Native memory access remains bounded by the kernel's
permissions. A traced image cannot gain admitted set-ID credentials
on exec. Register and memory access requires a stopped, owned inferior.
An established relationship survives the inferior's UID/GID changes: register
inspection, continuation and detach check the existing owner, not new-attach
permission. Memory peek/poke retains its independent permission check and
native kernel access ceiling.

Exec admission always selects the distribution's original `PT_INTERP`.
Stock `libthread_db` matches libc's private thread layout and realtime signal
handling. Debugger ownership suspends lazy SVC entry in the inferior; other
untraced processes retain their normal admission. This is shared by all
distributions and needs no GDB wrapper or sandbox override.

The supervisor retains interception, image admission and process lifetime.
Guest stops and kernel stops are distinct: bootstrap setup and adapter instructions
are not presented as application breakpoints. The image-entry event publishes the
guest ELF entry, stack and process-image snapshot before debugger notification.
Inherited-filter view mapping returns to this same image-entry owner before
publishing the exec stop; completing a mapping is not permission to run the ELF.
`process_image_view` supplies another guest's executable, initial argv and auxv
through the same authority check; arbitrary foreign proc paths are not exposed.
Executable readlink returns bounded bytes in the existing mapped response slot,
not a temporary guest file. Full descriptor tables and protected callers retain
the same output truncation and rejected-copy behavior.

## Stops And Events

Supported requests include register sets, memory peek/poke, signal information
and masks, continue, single step, syscall entry/exit information, interrupt,
listen, detach, kill, event messages and fork/vfork/clone/exec/exit options.
TRACESECCOMP exposes the original filter's cookie and syscall context, separately
from runtime selectors. The ARM64 syscall-number regset is independent of x8;
after a guest seccomp trace stop, changes are re-admitted through the common
policy path with the arguments the resumed syscall will use. Borrowing a stopped
task preserves the latched operation and the debugger-visible register separately.
When the syscall number and PC are unchanged and both the execution and
kernel policy views select TRACE or ALLOW, the supervisor continues the original
entry. On ARM64 a signal restart then restores the kernel's saved first
argument while retaining edits to the other arguments. Depending on the
kernel, a tracer's register write can update that saved value. An internal replay defers
asynchronous signals until the selected entry has regained its guest context.
Changed PCs replay through an owned SVC before restoring the selected guest PC
for policy checks; they do not require executing that address again.
SYSEMU suppresses the selected syscall before guest filtering. Switching to it
at a fork event omits the parent's syscall exit; switching at TRACE finishes
the already admitted syscall before observing the next entry. Internal replay
cannot inherit debugger stepping or syscall suppression.
Cancelling a TRACE call retains its real syscall-exit continuation until the
kernel reports completion. Active signal carriers suppress guest stepping,
not an operation's owned continuation; neither synthetic result publication nor
an interrupt may retire that pending exit.
An admitted TRACE notification also survives internal preparation of that same
call. Replayed admission checks the exact syscall, PC and arguments; preparation
does not publish a second event, while a later application call at the same site
receives its own event.
Interrupting an already stopped
seized inferior retains a pending stop for its next continuation.

At the exit stop of an interrupted atomic wait, GETSIGMASK reports the
pre-wait mask. A successful SETSIGMASK replaces it for both signal-frame
construction and ordinary return. A failed write leaves restoration pending.

PEEKSIGINFO reads private or shared native queues without consuming signals or
their retained sender metadata. Queue traversal and PID/UID translation reuse
the signal owners; offsets, partial copies and invalid flags retain their Linux
contracts. When a logical SIGSYS is pending, its coalesced slot precedes the selected
native queue in the read-only view. Offsets and short buffers address that same
combined view; native realtime order is unchanged. Private and shared slots remain
distinct, and peeking consumes neither queue. Without a logical slot, observation
stays native.
Attach/interrupt stops are published at a guest boundary, outside adapter code.
Stop demand survives intermediate preparation and borrowed-task stops. Before
an interruptible service wait resumes, an outstanding debugger stop is handed
to that wait's cancellation owner. Provider waits distinguish that interruption
from data readiness; a pending stop cannot cause a resume/interrupt loop while
waiting for data that the debugger itself will supply after detach.
A signal wait interrupted before it can sleep still consumes an already
pending matching signal. With none pending it returns `EINTR`; a completed
dequeue is never retried.
Boundary recovery observes registers only for an outstanding stop request or
deferred signal, not on every continuation of a traced process. Actual syscall,
single-step and signal stops retain their own context owners.
Ordinary syscall stops reuse the kernel's typed syscall-info record for guest
event publication, without fetching all general registers. After an entry
regset edit, the debugger refreshes the typed record from the same stop so
the tracer and subsequent policy checks agree on the saved argument. Actual context
mutation, replay and a matching inherited-policy SIGSYS still read the native
registers. Register-backed adapter completions use the same event publisher.
A resident native call uses its effect journal
to restore the original context, including the interval between publication and
kernel entry. EVENT_STOP recovery uses the kernel's completed restart decision;
signal-delivery recovery keeps the native PC until that decision commits.
Recovery and guest register writes use the same continuation decoder, so a
restored application PC cannot retain a service checkpoint's execution scope.
Lazy SVC admission is suspended for the shared address space, not permanently
disabled. The last detach or debugger exit permits lazy re-admission through
the same registry owner, subject to independent filter and mapping constraints.
An inferior's unmaskable SIGSTOP also waits for that boundary, after its internal
file-table and filesystem turns finish. The common signal-delivery owner retains
its original siginfo and cancels interruptible waits. A temporary signal restores
a real delivery stop before debugger publication. The existing private-queue
scan identifies unused carrier numbers so a blocked signal stays available to
PEEKSIGINFO and sigwait. If another sender wins the enqueue, the kernel can
requeue its signal under the next carrier's mask without running guest code.
Suppression and injection do not expose adapter registers. A tracer seizing
an already group-stopped task also sees its application registers, not the
resident call frame. LISTEN and continuation use kernel job control. If a
caught signal follows an interrupted native call, its disposition still
decides restart or EINTR; observing the stopped PC does not decide it.
Borrowed interruptible calls cancel through their call owner before publishing
that stop. Signals recovered from native or provider waits pass the same debugger
admission as ordinary delivery. Debugger continuation and an already-admitted
handler retry skip that admission, so they cannot report the same signal twice.
Stop siginfo remains native while the debugger owns the stop. Both ordinary
continuation and debugger continuation use the same final-delivery owner for
recipient PID/UID translation and PID-1 signal policy. Debugger observation uses
the debugger's view separately. This preserves libc's thread-directed set-ID
handshake under strace across PID namespaces, including nondumpable targets;
signal-free resumes do not add a siginfo query.
Sender credential substitution applies to the executor UID, not to arbitrary
UID values supplied through PTRACE_SETSIGINFO. A coincidentally live sender PID
does not override those values during delivery, pending-signal inspection or
child-notice retention. The executor UID is captured once at runtime startup.
Admitting a trace relationship activates observation in the owner's whole thread
group. A native wait entered before that relationship is interrupted and restarted
through the same debugger-aware wait path. This also covers a child requesting
TRACEME after its parent, or another parent thread, has already blocked in wait4
or waitid with SIGCHLD masked. Activation is relationship-driven; ordinary
launches do not acquire extra stops or periodic checks.
The wait status and siginfo describe the same event; internal bootstrap execs
are not separate guest exec events. Non-leader inferior exec retains its former
TID in the exec event while transferring the relationship to the surviving PID.
Descriptor-operation completion during ELF bootstrap remains internal. A traced
guest exec publishes its image-entry event before its syscall-exit stop; loader
FD operations cannot complete that pending guest call.

Syscall and single-step observation resume only at the shared guest boundary,
after metadata replay and other internal owners have restored the caller.
An internal return checkpoint is not a guest syscall, even when the adapter
phase itself is idle. Pending signal carriers wait for the native syscall-exit
record; restored signal-delivery stops then pass through ordinary debugger
admission before recipient-namespace translation. Their restored provenance
also prevents another interrupted-syscall probe: a host-denied memory read
can need a task-local helper and must not defer the same signal indefinitely.
An adapter that consumes the native exit completes metadata replay through the
same result owner; it cannot leave a second owner waiting for a later syscall.
Signal delivery follows the completed virtual syscall exit as well. Ignored
signals remain visible to a guest tracer, which may suppress or replace them.
Interrupted adapted waits publish a syscall-traced exit at the real kernel
exit, before signal selection. Debugger injection and detach then retain native
queueing and the atomic wait's temporary mask; delivery is not consumed merely
to manufacture that earlier exit event.
A pending interrupt during delivery is acknowledged only after the kernel
commits the signal frame and the machine-entry owner restores its guest context.

Under inherited host seccomp, a syscall-exit stop can precede the SIGSYS that
admits its adapter. For an actively syscall-traced guest, the coordinator checks
the pending signal's exact latched syscall number, PC and original guest policy.
An empty or unrelated pending queue needs no syscall-number register read; an
actual candidate still checks the latch independently of the saved x8 value.
If the kernel terminates a process directly inside seccomp, the terminal
stop can also complete an outstanding syscall observation. This requires
SIGSYS, the matching entry PC and a process-fatal guest decision on the
edited call. A kill of one thread with live peers does not qualify.
The debugger receives syscall exit, then any requested TRACEEXIT, then
the terminal status. Neither stop permits a return to user code.
TRACESYSGOOD affects the reported stop, not the retained call.
A scalar emulated errno is published at that native exit; the later matching
service SIGSYS is consumed without overwriting the debugger's register changes.
Guest TRACE also publishes before consuming that exit, with the retained entry's
original first argument rather than the result in x0. Skipping the call then
retains native signal injection from a syscall stop; a debugger-selected syscall
uses the existing replay owner. Calls needing adapter
work defer their guest exit until that work completes. The same interception
policy selects translation and completion; the debugger receives the final
result once. Guest TRAP and unsupported native
calls retain exit-before-signal ordering. Untraced calls and executors without
host-SIGSYS translation do not scan the signal queue.

## Waits And Process Identity

Guest wait4 and waitid deliver queued trace stops in event order, with rusage
and waitid WNOWAIT support. A ready-event queue avoids scanning sleeping
inferiors to select the oldest notice; exact-PID selection uses the PID index.
Consumption, continuation, detach, exec replacement and owner exit unlink the
same queued record. Failed output copies and WNOWAIT retain it.
An exact-PID WNOHANG probe of a live owned inferior
can return an empty result from that same event owner without a kernel probe.
It leaves wait4 outputs and rusage untouched; waitid clears only its defined
result fields. WCONTINUED, __WNOTHREAD, mixed selections and real-child terminal
reaping retain their native checks. Mixed traced/untraced waits first check the native
child queue without blocking. Only that short probe defers asynchronous handlers;
it must not mistake a handler's syscall for the requested wait. With no ready
result, the calling guest thread waits in an interruptible empty native poll,
not a ptrace stop. Inferior events interrupt that exact wait before register or
event consumption; a wake racing poll entry cancels entry instead. No polling
timer, helper thread or additional descriptor is allocated. Guest signals use
the shared syscall-restart path: the original wait number, arguments and kernel
orig_x0 are restored before the kernel decides EINTR or SA_RESTART. The old wait
record is released before a handler can issue another wait. If no virtual
children or matching private actors remain, a blocking wait returns to the kernel
with ordinary signal semantics. The debugger's own syscall filters also apply to the wait carrier;
a denied operation remains an error. Kernel parenthood retains real-child exit
reaping; traced nonchildren have supervisor-owned exit
records. Event waits end on a trace event, owned child exit or launch cancellation,
not a settling delay. Nonleader thread termination belongs to the virtual trace
relationship: the native parent cannot reap it as an ordinary child of the
debugger while the supervisor remains the kernel ptracer. Only a process leader
with actual parenthood can use native child reaping.

The same owner excludes retained-memory actors from guest waits. It snapshots
visible real-child candidates once per wake round. Live traced children need no
native exit probe: their terminal observation precedes real-parent reaping.
Children owned by another tracer still establish that the parent's wait has
children, even when no native probe remains. Continued events, foreign
job-control stops and __WNOTHREAD retain native probes. Ordinary group-stop
handling and guest PTRACE_LISTEN share native admission, freezer publication
and real-parent wakeup; a parked parent must recheck after either path.
The child's published
parent suffices while that parent itself is calling wait; other relationships
are refreshed from the kernel to account for adoption. The kernel still
enforces native wait-class eligibility. No eligible child
means ECHILD, even if a private actor remains alive. Child stop/continue events
wake existing waiters without fabricating SIGCHLD. NULL waitid output borrows a
shared buffer only for the nonblocking probe, so consuming an event remains
distinguishable from WNOHANG returning no event. Pool exhaustion parks through
the existing continuation queue; completion/cancellation releases the lease.
Failure to observe a completed native wait is an error, not an empty queue
or permission to probe another child. When its result is known, native reaping
is recorded even if writing the translated output fails; WNOWAIT never reaps.
Unrelated native waits allocate no candidate list or output buffer.

A debugger may share a descriptor table with its inferior through `CLONE_FILES`,
as crash collectors do. Publishing a virtual descriptor must install its selector
in every holder, including stopped inferiors. The existing task-call machinery
may borrow an acknowledged guest-boundary stop for an independently authorized
operation, including a parent's `pidfd_getfd` while a debugger holds the child
stopped. A concurrent debugger request waits for the original context to be
restored. The debugger retains its stop, registers and siginfo; no inferior
user code runs and no internal stop is published. An interrupt requested while
stopped belongs to the next continuation, so it neither blocks the borrow nor
is consumed by it. A stop still awaiting publication and active adapter work
remain ineligible. Ordinary launches gain no new polling.

Native-only poll/select/epoll fallback also leaves the adapter before waiting.
An inherited readiness selector can still intercept these calls after its last
virtual descriptor has closed. `MD_CALL_NATIVE` uses the existing continuation
owner to restore the caller's signal mask before entering the kernel; waiting
inside the shielded adapter would defer SIGCHLD indefinitely and strand GDB on
an inferior's fork. Ordinary unselected native waits retain their original path.
EXITKILL and stopped-inferior release belong to debugger
lifetime. Records are released when consumed or their owner exits. Exact PID
lookup uses an index; event publication retains wait order separately. Failed
attach/options/interrupt requests roll back their unpublished state.
Invalid wait flags are rejected before consuming an event. waitid siginfo includes
the inferior's logical UID and distinguishes normal, killed and core-dumped exits.
PTRACE_GET_SYSCALL_INFO exposes entry/exit records only with TRACESYSGOOD; short
buffers retain the kernel's full-size return convention.
NONE records still contain architecture, instruction and stack pointers.
The syscall fixture varies application x7 while inspecting native proc/dev and
logical store paths, requiring stable metadata and unchanged missing-path errors.
Unrelated application registers cannot select filesystem or network policy.
Newborn inferiors begin with their own first syscall entry, not a synthetic
exit of the parent's clone. ARM64 regsets retain the kernel entry/exit marker
in x7 while presenting the guest's registers.

Debugger targets, wait results and fork/clone/exec event messages use the
observer's PID namespace. Nonleader exec captures its former visible TID before
retiring that identity. Native parent observation accounts for orphan adoption;
it is not fixed at clone time. Terminal wait consumption releases retired PID
lookup state without revoking an application's retained pidfd.
Task retirement and debugger exit notification use the same parent observation.
Only a positive parent PID establishes adoption. A concurrent native reap can
leave a readable status with `PPid: 0`; it does not turn a real child into a
second, debugger-owned exit.
Debugger exit notifications and real-parent reaping have separate ownership.
The debugger retains its visible number until its own notification is consumed;
consuming that notification does not remove the real parent's pending result.

## Native Observation And Cleanup

The kernel TRACEEXIT option serves two independent owners: requested inferior
events and runtime terminal descriptor publication. A task's first internal
O_PATH capture enables the latter once for its lifetime; debugger detach cannot
revoke it. Only requested events enter the guest debugger queue. Syscall stepping
observes only explicit syscall-traced inferiors. Debugger owners' wait4/waitid
calls use the shared seccomp selector after application policy; their other
native syscalls do not require stepping. Ordinary launches do not acquire debugger
per-syscall stepping, rusage snapshots, polling or wait records. Their internal
terminal observation is described in [interception](interception.md).
Aggregate `--statistics` counters can verify these boundaries.

ESRCH during a ptrace request invalidates that stop, not a subsequent kernel
exit event. A confirmed terminal stop permits final descriptor publication and
detaches buffered work, then resumes only toward reaping. It cannot reenter an
adapter, syscall step or guest breakpoint. Pending worker storage remains pinned
until completion; task ownership ends at the actual exit/exec event. Fatal
supervisor cleanup also continues owned terminal stops after SIGKILL, rather
than waiting indefinitely for an exit that still needs ptrace continuation.

## Limitations

This is a bounded nested-debugging implementation, not complete ptrace emulation.
Attach cannot cross supervised launches or target Android processes.
Pidfd-based virtual waits and __WNOTHREAD wait selection are not implemented.
SYSEMU_SINGLESTEP still needs implementation. Seccomp-PC mutation coverage includes skipping the instruction
after SVC, independently and together with argument changes, not arbitrary
debugger control-flow rewrites.
Non-leader debugger exec, as distinct from inferior exec, needs dedicated lifecycle coverage.
Unsupported ptrace requests remain explicit errors; the supervisor never
relinquishes its physical tracing ownership.

## Regression Coverage

The development fixture runs stock Ubuntu GDB 15.1 with breakpoints, source
stepping, locals, backtraces, a thread breakpoint, signal delivery, fork detachment,
child exec and normal exit. Reading symbols alone is not a passing debugger test.
Raw-instruction stepping and unsupported-request coverage remain separate work.

`test_thread_identity_runtime.py --debuggers` checks recursive pthread mutexes,
shared-memory clone TID publication and child clearing under stock strace and
GDB in a PID namespace, including nondumpable callers. It requires both fixture
completion and normal debugger exit.

`test_debugger_runtime.py` adds identical Shroot/PRoot attach, seize, interrupt,
exit-event, syscall-information, mixed-wait, debugger-death, EXITKILL and
non-leader inferior-exec checks. Real-tool scenarios verify GDB sibling attach
with a memory write and detach, including a 41-thread target, and repeated GDB
breakpoints while eight peer threads create files, write and read data, reopen
with O_NOATIME, rename and unlink. Interrupted FD admission retains the created
file and resumes only descriptor delivery, including a restart overtaking an
expired queued admission. They also cover
LLDB source stepping, GDB through gdbserver, strace following a child, gprof
function output and Callgrind instruction counts.
The `shared-files-debugger` case stops two `CLONE_FILES` children, then opens
virtual proc and inotify descriptors in their debugger. It requires unchanged
registers, siginfo and masks, no extra wait events, successful detach and normal
child exits. The same fixture also passes natively under Android's shell identity.
The `task_quiesce` and `fd_filter_remote` fixtures cover the underlying borrowed-stop
restoration, protected targets, restart boundaries and rejected seccomp operations.
The `syscall-exec` case requires paired entry/exit stops with the exec event
between them and a successful exec result. The strace workflow checks decoded
open arguments and child creation, and rejects stray exec-event recovery.
The `exec` case checks both the initial TRACEME trap and requested exec events.
The `filtered-*` variants repeat exec, syscall-exec and nonleader exec with an
inherited allow filter, preserving stop ordering through policy-view admission.
The `strace-detach` case attaches to 41 idle threads, observes a stable wait,
sends SIGINT and requires prompt tracer exit without killing the target. The
target must then accept input, release its workers and exit normally.
`gdb-attach-poll` and `gdb-attach-epoll` check blocked native and mixed-provider
readiness, the original caller's backtrace, a register-visible data edit and
continued input after detach.
`gdb-attach-fork` inherits an admitted readiness selector, attaches to 41 threads,
waits for GDB's idle native poll, then requires four fork/exec detachments and
normal target/debugger exit. `--machine-entry --pid-namespace` checks the
same workflow through lazy entry inside a guest PID namespace; `--base` is the
explicit control. The
readiness fixture independently checks unmasked signal interruption of all four
native wait variants after selector admission, including filtered launches.
The perf capability check opens a task-clock event and requires a positive
counter; a kernel permission denial is recorded as unavailable, not a successful
profile or a runtime workaround.

`test_kernel_contract.py` runs one static binary directly under shell and inside
Shroot on the same kernel. It compares waitid WNOWAIT, invalid waits, late TRACEME
while the parent or another parent thread is in a native wait, ptrace
option errors, syscall-info sizing and signal suppression/replacement,
wait4/waitid signal interruption and SA_RESTART with SIGCHLD masked, plus
descriptor lifetimes and scoped pathname resolution under concurrent rename.
Unavailable native hardlink creation is reported separately; the guest must
execute that subcheck, not silently omit it. ELF fixtures independently check
malformed layouts, 4/16 KiB preflight and mapped BSS zeroing. Synthetic 16 KiB
preflight is not device coverage.
The PID resource fixture also checks nonleader exec event identity inside a
child namespace. Stock Debian GDB 16.3 runs starti/continue/exit in Bubblewrap
with a mounted logical proc view; a missing foreign proc mem path uses GDB's
ptrace fallback, not a fabricated readable file.

The resource suite also races exit_group against buffered O_PATH/getcwd in
24 groups of eight peers, including nondumpable callers. Pipe acknowledgements
establish that each peer entered the runtime before group exit; there are no
timed settling delays. Terminal-stop diagnostics distinguish recovery from a
lost stop, without treating that scheduling-dependent race as exhaustive coverage.
Separate parked-group cases require the supervisor's deadline failure and
completed cleanup for both ordinary and protected callers. The outer timeout
must not fire; a fixture timeout is not accepted as successful reaping.

## Tool Compatibility

On the tested NX809J/API 36 kernel 6.12, Shroot under UID 2000 passes these
workflows with Ubuntu GDB 15.1, LLDB 18.1.3, strace 6.8 and Valgrind 3.22.
Debian GDB 16.3 also completes sibling attach, all-thread backtraces and detach
for Blender with a rendered viewport and after a forced X11 client disconnect.
The gdbserver workflow uses an explicitly selected Debian 16.3 binary. Ubuntu's
gdbserver 15.1 hits the same ARM64 SVE register assertion in both Shroot and PRoot;
the corresponding [upstream fix](https://gnu.googlesource.com/binutils-gdb/+/1137625d46f3840dd7cb7f8519ec9dcba0acd53e)
is in 16.3. The runtime does not mask CPU features to accommodate that tool bug.

Termux PRoot 5.1.107.92 passes basic attach, debugger-owner exit, ordinary GDB,
LLDB, gdbserver 16.3, strace, gprof and Callgrind on the same device. Its tested
seize/interrupt, syscall-information, mixed-wait, EXITKILL, non-leader inferior-exec
and GDB sibling-attach workflows fail or time out. The task-clock perf event is
available to shell/Shroot but denied to Termux/PRoot. These observations cover
the recorded tool versions and scenarios, not every debugger or kernel.
