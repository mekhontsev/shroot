# Shroot Repository Instructions

Shroot is an independently versioned native ARM64 Linux runtime and environment
manager. Production build and execution must not require Java, ART, app_process,
an Android APK, or a MagicDesk checkout. Android and ordinary ARM64 Linux use one
engine, with capabilities checked at the owning host boundary. Do not infer
authority from an application's package name or silently elevate privileges.

Re-read this file after context compaction or session recovery. Preserve
unrelated work. Git commits and publication require the user's
authorization. Keep NFC refactoring separate from behavior changes;
commit coherent verified blocks, not individual editing steps.

## Design and Ownership

Read [the architecture](architecture.md) and the affected contracts before
changing a mechanism. Start with the Linux behavior observable by the guest.
Preserve that contract, not the current division into files or processes.
If several paths implement the same rule, fix the shared owner even when
that requires a wider refactor.

Separate resource identity and lifetime from its current representation.
When changing either, test a sequence that keeps a live reference across
the change. Check what the original holder and a new observer should each
see, including on failure. Testing the operations separately is insufficient.

Runtime resource owners define semantics once across native, Base and lazy-SVC
paths. Frontends adapt arguments, descriptors and results; they must not duplicate
filesystem, policy, lifecycle or namespace implementations. Ordinary native IO
must remain direct. Preserve guest signal semantics. An inner runtime is an
ordinary Linux program to its host; neither side may rely on recognizing the other.

At every nesting level, guest seccomp governs guest requests; host policy
governs the syscalls Shroot actually makes. Preserve real host denials, but
do not issue or require a matching host syscall just to test whether a local
guest operation would have been denied. The launcher supplies a Lazy-compatible
environment.

Implement guest behavior using mechanisms available on Android under app UID,
shell UID 2000, or both. Prefer one implementation across both identities and
ordinary ARM64 Linux. Add a distinct execution path only for a real capability
difference on supported Android hosts, including kernel capabilities. Select
by capability, not by UID or OS name. Do not add a Linux-only guest execution
path merely because the host permits it.

The public C management API starts the native runtime out of process. Do not
load its syscall adapter or process-global supervision into an embedding host.
Runtime thread topology and filesystem-worker readiness belong to the existing
supervisor owner, not public thread-start functions. Keep library callers' signal,
descriptor, environment and identity ownership explicit.

Keep host integration optional and capability-scoped. Runtime tasks and storage
retain their launch identity. Android APK packaging, authorization and UI belong
to the integrating application. Logical guest separation is not a security
boundary for hostile code; independent Android UIDs supply an outer sandbox.

## Performance

Trace stops, wakes and RPCs to the guest operation and its callers. Before
tuning the exchange, ask which part the guest can complete locally. Prove
eligibility by resource identity, lifetime and guest semantics, not by
program or path name. If the proof can go stale, revalidate or use the
authoritative path. Exercise both paths.

Measure end-to-end CPU and latency including helpers. If a fast path defers
work, measure how the later operation scales. Compare equivalent visibility
and durability guarantees; fewer supervisor events alone do not establish a win.

## Compatibility

Linux 5.4 is the minimum supported kernel. Record newer dependencies, including
flags, ioctls and required semantics, with their owner, fallback or explicit
error and coverage in [kernel compatibility](kernel-compatibility.md).
Version numbers and headers alone do not prove permission or required semantics.

Storage family 17 and later supported revisions preserve installed environments,
identities and source dependencies. Runtime version, storage family, metadata
revision and image import identity are independent. Never bump persisted formats
for runtime tuning. Metadata upgrades belong to exclusive storage admission,
not syscall paths. Unknown newer revisions fail without deletion.

## Verification

Build hosts are Linux and Android/Termux. Windows users use Linux tools in WSL2;
do not add native Windows CI jobs or build prerequisites.

When fixing a defect, audit analogous entry points, executors, lifecycle and
failure paths across the owning mechanism. Add focused regression tests using
the shared fixtures. Report unverified paths; a single successful reproduction
is not proof of general correctness.

Treat each previously passing assertion as a regression if it fails, even
within an already failing test or distribution workload. Compare good and bad
runtimes with the same guest data, executor and host. Test persistent-state
changes independently. Identify the first bad change or report the verified
bounds. Explain why the available coverage missed it.

For shared SVC changes, exercise the
affected semantics through both Base and lazy SVC; for a lazy-specific assertion
verify that the call actually used lazy entry. Recheck the original workload.

Run only one qualification workload at a time on a phone, including across
sessions and nesting levels. For defects exposed by nesting, reduce the
failure to a single-runtime regression where possible. Verify the same
assertions before and after the fix at one level, then qualify the fix at
the depth that exposed it.

Keep host component, runtime and real-application tests distinct. Reuse assertions
across transport adapters and identities. Retain native controls and sandbox
policy. Do not weaken assertions, enlarge application timeouts or silently skip
unsupported operations to make a test pass. Record runtime identity, host kernel,
page size and capabilities. Test in disposable stores and clean their owned
processes and files. Never reboot a device without immediate user confirmation.

Write Shroot unit tests and their behavioral assertions in C. Use Python to
prepare fixtures, launch them and collect results, not to implement a substitute
guest workload. Tests of the Python harness itself are transport checks.

Nesting depth belongs to the test runner. Do not pass it to a fixture to
select code paths, expected results, iteration counts or protocol timeouts.
Distinguish a timeout being tested from the watchdog observing the test.

## Documentation and Editing

Maintain documentation about current behavior, limitations, ownership and usage;
keep experiment chronology in artifacts and Git. Release notes own versioned
changes. Use current public names in command examples, download links and test
guides; link to tagged instructions rather than repeating retired commands.
Keep host-independent probes and engine contracts here. ShrootKit owns
distribution recipes and their installer tests; MagicDesk owns Android integration
and device qualification. Keep focused runtime regressions here. Building
Shroot and running its native suite must not require another checkout.
Document observable application behavior, not external test infrastructure.
All substantive source edits use apply_patch; mechanical relocation or
bulk path rewrites may use appropriate tooling.
