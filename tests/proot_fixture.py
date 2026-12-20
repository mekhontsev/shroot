"""Stage the installed Termux PRoot under the selected fixture identity."""

ASSETS = ('bin/proot', 'libexec/proot/loader', 'libexec/proot/loader32',
          'lib/libtalloc.so.2', 'lib/libandroid-shmem.so')


def stage(suite, source_prefix):
    prefix = suite.base + '/proot-tools'
    suite.command(['mkdir', '-p', prefix + '/tmp'])
    hashes = {}
    for name in ASSETS:
        source = source_prefix / name
        target = prefix + '/' + source.name
        hashes[name] = suite.stage_binary(source, target)
    native = suite.executor.native_path
    invocation = ['env', '-i', 'PATH=/system/bin', 'LD_LIBRARY_PATH=' + prefix,
                  'PROOT_TMP_DIR=' + prefix + '/tmp', 'PROOT_LOADER=' + native(prefix + '/loader'),
                  'PROOT_LOADER_32=' + native(prefix + '/loader32'), native(prefix + '/proot')]
    suite.report['proot'] = {
        'version': suite.command(invocation + ['--version'], quiet=True).strip(),
        'hashes': hashes, 'uid': suite.executor.uid, 'guestIdentity': 'fake-root',
        'environment': 'clean; no PROOT_NO_SECCOMP or preload',
    }
    return invocation
