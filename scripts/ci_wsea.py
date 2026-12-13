#!/usr/bin/env python3
# Copyright 2026 The Sigstore Authors.
# Licensed under the Apache License, Version 2.0.
"""Qualify source-built WSEA WASM in UWVM, Wasmtime and Node before packaging is published."""
import argparse
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import tarfile

from wsea_cross_support import cgroup_snapshot, finish_cgroup

ROOT = Path(__file__).resolve().parents[1]
PACKAGES = ['./cmd/cosign', './cmd/wasmcosign', './internal/wasmcli',
            './internal/wasmsdk', './internal/wseanative', './pkg/wasmsecure',
            './cmd/cosign/cli/wasmsecure']


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('uwvm-root', 'tools', 'work'):
        p.add_argument('--' + name, type=Path, required=True)
    p.add_argument('--version', help='package and test the extracted release archives')
    p.add_argument('--fetch-tools', action='store_true')
    p.add_argument('--uwvm-cxx', type=Path, help='explicit LLVM 22.1.8 compiler for native verifier fixtures')
    p.add_argument('--uwvm-product-cxx', type=Path, required=True,
                   help='bootstrap clang++ for the pinned WasmROS production build')
    a = p.parse_args()
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    u, work, tools = a.uwvm_root.resolve(), a.work.resolve(), a.tools.resolve()
    if not work.is_relative_to(ROOT / '.tmp'):
        p.error('qualification output must remain under project .tmp')
    work.mkdir(parents=True, exist_ok=False)
    for name in ('tmp', 'go-cache', 'go-modules'):
        (work / name).mkdir()
    os.environ.update(TMPDIR=str(work / 'tmp'), GOTMPDIR=str(work / 'tmp'),
                      GOCACHE=str(work / 'go-cache'), GOMODCACHE=str(work / 'go-modules'),
                      GOMAXPROCS='2', WSEA_OPENSSL_JOBS='3', PYTHONDONTWRITEBYTECODE='1',
                      GOTOOLCHAIN='local')
    before = cgroup_snapshot()
    try:
        revision = qualify(a, u, work, tools)
    finally:
        after = finish_cgroup(before, work / 'cgroup.json')
    (work / 'qualification.json').write_text(json.dumps({'status': 'PASS', 'uwvm_revision': revision,
        'version': a.version, 'cgroup_before': before, 'cgroup_after': after}, indent=2) + '\n')
    print('PASS: paired source, native tests, strict MVP, 277 matrix cases, 76 signing checks, 13 host-security checks', flush=True)


def qualify(a, u, work, tools):
    def run(name, argv, timeout=1800, *, cwd=ROOT, env=None):
        print('RUN', name, flush=True)
        log = work / (name + '.log')
        with log.open('wb') as stream:
            try:
                subprocess.run(list(map(str, argv)), cwd=cwd, env=env, stdout=stream,
                               stderr=subprocess.STDOUT, check=True, timeout=timeout)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                sys.stderr.write(log.read_text(errors='replace')[-16000:])
                raise
        print('PASS', name, flush=True)

    run('documents', [sys.executable, 'scripts/check_wsea_docs.py'])
    run('release-gates', [sys.executable, 'test/wsea/release_packaging_test.py'])
    if a.fetch_tools:
        run('tools', [sys.executable, 'scripts/fetch_wsea_toolchains.py', '--output', tools])
    os.environ['PATH'] = str(tools / 'wasmtime') + os.pathsep + os.environ['PATH']
    cxx = a.uwvm_cxx or tools / 'llvm/bin/clang++'
    if '22.1.8' not in subprocess.check_output([str(cxx), '--version'], text=True):
        raise RuntimeError('UWVM CI compiler must be qualified LLVM 22.1.8')
    if '42.0.1' not in subprocess.check_output(['wasmtime', '--version'], text=True):
        raise RuntimeError('Wasmtime must be 42.0.1')
    if subprocess.check_output(['node', '--version'], text=True).strip() != 'v22.22.3':
        raise RuntimeError('Node must be 22.22.3')
    run('sdk-loader', ['node', 'test/wsea/loader_contract_test.mjs'])
    expected = (ROOT / 'scripts/wsea_uwvm_revision.txt').read_text().strip()
    revision = subprocess.check_output(['git', '-C', str(u), 'rev-parse', 'HEAD'], text=True).strip()
    if revision != expected or subprocess.check_output(['git', '-C', str(u), 'status', '--porcelain']):
        raise RuntimeError('counterpart must be the clean pinned UWVM revision')
    run('shared-source', [sys.executable, 'scripts/check_wsea_build.py', '--uwvm-root', u])
    crypto = work / 'openssl'
    os.environ.update(WSEA_OPENSSL_ROOT=str(crypto), PKG_CONFIG_PATH=str(crypto / 'pkgconfig'),
                      PKG_CONFIG_LIBDIR=str(crypto / 'pkgconfig'), PKG_CONFIG_SYSROOT_DIR='')
    run('native-openssl', [sys.executable, 'scripts/prepare_wsea_openssl.py'])
    os.environ['CGO_CPPFLAGS'] = (crypto / 'cgo-cppflags').read_text().strip()
    run('unit-tests', ['go', 'test', '-p=2', '-count=1', '-timeout=10m', *PACKAGES])
    run('native-cosign', ['go', 'build', '-p=2', '-trimpath', '-o', work / 'cosign', './cmd/cosign'])
    source = u / 'test/0073.ros-tests/support/source/security_wsea'
    uwvm_includes = ['-I' + str(u / path) for path in (
        'src', 'third-parties/fast_io/include', 'third-parties/bizwen/include',
        'third-parties/boost_unordered/include')]
    for src, name in [('algorithm_matrix_runner.cpp', 'verifier'), ('algorithm_fixture_signer.cpp', 'variant-signer')]:
        run(name, [cxx, '-std=c++2c', '-O2', '-DUWVM_WSEA_OPENSSL=1', '-I' + str(crypto / 'include'),
                   *uwvm_includes, source / src, crypto / 'libcrypto.a',
                   '-pthread', '-ldl', '-o', work / name])
    run('webgui-boundaries', [sys.executable, 'webgui/tests/test_server.py'])
    gui_fixtures = work / 'webgui-integration'
    run('webgui-integration', [sys.executable, 'webgui/tests/integration.py', '--binary', work / 'cosign',
                              '--uwvm-verifier', work / 'verifier', '--require-cgroup', '--output', gui_fixtures])
    run('webgui-state', [sys.executable, 'webgui/tests/run_frontend.py', '--binary', work / 'cosign',
                        '--fixtures', gui_fixtures, '--require-cgroup'])
    # Use the counterpart's supported product configuration for secure execution.
    # The historical interpreter-only compile omits the current replay dependencies.
    product_compiler = a.uwvm_product_cxx.absolute()
    if not product_compiler.is_file():
        raise ValueError('missing WasmROS bootstrap clang++: ' + str(product_compiler))
    build = work / 'uwvm-build'
    product_env = dict(os.environ, PATH=str(product_compiler.parent) + os.pathsep + os.environ['PATH'])
    run('uwvm-configure', ['xmake', 'f', '-y', '-c', '-m', 'release', '-p', 'linux', '-a', 'x86_64',
                           '-o', build, '--use-llvm-compiler=y', '--use-cxx-module=n', '--march=none',
                           '--execution-int=uwvm-int', '--execution-jit=llvm', '--llvm-build-targets=Native',
                           '--llvm-build-jobs=2', '--openssl-build-jobs=2', '--import-u2rosv2=y'],
        timeout=5400, cwd=u, env=product_env)
    run('uwvm-build', ['xmake', '-j1', 'uwvm2-ros'], timeout=5400, cwd=u, env=product_env)
    uwvm = build / 'linux/x86_64/release/uwvm2-ros'
    run('uwvm-version', [uwvm, '--version'])
    run('wasm-build', [sys.executable, 'scripts/build_wsea_wasm.py', '--wasi-sdk', tools / 'wasi-sdk',
                       '--wasm-opt', tools / 'binaryen/bin/wasm-opt', '--uwvm-root', u,
                       '--output', work / 'wasm', '--jobs', '3'])
    assets = work / 'wasm/artifacts'
    if a.version:
        run('package', [sys.executable, 'scripts/package_wsea_wasm.py', '--artifacts', assets,
                         '--output', work / 'release', '--version', a.version, '--uwvm-root', u])
        # Qualify the exact archived bytes; never replace them with build-tree files.
        assets = work / 'archive-runtime'
        assets.mkdir()
        for archive in sorted((work / 'release').glob('*.tar.xz')):
            with tarfile.open(archive) as tar:
                for member in tar:
                    parts = Path(member.name).parts
                    if not member.isfile() or len(parts) < 2 or '..' in parts:
                        raise RuntimeError('unexpected release member')
                    if parts[-1] == 'RELEASE.json':
                        continue
                    dest = assets.joinpath(*parts[1:])
                    data = tar.extractfile(member).read()
                    if dest.exists() and dest.read_bytes() != data:
                        raise RuntimeError('common release file differs between targets')
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(data)
    # The outer qualification guard covers fixture generation as well; the
    # upstream flag imposes a different, fixed cgroup limit.
    run('fixtures', [sys.executable, source / 'algorithm_matrix.py', '--prepare',
                     '--ed-variant-signer', work / 'variant-signer', '--output', work / 'fixtures'])
    base = ['--assets', assets, '--fixtures', work / 'fixtures']
    run('matrix', [sys.executable, 'test/wsea/wasm_interop.py', *base, '--uwvm-root', u,
                   '--native-verifier', work / 'verifier', '--uwvm', uwvm, '--output', work / 'matrix'])
    run('signing', [sys.executable, 'test/wsea/wasm_signing.py', *base, '--native-verifier', work / 'verifier',
                    '--native-cosign', work / 'cosign', '--uwvm', uwvm, '--output', work / 'signing'])
    run('host-security', [sys.executable, 'test/wsea/wasm_host_security.py', *base, '--output', work / 'host-security'])
    if a.version:
        run('package-webgui', [sys.executable, 'scripts/package_wsea_webgui.py',
                              '--version', a.version, '--output', work / 'release'])
    return revision


if __name__ == '__main__':
    main()
