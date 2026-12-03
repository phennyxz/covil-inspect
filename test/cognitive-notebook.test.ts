import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { test } from 'node:test';

test('Colab cognitive notebook has three execution cells and stays synthetic-only, loopback-bound and opt-in for model downloads', () => {
  const notebook = JSON.parse(readFileSync('notebooks/hom004-cognitive-colab.ipynb', 'utf8')) as { nbformat: number; cells: Array<{ cell_type: string; source: string[] }> };
  assert.equal(notebook.nbformat, 4);
  assert.equal(notebook.cells.filter(cell => cell.cell_type === 'code').length, 3);
  const source = `${notebook.cells.flatMap(cell => cell.source).join('\n')}\n${readFileSync('scripts/colab_ollama_runtime.py', 'utf8')}`;
  assert.ok(source.includes('test/cognitive/cases.json'));
  assert.ok(source.includes('scripts/run-cognitive-battery.mjs'));
  assert.ok(source.includes('OLLAMA_HOST'));
  assert.ok(source.includes('127.0.0.1:11434'));
  assert.ok(source.includes('ALLOW_MODEL_DOWNLOAD = False'));
  assert.ok(source.includes('[OLLAMA, "pull", MODEL]'));
  assert.ok(source.includes('providerIdentity') && source.includes('digest'));
  assert.ok(source.includes('commit') && source.includes('durationMs'));
  assert.ok(source.includes('files.download'));
  assert.ok(source.includes('GPU_MODE = "auto"'));
  assert.ok(source.includes('procedural-staged'));
  assert.ok(source.includes('OLLAMA_RELEASE_MANIFEST_SHA256'));
  assert.ok(source.includes('OLLAMA_RELEASE_ASSET_SHA256'));
  assert.ok(source.includes('9f41f175fc86149112000b8d02c94beb2cb967cfb535880034dd2597ab8e96aa'));
  assert.ok(source.includes('8eb99f9dd91c82f4c51a2c891415bfbdf07bd43f627d82514c47dfd613d2070f'));
  assert.ok(source.includes('ollama-linux-amd64.tar.zst'));
  assert.ok(source.includes('verify_release_checksum_manifest'));
  assert.ok(source.includes('extract_verified_ollama_archive'));
  assert.ok(source.includes('publish_ollama_installation'));
  assert.equal(source.includes('OLLAMA_VERSION":OLLAMA_VERSION_PIN'), false, 'a Git tag must not be passed as the download service version parameter');
  assert.ok(source.includes('OLLAMA_VERSION_PIN'));
  assert.ok(source.includes('OLLAMA_VERSION.lstrip("v") != OLLAMA_VERSION_TEXT'));
  assert.ok(source.includes('nvidia-smi não instalado/disponível'));
  assert.ok(source.includes('gpuDiagnostics'));
  assert.equal(source.includes('https://ollama.com/install.sh'), false, 'must not execute the mutable remote install script');
  for (const tag of ['qwen2.5-coder:1.5b', 'qwen3.5:4b', 'qwen2.5-coder:7b', 'qwen3:8b']) assert.ok(source.includes(tag));
  assert.ok(source.includes('COVIL_COGNITIVE_REPORT_PATH'));
  assert.ok(source.includes('COVIL_COGNITIVE_RUN_ID'));
  assert.ok(source.includes('ollama-release-dependencies.log'));
  assert.ok(source.includes('prepare_installer_dependencies'));
  assert.ok(source.includes('inspect_listeners'));
  assert.ok(source.includes('ensure_loopback_server'));
  assert.ok(source.includes('ProxyHandler({})'));
  assert.ok(source.includes('covil-hom004-cognitive-report-{RUN_ID}.json'));
  assert.ok(source.includes('stdout=stdout_file'));
  assert.ok(source.includes('report.get("runId") != RUN_ID'));
  assert.ok(source.includes('covil-hom004-cognitive-current.json'));
  assert.equal(source.includes('stdout=subprocess.PIPE, stderr=subprocess.PIPE'), false, 'runner stdout must not block on an unread pipe');
  for (const forbidden of ['0.0.0.0', 'ngrok', 'cloudflared', 'localtunnel', 'GOOGLE_APPLICATION_CREDENTIALS', 'OLLAMA_API_KEY']) {
    assert.equal(source.toLowerCase().includes(forbidden.toLowerCase()), false, `notebook must not contain ${forbidden}`);
  }
});

test('Colab Ollama runtime preflights dependencies, verifies IPv4/IPv6 binds and reuses only a proven loopback server', () => {
  const script = String.raw`
import ipaddress, os, pathlib, subprocess, sys, tempfile
sys.dont_write_bytecode=True
sys.path.insert(0, 'scripts')
import colab_ollama_runtime as r

with tempfile.TemporaryDirectory() as td:
    root=pathlib.Path(td); available=set(r.REQUIRED_INSTALLER_COMMANDS)-{'zstd'}; calls=[]
    def which(name): return '/bin/'+name if name in available else None
    def runner(args, **kwargs):
        calls.append(args)
        if args[1:2] == ['install']:
            available.add('zstd')
        return subprocess.CompletedProcess(args, 0, 'out', 'err')
    prepared=r.prepare_installer_dependencies(log_path=root/'deps.log', which=which, geteuid=lambda:0, runner=runner)
    assert prepared['missing']==['zstd'] and prepared['installed']==['zstd']
    assert calls==[['apt-get','update','-qq'],['apt-get','install','-y','--no-install-recommends','zstd']]
    assert (root/'deps.log').stat().st_mode & 0o777 == 0o600
    assert 'stdout' in (root/'deps.log').read_text() and 'stderr' in (root/'deps.log').read_text()

    calls.clear()
    try:
        r.prepare_installer_dependencies(log_path=root/'no-root.log', which=lambda n: None if n=='zstd' else '/bin/'+n, geteuid=lambda:1000, runner=runner)
        raise AssertionError('non-root should not install')
    except r.RuntimeSetupError as e:
        assert 'No package-manager command was run' in str(e) and not calls

    def proc_addr(address, family):
        packed=ipaddress.ip_address(address).packed
        if family=='ipv4': return packed[::-1].hex().upper()
        return b''.join(packed[i:i+4][::-1] for i in range(0,16,4)).hex().upper()
    header=' sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n'
    def row(address, family):
        return ' 0: '+proc_addr(address,family)+':2CAA 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 1\n'
    def tables(rows4='', rows6=''):
        d=root/'proc'; d.mkdir(exist_ok=True)
        (d/'tcp').write_text(header+rows4); (d/'tcp6').write_text(header+rows6)
        return d
    for family, address in [('ipv4','127.0.0.1'),('ipv6','::1')]:
        d=tables(row(address,family) if family=='ipv4' else '', row(address,family) if family=='ipv6' else '')
        result=r.inspect_listeners(d)
        assert result['state']=='safe' and result['listeners'][0]['loopback']
    for family, address in [('ipv4','0.0.0.0'),('ipv4','192.0.2.7'),('ipv6','::'),('ipv6','2001:db8::7')]:
        d=tables(row(address,family) if family=='ipv4' else '', row(address,family) if family=='ipv6' else '')
        result=r.inspect_listeners(d)
        assert result['state']=='unsafe', (family,address,result)
    d=tables(row('127.0.0.1','ipv4'),row('::','ipv6'))
    assert r.inspect_listeners(d)['state']=='unsafe', 'all listeners must be checked, not only the first safe bind'

    started=[]
    safe={'state':'safe','host':'http://127.0.0.1:11434','listeners':[{'address':'127.0.0.1'}]}
    a=r.ensure_loopback_server(inspect=lambda:safe, health_check=lambda host:host==safe['host'], start_process=lambda host:started.append(host), attempts=1, sleeper=lambda _:None)
    b=r.ensure_loopback_server(inspect=lambda:safe, health_check=lambda host:True, start_process=lambda host:started.append(host), attempts=1, sleeper=lambda _:None, process=a['process'])
    assert a['reused'] and b['reused'] and not started, 'repeated init must reuse a safe listener without spawning'
    launches=[]; states=iter([{'state':'absent'},safe])
    result=r.ensure_loopback_server(inspect=lambda:next(states), health_check=lambda _:True, start_process=lambda host: launches.append(host) or object(), attempts=2, sleeper=lambda _:None)
    assert len(launches)==1 and result['host']==safe['host']
    try:
        r.ensure_loopback_server(inspect=lambda:{'state':'absent'}, health_check=lambda _:False,
            start_process=lambda _:(_ for _ in ()).throw(FileNotFoundError('ollama missing')), attempts=1, sleeper=lambda _:None)
        raise AssertionError('failed child start must be diagnosed')
    except r.RuntimeSetupError as e:
        assert 'Could not start Ollama subprocess' in str(e) and 'FileNotFoundError' in str(e)
    class Exited:
        def poll(self): return 23
    blocked_launches=[]
    try:
        r.ensure_loopback_server(inspect=lambda:safe, health_check=lambda _:False,
            start_process=lambda host:blocked_launches.append(host), process=Exited(), attempts=1, sleeper=lambda _:None)
        raise AssertionError('a safe existing listener without Ollama API must not trigger another process')
    except r.RuntimeSetupError as e:
        assert 'não iniciarei outro servidor' in str(e) and not blocked_launches
    try:
        r.ensure_loopback_server(inspect=lambda:{'state':'absent'}, health_check=lambda _:False,
            start_process=lambda _:Exited(), attempts=2, sleeper=lambda _:None)
        raise AssertionError('nonzero child exit must be diagnosed')
    except r.RuntimeSetupError as e:
        assert 'exited with code 23' in str(e)

    log=root/'failure.log'
    try:
        r.run_logged_command(['fake-tool','--version'],log_path=log,runner=lambda *a,**kw:subprocess.CompletedProcess(a[0],17,'out-marker','stderr-marker'))
        raise AssertionError('nonzero process must fail')
    except r.RuntimeSetupError as e:
        assert 'code 17' in str(e) and str(log) in str(e)
        assert 'out-marker' in log.read_text() and 'stderr-marker' in log.read_text()
print('Colab Ollama runtime regressions: PASS')
`;
  execFileSync('python3', ['-c', script], { encoding: 'utf8' });
});

test('Ollama release manifest pins the official amd64 asset and extraction refuses unverified bytes', () => {
  const script = String.raw`
import hashlib, os, pathlib, subprocess, sys, tempfile
sys.dont_write_bytecode=True
sys.path.insert(0,'scripts')
import colab_ollama_runtime as r
with tempfile.TemporaryDirectory() as td:
    digest='a'*64
    manifest=f'{digest}  ./ollama-linux-amd64.tar.zst\n'.encode()
    manifest_hash=hashlib.sha256(manifest).hexdigest()
    assert r.verify_release_checksum_manifest(manifest,asset_name='ollama-linux-amd64.tar.zst',
        expected_manifest_sha256=manifest_hash,expected_asset_sha256=digest)==digest
    for bad in (b'bad',manifest.replace(digest.encode(),b'b'*64)):
        try:
            r.verify_release_checksum_manifest(bad,asset_name='ollama-linux-amd64.tar.zst',
                expected_manifest_sha256=manifest_hash,expected_asset_sha256=digest)
            raise AssertionError('invalid checksum manifest accepted')
        except r.RuntimeSetupError: pass
    archive=pathlib.Path(td)/'asset.tar.zst'; archive.write_bytes(b'not-the-pinned-asset')
    calls=[]
    try:
        r.extract_verified_ollama_archive(archive,pathlib.Path(td)/'stage',expected_sha256=digest,
            log_path=pathlib.Path(td)/'extract.log',popen=lambda *a,**kw:calls.append(a))
        raise AssertionError('unverified archive extracted')
    except r.RuntimeSetupError as e:
        assert 'was not extracted' in str(e) and not calls
    stage=pathlib.Path(td)/'prepared'; (stage/'bin').mkdir(parents=True); (stage/'lib/ollama').mkdir(parents=True)
    binary=stage/'bin/ollama'; binary.write_text('#!/bin/sh\nexit 0\n'); binary.chmod(0o755)
    target=r.publish_ollama_installation(stage,pathlib.Path(td)/'install-root')
    assert target.is_file() and os.access(target,os.X_OK) and (pathlib.Path(td)/'install-root/lib/ollama').is_dir()
    try:
        r.publish_ollama_installation(stage,pathlib.Path(td)/'install-root')
        raise AssertionError('existing installation was overwritten')
    except r.RuntimeSetupError as e:
        assert 'Refusing to replace' in str(e)
print('Ollama pinned release integrity regressions: PASS')
`;
  execFileSync('python3', ['-c', script], { encoding: 'utf8' });
});
