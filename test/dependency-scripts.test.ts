import { strict as assert } from 'node:assert';
import { spawnSync } from 'node:child_process';
import { chmod, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { EXECUTOR_NPROC_DEFAULT, EXECUTOR_NPROC_MAX, EXECUTOR_NPROC_MIN, processResourceLimits } from '../src/deterministic/resource-limits.js';

test('executor and version probes share validated operator resource limits', () => {
  const defaults = processResourceLimits('clamav', 'scan', {});
  const probe = processResourceLimits('clamav', 'probe', {});
  assert.equal(defaults.valid, true);
  assert.equal(probe.valid, true);
  if (!defaults.valid || !probe.valid) return;
  assert.equal(defaults.limits.nproc, 2048);
  assert.equal(defaults.limits.addressSpaceBytes, probe.limits.addressSpaceBytes);
  assert.equal(defaults.limits.nproc, probe.limits.nproc);
  assert.equal(defaults.limits.cpuSeconds, 120);
  assert.equal(probe.limits.cpuSeconds, 10);

  const configured = processResourceLimits('retirejs', 'scan', { COVIL_EXECUTOR_NPROC: '512' });
  assert.equal(configured.valid, true);
  if (configured.valid) assert.equal(configured.limits.nproc, 512);
  const configuredMax = processResourceLimits('retirejs', 'probe', { COVIL_EXECUTOR_NPROC: String(EXECUTOR_NPROC_MAX) });
  assert.equal(configuredMax.valid, true);
  if (configuredMax.valid) assert.equal(configuredMax.limits.nproc, EXECUTOR_NPROC_MAX);
  for (const value of ['0', String(EXECUTOR_NPROC_MIN - 1), String(EXECUTOR_NPROC_MAX + 1), '512x', '1.5']) {
    assert.equal(processResourceLimits('yara', 'probe', { COVIL_EXECUTOR_NPROC: value }).valid, false);
  }
  assert.equal(EXECUTOR_NPROC_DEFAULT, 2048);
});

test('installer default is only a plan and never invokes apt-get', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'inspect-scripts-'));
  try {
    const marker = join(dir, 'called');
    await writeFile(join(dir, 'apt-cache'), '#!/bin/sh\nif [ "$2" = yara ]; then printf "  Candidate: 4.5.0-1\\n"; else printf "  Candidate: 1.5.4-1\\n"; fi\n', { mode: 0o755 });
    await writeFile(join(dir, 'apt-get'), `#!/bin/sh\nprintf called > '${marker}'\n`, { mode: 0o755 });
    const result = spawnSync('/bin/bash', ['scripts/install-dependencies.sh', 'clamav'], { encoding: 'utf8', env: { PATH: `${dir}:/usr/bin:/bin` } });
    // Non-Ubuntu systems are refused before planning; neither path may install anything.
    assert.ok(result.status === 0 || result.status === 1);
    await assert.rejects(readFile(marker), { code: 'ENOENT' });
    const yara = spawnSync('/bin/bash', ['scripts/install-dependencies.sh', 'yara'], { encoding: 'utf8', env: { PATH: `${dir}:/usr/bin:/bin` } });
    assert.ok(yara.status === 0 || yara.status === 1);
    await assert.rejects(readFile(marker), { code: 'ENOENT' });
    const invalid = spawnSync('/bin/bash', ['scripts/install-dependencies.sh', '--apply', 'unknown'], { encoding: 'utf8', env: { PATH: `${dir}:/usr/bin:/bin` } });
    assert.equal(invalid.status, 1);
    await assert.rejects(readFile(marker), { code: 'ENOENT' });
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('diagnostic reports absent tools and incomplete status without installing', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'inspect-check-'));
  try {
    for (const name of ['uname', 'timeout', 'head']) await symlink(`/usr/bin/${name}`, join(dir, name));
    for (const name of ['node', 'npm', 'bwrap', 'prlimit']) {
      const path = join(dir, name);
      await writeFile(path, '#!/bin/sh\nprintf "22.23.2\\n"\n'); await chmod(path, 0o755);
    }
    const result = spawnSync('/bin/bash', ['scripts/check-dependencies.sh'], { encoding: 'utf8', env: { PATH: dir } });
    assert.equal(result.status, 2);
    assert.match(result.stdout, /ClamAV: ausente/);
    assert.match(result.stdout, /Semgrep: (?:CA bundle ausente\/inacessível|bundle público de CAs do sistema presente e legível)/);
    assert.match(result.stdout, /YARA: ausente/);
    assert.match(result.stdout, /operacional: não testado/);
    assert.match(result.stdout, /Bubblewrap: namespace de teste criado/);
    assert.doesNotMatch(result.stdout, /Gitleaks: proveniência das regras embutidas validada/);
    const dependencyCheck = await readFile('scripts/check-dependencies.sh', 'utf8');
    assert.match(dependencyCheck, /Semgrep: CA bundle ausente\/inacessível.*inicialização nativa indisponível/);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('new tool install plans never invoke an installer and reject unsupported application paths', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'inspect-plan-'));
  try {
    const marker = join(dir, 'apt-called');
    await writeFile(join(dir, 'apt-cache'), '#!/bin/sh\ncase "$2" in osv-scanner) v=2.7.1-1;; gitleaks) v=8.30.1-1;; *) v=1;; esac\nprintf "  Candidate: %s\\n" "$v"\n', { mode: 0o755 });
    await writeFile(join(dir, 'apt-get'), `#!/bin/sh\nprintf called > '${marker}'\n`, { mode: 0o755 });
    for (const tool of ['osv-scanner', 'gitleaks', 'retirejs', 'semgrep']) {
      const result = spawnSync('/bin/bash', ['scripts/install-dependencies.sh', tool], { encoding: 'utf8', env: { PATH: `${dir}:/usr/bin:/bin` } });
      assert.ok(result.status === 0 || result.status === 1 || result.status === 2, `${tool}: ${result.stderr}`);
      assert.ok((result.stdout + result.stderr).includes(tool));
      await assert.rejects(readFile(marker), { code: 'ENOENT' });
    }
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('OSV and Gitleaks plans prefer fixed APT versions and otherwise show official release fallback without downloads', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'inspect-release-plan-'));
  try {
    const marker = join(dir, 'side-effect');
    await writeFile(join(dir, 'apt-cache'), '#!/bin/sh\ncase "$2" in osv-scanner) v=0;; gitleaks) v=8.16.0-1ubuntu0.24.04.3;; esac\nprintf "  Candidate: %s\\n" "$v"\n', { mode: 0o755 });
    await writeFile(join(dir, 'apt-get'), `#!/bin/sh\nprintf apt > '${marker}'\n`, { mode: 0o755 });
    await writeFile(join(dir, 'curl'), `#!/bin/sh\nprintf download > '${marker}'\n`, { mode: 0o755 });
    for (const [tool, expectedRelease] of ([
      ['osv-scanner', 'google/osv-scanner/releases/tag/v2.7.1'],
      ['gitleaks', 'gitleaks/gitleaks/releases/tag/v8.30.1'],
    ] as const)) {
      const result = spawnSync('/bin/bash', ['scripts/install-dependencies.sh', tool], {
        encoding: 'utf8', env: { PATH: `${dir}:/usr/bin:/bin` },
      });
      assert.equal(result.status, 0, `${tool}: ${result.stdout}\n${result.stderr}`);
      assert.ok(result.stdout.includes(expectedRelease) || result.stdout.includes('já está instalado'));
      assert.match(result.stdout, /Candidato APT incompatível|versão compatível/);
      await assert.rejects(readFile(marker), { code: 'ENOENT' });
    }
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('Semgrep Python lock pins the full PyPI wheel set and installer is offline/root-protected', async () => {
  const record = JSON.parse(await readFile('requirements/semgrep-py312-linux-x86_64.lock.json', 'utf8')) as {
    schema: string; target: { python: string; platform: string }; packages: Array<{ name: string; version: string; filename: string; sha256: string; url: string; license: string }>;
  };
  const lock = await readFile('requirements/semgrep-py312-linux-x86_64.lock', 'utf8');
  const installer = await readFile('scripts/install-dependencies.sh', 'utf8');
  const helper = await readFile('scripts/semgrep-wheelhouse.py', 'utf8');
  assert.equal(record.schema, 'covil-semgrep-wheel-lock-v1');
  assert.deepEqual(record.target, { python: '3.12', platform: 'linux-x86_64', distribution: 'Ubuntu 24.04' });
  assert.equal(record.packages.length, 67);
  assert.equal(record.packages.find(item => item.name === 'semgrep')?.version, '1.187.0');
  assert.equal(new Set(record.packages.map(item => item.name)).size, record.packages.length);
  for (const item of record.packages) {
    assert.match(item.sha256, /^[a-f0-9]{64}$/);
    assert.match(item.url, /^https:\/\/files\.pythonhosted\.org\//);
    assert.ok(item.license.length > 0);
    const lockLines = lock.split('\n');
    const lockIndex = lockLines.indexOf(`${item.name}==${item.version} \\`);
    assert.ok(lockIndex >= 0, `${item.name} is missing from the requirements lock`);
    assert.equal(lockLines[lockIndex + 1], `    --hash=sha256:${item.sha256}`);
  }
  assert.match(helper, /https:\/\/pypi\.org\/pypi\/\{name\}\/\{version\}\/json/);
  assert.match(helper, /digests.*sha256/s);
  assert.match(installer, /--no-index --no-deps --require-hashes/);
  assert.match(installer, /\/usr\/lib\/covil-inspect\/semgrep-1\.187\.0/);
  assert.match(installer, /\/usr\/bin\/semgrep/);
  assert.match(installer, /chown -R root:root/);
  assert.match(installer, /chmod -R go-w/);
  assert.match(installer, /\|\| semgrep_installed_compatible;/);
  assert.match(installer, /semgrep_protected \|\| \[\[ -n "\$\(dpkg_owner "\$semgrep_wrapper" \|\| true\)" \]\]/);
  assert.match(installer, /Execute como usuário comum; o instalador solicita sudo somente para a etapa offline/);
  assert.doesNotMatch(installer, /break-system-packages/);
});

test('Semgrep default plan does not download wheels or create a virtual environment', () => {
  const result = spawnSync('/bin/bash', ['scripts/install-dependencies.sh', 'semgrep'], { encoding: 'utf8' });
  assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
  if (/já está instalado na versão compatível/.test(result.stdout)) {
    assert.match(result.stdout, /nenhuma alteração necessária/);
  } else {
    assert.match(result.stdout, /Plano apenas/);
    assert.match(result.stdout, /67 wheels/);
  }
  assert.doesNotMatch(result.stdout, /Downloading|Installing collected|Criando venv/);
});

test('Linux environment self-test emits per-check results and exits with its summary', () => {
  const result = spawnSync('/bin/bash', ['scripts/self-test-environment.sh'], { encoding: 'utf8', timeout: 45_000, maxBuffer: 1024 * 1024 });
  assert.ok([0, 1, 2].includes(result.status ?? -1), `${result.stdout}\n${result.stderr}`);
  const output = result.stdout + result.stderr;
  for (const label of ['distribuição', 'kernel e arquitetura', 'identidade e privilégios', 'perfil AppArmor', 'user namespace isolado', 'network namespace isolado', 'mount namespace isolado', 'execução mínima Bubblewrap', 'opções do executor HOM-003', 'montagem somente para leitura', 'isolamento de rede efetivo', 'limites de processos e recursos', 'limpeza de recursos temporários']) {
    assert.match(output, new RegExp(`\\[(PASS|FAIL|SKIP)\\] ${label}`));
  }
  assert.match(output, /Resumo: \d+ FAIL, \d+ SKIP/);
  assert.match(output, /configuração RLIMIT_NPROC do executor/);
  assert.match(output, /processos e threads atuais do UID/);
  assert.match(output, /RLIMIT_NPROC é compartilhado pelo UID/);
  assert.doesNotMatch(output, /sudo\s/);

  const invalid = spawnSync('/bin/bash', ['scripts/self-test-environment.sh'], { encoding: 'utf8', timeout: 45_000, maxBuffer: 1024 * 1024, env: { ...process.env, COVIL_EXECUTOR_NPROC: '256' } });
  assert.ok([0, 1, 2].includes(invalid.status ?? -1));
  assert.match(invalid.stdout + invalid.stderr, /COVIL_EXECUTOR_NPROC deve ser inteiro entre 512 e 8192/);
});

test('self-test regressions cover bootstrap mounts, read-only proof, network parsing and persistent diagnostics', async () => {
  const script = await readFile('scripts/self-test-environment.sh', 'utf8');
  assert.match(script, /common_args=\(.*--ro-bind \/usr \/usr.*--proc \/proc.*--dev \/dev\)/);
  assert.match(script, /minimal_args=\(--unshare-all "\$\{ns_common\[@\]\}" --setenv LC_ALL C -- \/usr\/bin\/true\)/);
  assert.match(script, /readonly_args=.*SELFTEST_RO_PROBE_STARTED.*exit 73/);
  assert.match(script, /covil_self_test_classify_failure "\$result_code" "\$result_error"/);
  assert.match(script, /exit_code=\$result_code; causa=\$SELFTEST_FAILURE_CAUSE; erro=\$native_error/);
  assert.match(script, /export LC_ALL=C/);
  assert.doesNotMatch(script, /\$\(namespace_failure_cause/);

  const dir = await mkdtemp(join(tmpdir(), 'inspect-self-test-regression-'));
  try {
    const target = join(dir, 'write-probe');
    const shell = String.raw`
      source scripts/self-test-environment-lib.sh
      lo_only=$'Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0'
      with_external=$'Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n eth0: 1 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0'
      if covil_self_test_has_external_interface "$lo_only"; then exit 11; fi
      if ! covil_self_test_has_external_interface "$with_external"; then exit 12; fi
      if covil_self_test_readonly_probe_passed 1 '' "$PROBE_TARGET"; then exit 13; fi
      if ! covil_self_test_readonly_probe_passed 73 'SELFTEST_RO_PROBE_STARTED' "$PROBE_TARGET"; then exit 14; fi
      touch "$PROBE_TARGET"
      if covil_self_test_readonly_probe_passed 73 'SELFTEST_RO_PROBE_STARTED' "$PROBE_TARGET"; then exit 15; fi
      rm "$PROBE_TARGET"
      resource_exhaustion_detected=0 permission_failure_detected=0
      uid_task_count=427 executor_nproc=2048 apparmor_denial_count=0 apparmor_profile=unconfined apparmor_userns_value=0
      covil_self_test_classify_failure 1 'bwrap: Creating new namespace failed: Resource temporarily unavailable'
      [[ $resource_exhaustion_detected == 1 && $permission_failure_detected == 0 && $SELFTEST_FAILURE_CAUSE == *'427'* ]] || exit 16
      resource_exhaustion_detected=0 permission_failure_detected=0
      covil_self_test_classify_failure 1 'permission denied'
      [[ $resource_exhaustion_detected == 0 && $permission_failure_detected == 1 ]] || exit 17
      covil_self_test_classify_failure 2 'unrelated file lookup failed'
      [[ $SELFTEST_FAILURE_CAUSE == *'causa não atribuída a namespace'* ]] || exit 18
      HOME=/home/private-user SELFTEST_TEMP_DIR=/tmp/private-diagnostic-path
      message=$(covil_self_test_sanitize_error '/home/private-user /tmp/private-diagnostic-path diagnostic failure')
      message_size=$(printf %s "$message" | wc -c)
      [[ $message != *'/home/private-user'* && $message != *'/tmp/private-diagnostic-path'* && $message_size -le 240 ]] || exit 19
    `;
    const result = spawnSync('/bin/bash', ['-c', shell], { encoding: 'utf8', env: { ...process.env, PROBE_TARGET: target } });
    assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

 test('integrated setup plan never invokes npm or sudo and rejects unknown options', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'inspect-setup-plan-'));
  try {
    const marker = join(dir, 'called');
    for (const name of ['npm', 'sudo']) await writeFile(join(dir, name), `#!/bin/sh\nprintf called > '${marker}'\nexit 99\n`, { mode: 0o755 });
    const env = { ...process.env, PATH: `${dir}:/usr/bin:/bin` };
    const plan = spawnSync('/bin/bash', ['scripts/setup-local.sh','--plan'], { encoding: 'utf8', env });
    assert.equal(plan.status, 0, plan.stderr);
    assert.match(plan.stdout, /--plan/);
    const invalid = spawnSync('/bin/bash', ['scripts/setup-local.sh', '--unknown'], { encoding: 'utf8', env });
    assert.equal(invalid.status, 2);
    await assert.rejects(readFile(marker), { code: 'ENOENT' });
  } finally { await rm(dir, { recursive: true, force: true }); }
});
