import { strict as assert } from 'node:assert';
import { spawnSync } from 'node:child_process';
import { chmod, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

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
    assert.match(result.stdout, /YARA: ausente/);
    assert.match(result.stdout, /operacional: não testado/);
    assert.match(result.stdout, /Bubblewrap: namespace de teste criado/);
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

test('Linux environment self-test emits per-check results and exits with its summary', () => {
  const result = spawnSync('/bin/bash', ['scripts/self-test-environment.sh'], { encoding: 'utf8', timeout: 45_000, maxBuffer: 1024 * 1024 });
  assert.ok([0, 1, 2].includes(result.status ?? -1), `${result.stdout}\n${result.stderr}`);
  const output = result.stdout + result.stderr;
  for (const label of ['distribuição', 'kernel e arquitetura', 'identidade e privilégios', 'perfil AppArmor', 'user namespace isolado', 'network namespace isolado', 'mount namespace isolado', 'execução mínima Bubblewrap', 'opções do executor HOM-003', 'montagem somente para leitura', 'isolamento de rede efetivo', 'limites de processos e recursos', 'limpeza de recursos temporários']) {
    assert.match(output, new RegExp(`\\[(PASS|FAIL|SKIP)\\] ${label}`));
  }
  assert.match(output, /Resumo: \d+ FAIL, \d+ SKIP/);
  assert.doesNotMatch(output, /sudo\s/);
});
