#!/usr/bin/env node
import { readFile } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { resolve } from 'node:path';
import { vertexConfigurationFromEnvironment } from '../dist/src/ai/pipeline.js';

const configPath = resolve(process.env.COVIL_INSPECT_VERTEX_CONFIG ?? '.vertex.local.json');
const raw = JSON.parse(await readFile(configPath, 'utf8'));
if (!raw || typeof raw !== 'object' || Array.isArray(raw) || Object.keys(raw).some(key => !['project', 'location', 'model'].includes(key))) {
  throw new TypeError('vertex_config_must_contain_only_project_location_model');
}
const configEnv = {
  COVIL_GEMINI_PROJECT: raw.project,
  COVIL_GEMINI_LOCATION: raw.location,
  COVIL_GEMINI_MODEL: raw.model,
};
vertexConfigurationFromEnvironment(configEnv);

const separator = process.argv.indexOf('--');
const command = separator < 0 ? [] : process.argv.slice(separator + 1);
if (command.length === 0) throw new Error('usage: node scripts/with-vertex-config.mjs -- COMMAND [ARG...]');
const child = spawn(command[0], command.slice(1), { shell: false, stdio: 'inherit', env: { ...process.env, ...configEnv } });
child.once('error', error => { process.stderr.write(`vertex_config_command_failed:${error.name}\n`); process.exitCode = 127; });
child.once('exit', (code, signal) => { process.exitCode = code ?? (signal ? 128 : 1); });
