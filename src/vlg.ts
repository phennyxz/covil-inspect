import { Ajv2020 } from 'ajv/dist/2020.js';
import schema from './schemas/vlg.schema.json' with { type: 'json' };
import { InvalidSdp, strictJson, type ValidSdp } from './sdp.js';

export class InvalidVlg extends Error {}
interface Manifest { entry: string; capabilities: { required: string[]; optional: string[] } }
const validate = new Ajv2020({ strict: false }).compile(schema);

export function validateVlg(sdp: ValidSdp): void {
  if (sdp.manifest.kind !== 'game' || !sdp.manifest.profiles?.some(profile => profile.id === 'org.covil.runtime' && profile.version === '0.1')) throw new InvalidVlg('Missing COVIL profile');
  const bytes = sdp.files.get('manifest.json');
  if (!bytes) throw new InvalidVlg('Missing game manifest');
  let value: unknown;
  try { value = strictJson(bytes); } catch (error) { if (error instanceof InvalidSdp) throw new InvalidVlg('Invalid game manifest JSON'); throw error; }
  if (!validate(value)) throw new InvalidVlg('Invalid game manifest');
  const manifest = value as unknown as Manifest;
  const parts = manifest.entry.split('/');
  if (parts.some(part => !part || part === '.' || part === '..') || !sdp.files.has(manifest.entry)) throw new InvalidVlg('Invalid HTML entrypoint');
  const required = new Set(manifest.capabilities.required);
  if (manifest.capabilities.optional.some(capability => required.has(capability))) throw new InvalidVlg('Capabilities overlap');
}
