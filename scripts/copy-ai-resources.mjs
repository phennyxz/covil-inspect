import { cp, mkdir } from 'node:fs/promises';
await mkdir('dist/src/ai/resources', { recursive: true });
await cp('src/ai/resources', 'dist/src/ai/resources', { recursive: true });
