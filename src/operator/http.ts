import { createHash, createPublicKey, randomBytes, randomUUID } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { lstat, readFile } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { remoteProcessingAllowed, DEFAULT_OPERATOR_SETTINGS, OperatorStore, normalizeEd25519PublicKey, type OperatorRunRecord, type OperatorSettings, type OperatorSigningDraft, type OperatorVerificationRecord } from './store.js';
import { OperatorRuntime, type OperatorProgress } from './runtime.js';
import { finalizeExternallySignedOpinionPackage, prepareUnsignedOpinionPackage, verifyOpinionPackage, type OpinionKeyLookup } from '../hom006.js';
import { readQuarantine } from '../receive.js';
import type { IngestionResult } from '../ingest.js';

const MAX_VLG_BYTES = 64 * 1024 * 1024;
const MAX_OPINION_BYTES = 16 * 1024 * 1024;
const MAX_JSON_BYTES = 256 * 1024;
const MANUAL_PATH = resolve(dirname(fileURLToPath(import.meta.url)), '../../../docs/operator-manual.md');

export interface OperatorApplicationOptions { store?: OperatorStore; runtime?: OperatorRuntime; port?: number; openBrowser?: boolean }
export interface OperatorApplication { server: Server; store: OperatorStore; runtime: OperatorRuntime; url: string; close(): Promise<void> }

function safeCode(error: unknown): string {
  return error instanceof Error && /^[a-z][a-z0-9_.:-]{2,100}$/.test(error.message) ? error.message : 'operator_request_failed';
}

function sendJson(response: ServerResponse, status: number, value: unknown): void {
  const bytes = Buffer.from(JSON.stringify(value));
  response.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'content-length': bytes.length,
    'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer' });
  response.end(bytes);
}

async function readBody(request: IncomingMessage, maximum: number): Promise<Buffer> {
  const length = request.headers['content-length'];
  if (length && (!/^\d+$/.test(length) || Number(length) > maximum)) throw new RequestFailure(413, 'request_size_limit');
  const chunks: Buffer[] = []; let total = 0;
  for await (const raw of request) {
    const chunk = Buffer.from(raw as Uint8Array);
    if (chunk.length > maximum - total) throw new RequestFailure(413, 'request_size_limit');
    total += chunk.length; chunks.push(chunk);
  }
  return Buffer.concat(chunks, total);
}

class RequestFailure extends Error { constructor(readonly status: number, message: string) { super(message); } }

function publicRun(record: OperatorRunRecord) {
  const publicRecord = structuredClone(record);
  delete publicRecord.privateSource;
  return publicRecord;
}

function cleanSettings(value: unknown): OperatorSettings {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new RequestFailure(400, 'settings_object_required');
  const row = value as Record<string, unknown>;
  const allowed = new Set(Object.keys(DEFAULT_OPERATOR_SETTINGS));
  if (Object.keys(row).some(key => !allowed.has(key))) throw new RequestFailure(400, 'settings_field_not_allowed');
  const merged = { ...DEFAULT_OPERATOR_SETTINGS, ...row };
  if (typeof merged.remoteProcessingEnabled !== 'boolean') throw new RequestFailure(400, 'remote_processing_setting_invalid');
  for (const key of ['caBaseUrl','vertexProject','vertexLocation','vertexModel','issuerId','issuerName','issuerPublicKeyPem','offlineTrustedPublicKeyPem','offlineTrustedSubjectId'] as const) {
    if (typeof merged[key] !== 'string' || merged[key].length > (key.endsWith('Pem') ? 16_384 : 512) || /\0/.test(merged[key]) || (!key.endsWith('Pem') && /[\r\n]/.test(merged[key]))) throw new RequestFailure(400, 'settings_value_invalid');
    merged[key] = merged[key].trim();
  }
  for (const key of ['requestTimeoutMs','maxWallMs','maxInputTokens','maxOutputTokens','maxTotalOutputTokens','maxGenerationCalls','maxRetries','maxComplementaryAnalyses','maxContextBytes'] as const) {
    if (!Number.isSafeInteger(merged[key]) || merged[key] < 0) throw new RequestFailure(400, 'settings_limit_invalid');
  }
  if (merged.requestTimeoutMs < 1_000 || merged.requestTimeoutMs > 300_000 || merged.maxWallMs < merged.requestTimeoutMs || merged.maxWallMs > 1_800_000 ||
      merged.maxInputTokens < 1_000 || merged.maxInputTokens > 900_000 || merged.maxOutputTokens < 256 || merged.maxOutputTokens > 65_536 ||
      merged.maxTotalOutputTokens < merged.maxOutputTokens || merged.maxTotalOutputTokens > 100_000 || merged.maxGenerationCalls < 1 || merged.maxGenerationCalls > 9 ||
      merged.maxRetries > 2 || merged.maxComplementaryAnalyses > 3 || merged.maxContextBytes < 16_384 || merged.maxContextBytes > 2 * 1024 * 1024) throw new RequestFailure(400, 'settings_limit_out_of_range');
  if (typeof merged.maxEstimatedCostUsd !== 'number' || !Number.isFinite(merged.maxEstimatedCostUsd) || merged.maxEstimatedCostUsd <= 0 || merged.maxEstimatedCostUsd > 5) throw new RequestFailure(400, 'settings_cost_limit_invalid');
  if (merged.caBaseUrl) {
    let url: URL; try { url = new URL(merged.caBaseUrl); } catch { throw new RequestFailure(400, 'ca_url_invalid'); }
    if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) throw new RequestFailure(400, 'ca_url_must_use_https');
  }
  merged.issuerPublicKeyPem = normalizeEd25519PublicKey(merged.issuerPublicKeyPem);
  merged.offlineTrustedPublicKeyPem = normalizeEd25519PublicKey(merged.offlineTrustedPublicKeyPem);
  if (merged.issuerId && !/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(merged.issuerId)) throw new RequestFailure(400, 'issuer_id_invalid');
  return merged;
}

function html(csrf: string, locale: string, nonce: string): string {
  const safeToken = JSON.stringify(csrf).replaceAll('<', '\\u003c');
  const language = locale.toLowerCase().startsWith('en') ? 'en' : 'pt-BR';
  return `<!doctype html><html lang="${language}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>COVIL Inspect</title><style nonce="${nonce}">
:root{font:16px system-ui,sans-serif;color:#17212b;background:#f3f6f8;--blue:#174a76;--line:#d8e0e7}*{box-sizing:border-box}body{margin:0}header{background:#102f4b;color:#fff;padding:1rem max(1rem,calc((100% - 1120px)/2));display:flex;justify-content:space-between;align-items:center;gap:1rem}.header-locale{margin:0;color:#fff}.header-subtle{color:#d7e5f0}main{max-width:1120px;margin:auto;padding:1.25rem}nav,.actions{display:flex;flex-wrap:wrap;gap:.5rem}button,.button{border:0;border-radius:.45rem;background:var(--blue);color:#fff;padding:.65rem .9rem;font:inherit;cursor:pointer}button.secondary{background:#e3ebf2;color:#17354c}button:disabled{opacity:.55;cursor:wait}section{background:#fff;border:1px solid var(--line);border-radius:.75rem;padding:1rem;margin:1rem 0;box-shadow:0 2px 8px #102f4b0c}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(225px,1fr));gap:.7rem}.card{background:#f8fafb;border:1px solid var(--line);padding:.85rem;border-radius:.55rem}label{display:block;font-weight:600;margin:.6rem 0 .25rem}input,textarea,select{font:inherit;max-width:100%;width:100%;padding:.55rem;border:1px solid #aebdc9;border-radius:.35rem}input[type=checkbox]{width:auto}small,.muted{color:#566776}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f3f6f8;padding:.7rem;border-radius:.4rem;max-height:28rem;overflow:auto}.badge{display:inline-block;padding:.2rem .5rem;border-radius:1rem;background:#e6edf3}.hidden{display:none}.warning{border-left:4px solid #bc7b16;padding:.6rem;background:#fff8e8}.error{color:#9a2020}.ok{color:#176b3a}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:.5rem;border-bottom:1px solid var(--line);vertical-align:top}@media(max-width:600px){header{align-items:flex-start;flex-direction:column}main{padding:.7rem}}
</style></head><body><header><div><strong>COVIL Inspect</strong><div><small class="header-subtle">V1 local · ${language === 'en' ? 'version' : 'versão'} 0.0.0</small></div></div><label class="header-locale"><span class="header-subtle">Idioma / Language</span><select id="locale"><option value="pt-BR" ${language === 'pt-BR' ? 'selected' : ''}>Português (Brasil)</option><option value="en" ${language === 'en' ? 'selected' : ''}>English</option></select></label></header>
<main><nav aria-label="Ações principais"><button data-view="new" data-t="newInspection">Nova inspeção</button><button class="secondary" data-view="history" data-t="history">Histórico</button><button class="secondary" data-view="verify" data-t="verify">Verificar parecer</button><button class="secondary" data-view="settings" data-t="settings">Configurações</button><button class="secondary" id="diagnose" data-t="diagnostics">Diagnóstico</button><button class="secondary" data-view="help" data-t="help">Ajuda offline</button></nav>
<section id="overview"><h1 data-t="overview">Visão geral</h1><div id="summary" class="grid"></div><p id="notice" class="muted" data-t="v1Limit">A V1 não possui cobertura suficiente para aprovação automática na cadeia real. Diagnóstico não executa scans nem chamadas Gemini.</p></section>
<section id="view-new"><h2 data-t="newInspection">Nova inspeção</h2><p data-t="selectionNote">Selecione um VLG. Seu conteúdo não será executado.</p><label for="vlg" data-t="package">Pacote VLG</label><input id="vlg" type="file" accept=".vlg,application/zip"><div id="preflight" class="card muted" data-t="preflight">Selecione um arquivo para ver nome e tamanho antes de iniciar.</div><label><input id="remote" type="checkbox"> <span data-t="remoteConsent">Autorizo enviar o conteúdo sanitizado deste VLG ao Gemini/Vertex nesta inspeção (pode gerar cobrança).</span></label><div id="costWarning" class="warning" data-t="costNotice">Sem autorização, nenhuma solicitação cognitiva remota será enviada. Limite configurado: carregar diagnóstico.</div><button id="startInspection" data-t="start">Iniciar inspeção</button><button id="cancelInspection" class="secondary hidden" data-t="cancel">Cancelar inspeção</button><div id="runProgress" aria-live="polite"></div></section>
<section id="view-history" class="hidden"><h2 data-t="history">Histórico de inspeções</h2><button id="refreshHistory" class="secondary" data-t="refresh">Atualizar</button><div id="historyTable"></div><div id="historyDetail"></div></section>
<section id="view-verify" class="hidden"><h2 data-t="verify">Verificar parecer SDP assinado</h2><p data-t="verifyNote">Verificação offline usa somente a chave pública explicitamente configurada. Se uma URL CA estiver configurada, a consulta online ocorre ao verificar.</p><label data-t="opinionFile">Pacote de parecer .sdp</label><input id="opinionFile" type="file" accept=".sdp,application/octet-stream"><label data-t="originalOptional">VLG original (opcional)</label><input id="originalFile" type="file" accept=".vlg,application/zip"><button id="verifyButton" data-t="verify">Verificar parecer</button><pre id="verificationResult"></pre><div id="verificationHistory"></div></section>
<section id="view-settings" class="hidden"><h2 data-t="settings">Configurações</h2><p class="warning" data-t="settingsPrivacy">Credenciais ADC não são lidas nem exibidas. O processamento remoto exige autorização por inspeção. A política do ambiente prevalece.</p><label><input id="remoteProcessingEnabled" type="checkbox"> <span data-t="remotePreference">Permitir processamento remoto (Gemini/Vertex)</span></label><div class="grid"><div><label data-t="caUrl">URL base HTTPS do COVIL CA</label><input id="caBaseUrl" type="url"></div><div><label data-t="caProbeKey">Chave pública ou Key ID para consulta</label><select id="caProbeFormat"><option value="auto" data-t="keyAuto">Automático</option><option value="pem">PEM</option><option value="hex" data-t="keyHex">Chave pública hexadecimal</option><option value="base64url">Base64URL</option><option value="fingerprint">Fingerprint SHA-256</option><option value="key-id">Key ID COVIL</option></select><textarea id="caProbeKey" rows="3"></textarea><button id="probeCa" data-t="probeCa">Validar CA e identidade</button><button id="importCa" data-t="importCa" disabled>Importar emissor validado</button><pre id="caProbeResult"></pre></div><div><label>Vertex project ID</label><input id="vertexProject"></div><div><label>Vertex location</label><input id="vertexLocation"></div><div><label>Gemini model</label><input id="vertexModel"><button id="probeVertex" data-t="probeVertex">Testar Vertex (contagem de tokens)</button><pre id="vertexProbeResult"></pre></div><div><label data-t="inputTokens">Máximo de tokens de entrada</label><input id="maxInputTokens" type="number"></div><div><label data-t="outputTokens">Tokens de saída por chamada</label><input id="maxOutputTokens" type="number"></div><div><label data-t="totalOutputTokens">Tokens de saída total</label><input id="maxTotalOutputTokens" type="number"></div><div><label data-t="generations">Gerações máximas</label><input id="maxGenerationCalls" type="number"></div><div><label data-t="retries">Tentativas adicionais</label><input id="maxRetries" type="number"></div><div><label data-t="complementary">Análises complementares</label><input id="maxComplementaryAnalyses" type="number"></div><div><label data-t="requestTimeout">Timeout da solicitação (ms)</label><input id="requestTimeoutMs" type="number"></div><div><label data-t="wallLimit">Tempo total máximo (ms)</label><input id="maxWallMs" type="number"></div><div><label data-t="contextLimit">Limite de contexto (bytes)</label><input id="maxContextBytes" type="number"></div><div><label data-t="costLimit">Orçamento estimado máximo (USD)</label><input id="maxEstimatedCostUsd" type="number" step="0.001"></div></div><h3 data-t="issuer">Emissão externa</h3><label data-t="issuerId">ID de emissor fornecido pelo CA</label><input id="issuerId"><label data-t="issuerName">Nome do emissor</label><input id="issuerName"><label data-t="issuerPublic">Chave pública Ed25519 do emissor (PEM, hex ou Base64URL; sem chave privada)</label><textarea id="issuerPublicKeyPem" rows="4"></textarea><h3 data-t="offlineTrust">Confiança offline do verificador</h3><label data-t="trustedKey">Chave pública Ed25519 confiável (PEM, hex ou Base64URL)</label><textarea id="offlineTrustedPublicKeyPem" rows="4"></textarea><label data-t="trustedSubject">Identidade vinculada opcional</label><input id="offlineTrustedSubjectId"><button id="saveSettings" data-t="save">Salvar configurações</button><pre id="settingsResult"></pre><p class="muted" data-t="dependencyGuide">Diagnósticos não instalam ferramentas. Para planejar/instalar dependências, use os comandos documentados no manual.</p></section>
<section id="view-help" class="hidden"><h2 data-t="help">Ajuda offline</h2><p><a href="/manual" target="_blank" rel="noopener" data-t="fullManual">Abrir manual offline completo</a></p><div id="helpContent"></div></section><section id="diagnosticsPanel" class="hidden"><h2 data-t="diagnostics">Diagnóstico do ambiente</h2><p data-t="diagnosticsNoCalls">Esta ação não executa ferramentas de inspeção nem consulta Gemini ou CA.</p><pre id="diagnosticsResult"></pre></section></main>
<script nonce="${nonce}">const CSRF=${safeToken};const I18N=${JSON.stringify(translations).replaceAll('<','\\u003c')};let locale=document.documentElement.lang==='en'?'en':'pt-BR';function t(k){return I18N[locale][k]||I18N['pt-BR'][k]||k}function applyLocale(){document.documentElement.lang=locale;document.querySelectorAll('[data-t]').forEach(n=>n.textContent=t(n.dataset.t));document.querySelectorAll('nav button[data-view]').forEach(b=>b.classList.toggle('secondary',b.dataset.view!==activeView));document.getElementById('notice').textContent=t('v1Limit');renderHelp();}let activeView='new';document.getElementById('locale').addEventListener('change',e=>{locale=e.target.value;localStorage.setItem('covil-inspect-locale',locale);applyLocale()});locale=localStorage.getItem('covil-inspect-locale')||locale;document.getElementById('locale').value=locale;function showView(v){activeView=v;for(const id of ['new','history','verify','settings','help'])document.getElementById('view-'+id).classList.toggle('hidden',id!==v);applyLocale();if(v==='history')loadHistory();if(v==='settings')loadSettings();if(v==='verify')loadVerifications()}document.querySelectorAll('[data-view]').forEach(b=>b.onclick=()=>showView(b.dataset.view));async function api(path,options={}){const headers=new Headers(options.headers||{});headers.set('x-covil-csrf',CSRF);if(!headers.has('content-type')&&options.body&&typeof options.body==='string')headers.set('content-type','application/json');const response=await fetch(path,{...options,headers,cache:'no-store'});const type=response.headers.get('content-type')||'';const body=type.includes('json')?await response.json():await response.arrayBuffer();if(!response.ok)throw new Error(body?.error||'request_failed');return body}function renderSummary(data){const rows=[['ClamAV',data.inspectors.find(x=>x.id==='clamav')?.availability||''],['Vertex',data.vertex.configured?data.vertex.model:'Não configurado'],[t('remoteGate'),data.vertex.remoteProcessingEnvironmentAuthorization?t('enabled'):t('requiresOptIn')],['CA',data.ca.status],['Wallet',data.externalSigning.walletApplicationIntegration]];document.getElementById('summary').innerHTML=rows.map(([a,b])=>'<div class="card"><strong>'+escapeHtml(a)+'</strong><p>'+escapeHtml(String(b))+'</p></div>').join('')}function escapeHtml(s){return s.replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}async function loadOverview(){try{const d=await api('/api/state');renderSummary(d)}catch(e){document.getElementById('summary').textContent=e.message}}document.getElementById('diagnose').onclick=async()=>{document.getElementById('diagnosticsPanel').classList.remove('hidden');document.getElementById('diagnosticsResult').textContent=t('diagnosing');try{document.getElementById('diagnosticsResult').textContent=JSON.stringify(await api('/api/diagnostics',{method:'POST',body:'{}'}),null,2)}catch(e){document.getElementById('diagnosticsResult').textContent=e.message}};
const vlg=document.getElementById('vlg');vlg.onchange=()=>{const f=vlg.files[0];document.getElementById('preflight').textContent=f?t('name')+': '+f.name+'\\n'+t('size')+': '+f.size+' bytes' :t('preflight')};async function pollRun(id){try{for(;;){const r=await api('/api/history/'+id);document.getElementById('runProgress').innerHTML='<p><strong>'+escapeHtml(t('state'))+': '+escapeHtml(r.state)+'</strong> · '+escapeHtml(r.objectSha256||'')+' · '+escapeHtml(t('elapsed'))+' '+Math.max(0,Math.floor((Date.now()-Date.parse(r.createdAt))/1000))+' s</p><pre>'+escapeHtml(JSON.stringify(r.stages,null,2))+'</pre>';if(!['receiving','processing'].includes(r.state)){document.getElementById('cancelInspection').classList.add('hidden');document.getElementById('runProgress').insertAdjacentHTML('beforeend','<pre>'+escapeHtml(JSON.stringify(r.opinion,null,2))+'</pre>');break}await new Promise(resolve=>setTimeout(resolve,1500))}}catch(e){document.getElementById('runProgress').textContent=e.message}}document.getElementById('startInspection').onclick=async()=>{const file=vlg.files[0];if(!file){alert(t('selectVlg'));return}const remote=document.getElementById('remote').checked;if(remote&&!confirm(t('paidConfirm'))){return}try{const start=await api('/api/inspections/start',{method:'POST',body:JSON.stringify({sourceName:file.name,remoteProcessingAuthorized:remote})});document.getElementById('runProgress').textContent=t('uploading');document.getElementById('runProgress').dataset.runId=start.id;document.getElementById('cancelInspection').classList.remove('hidden');const upload=await api('/api/inspections/'+start.id+'/package',{method:'PUT',headers:{'content-type':'application/octet-stream'},body:file});document.getElementById('runProgress').textContent=JSON.stringify(upload);void pollRun(start.id)}catch(e){document.getElementById('runProgress').textContent=e.message}};document.getElementById('cancelInspection').onclick=async()=>{const match=document.getElementById('runProgress').dataset.runId;if(!match)return;try{document.getElementById('runProgress').textContent=JSON.stringify(await api('/api/inspections/'+match+'/cancel',{method:'POST',body:'{}'}))}catch(e){document.getElementById('runProgress').textContent=e.message}};
async function loadHistory(){try{const data=await api('/api/history');document.getElementById('historyTable').innerHTML='<table><thead><tr><th>'+t('date')+'</th><th>'+t('object')+'</th><th>'+t('state')+'</th><th>'+t('verdict')+'</th><th></th></tr></thead><tbody>'+data.runs.map(r=>'<tr><td>'+escapeHtml(r.createdAt)+'</td><td>'+escapeHtml(r.sourceName)+'<br><small>'+escapeHtml(r.objectSha256||'')+'</small></td><td>'+escapeHtml(r.state)+'</td><td>'+escapeHtml(r.opinion?.verdict||'—')+'</td><td><button class="secondary" data-open-run="'+escapeHtml(r.id)+'">'+t('open')+'</button></td></tr>').join('')+'</tbody></table>'}catch(e){document.getElementById('historyTable').textContent=e.message}}
async function showRun(id){const r=await api('/api/history/'+id);const evidenceLinks=r.evidence.map(item=>'<li><a download href="/api/evidence/'+id+'/'+item.sha256+'">'+t('downloadEvidence')+' · '+escapeHtml(item.mediaType)+' · '+item.bytes+' bytes</a></li>').join('');document.getElementById('historyDetail').innerHTML='<h3>'+escapeHtml(r.sourceName)+' · '+escapeHtml(r.opinion?.verdict||r.state)+'</h3><pre>'+escapeHtml(JSON.stringify({stages:r.stages,inspectors:r.inspectorSummaries,opinion:r.opinion},null,2))+'</pre><p><a href="/api/history/'+id+'/report">Exportar parecer JSON</a>'+(r.stages.some(s=>s.stage==='hom006'&&s.state==='emitted')?' · <a href="/api/inspections/'+id+'/signed-opinion">Baixar SDP assinado</a>':'')+'</p>'+(evidenceLinks?'<h4>'+t('evidence')+'</h4><ul>'+evidenceLinks+'</ul>':'')+'<button id="prepareSigning">'+t('prepareSigning')+'</button><pre id="signingResult"></pre>';document.getElementById('prepareSigning').addEventListener('click',async()=>{try{const d=await api('/api/inspections/'+id+'/signing-draft',{method:'POST',body:'{}'});document.getElementById('signingResult').innerHTML=escapeHtml(JSON.stringify(d,null,2))+'<p><a href="/api/drafts/'+d.id+'/unsigned">'+t('downloadUnsigned')+'</a></p><label>'+t('signedPackage')+'<input type="file" id="signedPackage" accept=".sdp"></label><button id="finalizeSigning">'+t('finalizeSigning')+'</button>';document.getElementById('finalizeSigning').addEventListener('click',async()=>{const f=document.getElementById('signedPackage').files[0];if(!f)return;try{const result=await api('/api/drafts/'+d.id+'/signed',{method:'POST',headers:{'content-type':'application/octet-stream'},body:f});document.getElementById('signingResult').textContent=JSON.stringify(result,null,2);void showRun(id)}catch(e){document.getElementById('signingResult').textContent=e.message}})}catch(e){document.getElementById('signingResult').textContent=e.message}})}
document.getElementById('historyTable').addEventListener('click',event=>{const target=event.target instanceof Element?event.target.closest('button[data-open-run]'):null;const id=target?.getAttribute('data-open-run');if(id)void showRun(id)});document.getElementById('refreshHistory').onclick=loadHistory;
document.getElementById('probeVertex').onclick=async()=>{const value={};for(const key of ${JSON.stringify(Object.keys(DEFAULT_OPERATOR_SETTINGS))}){const el=document.getElementById(key);if(el)value[key]=el.type==='checkbox'?el.checked:el.type==='number'?Number(el.value):el.value}try{document.getElementById('vertexProbeResult').textContent=JSON.stringify(await api('/api/settings/vertex-probe',{method:'POST',body:JSON.stringify(value)}),null,2)}catch(e){document.getElementById('vertexProbeResult').textContent=e.message}};let verifiedCa=null;document.getElementById('probeCa').onclick=async()=>{verifiedCa=null;document.getElementById('importCa').disabled=true;try{const result=await api('/api/settings/ca-probe',{method:'POST',body:JSON.stringify({baseUrl:document.getElementById('caBaseUrl').value.trim(),key:document.getElementById('caProbeKey').value,format:document.getElementById('caProbeFormat').value,expectedSubject:document.getElementById('issuerId').value.trim()})});document.getElementById('caProbeResult').textContent=JSON.stringify(result,null,2);if(result.status==='verified'){verifiedCa=result;document.getElementById('importCa').disabled=false}}catch(e){document.getElementById('caProbeResult').textContent=e.message}};for(const id of ['caBaseUrl','caProbeKey','caProbeFormat','issuerId'])document.getElementById(id).addEventListener('input',()=>{verifiedCa=null;document.getElementById('importCa').disabled=true});document.getElementById('importCa').onclick=()=>{if(verifiedCa){document.getElementById('issuerId').value=verifiedCa.subjectId;document.getElementById('issuerPublicKeyPem').value=verifiedCa.publicKeyPem;verifiedCa=null;document.getElementById('importCa').disabled=true}};async function loadSettings(){verifiedCa=null;document.getElementById('importCa').disabled=true;try{const s=await api('/api/settings');for(const key of Object.keys(s)){const el=document.getElementById(key);if(el){if(el.type==='checkbox')el.checked=s[key]===true;else el.value=s[key]??''}}document.getElementById('costWarning').textContent=t('costCap')+': USD '+s.maxEstimatedCostUsd}catch(e){document.getElementById('settingsResult').textContent=e.message}}document.getElementById('saveSettings').onclick=async()=>{const keys=${JSON.stringify(Object.keys(DEFAULT_OPERATOR_SETTINGS))};const value={};for(const key of keys){const el=document.getElementById(key);if(el)value[key]=el.type==='checkbox'?el.checked:el.type==='number'?Number(el.value):el.value}try{const result=await api('/api/settings',{method:'POST',body:JSON.stringify(value)});document.getElementById('settingsResult').textContent=JSON.stringify(result,null,2);loadOverview()}catch(e){document.getElementById('settingsResult').textContent=e.message}};
document.getElementById('verifyButton').onclick=async()=>{const file=document.getElementById('opinionFile').files[0];if(!file){alert(t('selectOpinion'));return}try{const result=await api('/api/verify',{method:'POST',headers:{'content-type':'application/octet-stream'},body:file});document.getElementById('verificationResult').textContent=JSON.stringify(result,null,2);const original=document.getElementById('originalFile').files[0];if(original){const linked=await api('/api/verify/'+result.id+'/original',{method:'POST',headers:{'content-type':'application/octet-stream'},body:original});document.getElementById('verificationResult').textContent=JSON.stringify(linked,null,2)}loadVerifications()}catch(e){document.getElementById('verificationResult').textContent=e.message}};async function loadVerifications(){try{const data=await api('/api/verifications');document.getElementById('verificationHistory').innerHTML='<h3>'+t('verificationHistory')+'</h3><pre>'+escapeHtml(JSON.stringify(data.rows,null,2))+'</pre>'}catch(e){document.getElementById('verificationHistory').textContent=e.message}}
function renderHelp(){document.getElementById('helpContent').innerHTML='<p>'+escapeHtml(t('helpInstall'))+'</p><p>'+escapeHtml(t('helpDecision'))+'</p><p>'+escapeHtml(t('helpPrivacy'))+'</p><p>'+escapeHtml(t('helpWallet'))+'</p><p>'+escapeHtml(t('helpCosts'))+'</p>'}applyLocale();loadOverview();</script></body></html>`.replaceAll('{{NONCE}}', csrf.slice(0, 24));
}

const translations: Record<string, Record<string, string>> = {
  'pt-BR': { probeVertex:'Testar Vertex (contagem de tokens)',keyAuto:'Automático',keyHex:'Chave pública hexadecimal',caProbeKey:'Chave pública ou Key ID para consulta',probeCa:'Validar CA e identidade',importCa:'Importar emissor validado',newInspection:'Nova inspeção',history:'Histórico de inspeções',verify:'Verificar parecer',settings:'Configurações',diagnostics:'Diagnóstico do ambiente',help:'Ajuda offline',overview:'Visão geral',v1Limit:'A V1 não possui cobertura suficiente para aprovação automática na cadeia real. Diagnóstico não executa scans nem chamadas Gemini.',selectionNote:'Selecione um VLG. Seu conteúdo não será executado.',package:'Pacote VLG',preflight:'Selecione um arquivo para ver nome e tamanho antes de iniciar.',remoteConsent:'Autorizo enviar o conteúdo sanitizado deste VLG ao Gemini/Vertex nesta inspeção (pode gerar cobrança).',costNotice:'Sem autorização, nenhuma solicitação cognitiva remota será enviada. Limite configurado: carregar diagnóstico.',start:'Iniciar inspeção',refresh:'Atualizar',verifyNote:'Verificação offline usa somente a chave pública explicitamente configurada. Se uma URL CA estiver configurada, a consulta online ocorre ao verificar.',opinionFile:'Pacote de parecer .sdp',originalOptional:'VLG original (opcional)',remotePreference:'Permitir processamento remoto (Gemini/Vertex)',settingsPrivacy:'Credenciais ADC não são lidas nem exibidas. As configurações locais não ativam autorização remota por si só.',caUrl:'URL base HTTPS do COVIL CA',inputTokens:'Máximo de tokens de entrada',outputTokens:'Tokens de saída por chamada',totalOutputTokens:'Tokens de saída total',generations:'Gerações máximas',retries:'Tentativas adicionais',complementary:'Análises complementares',requestTimeout:'Timeout da solicitação (ms)',wallLimit:'Tempo total máximo (ms)',contextLimit:'Limite de contexto (bytes)',costLimit:'Orçamento estimado máximo (USD)',issuer:'Emissão externa',issuerId:'ID de emissor fornecido pelo CA',issuerName:'Nome do emissor',issuerPublic:'Chave pública Ed25519 do emissor (PEM, hex ou Base64URL; sem chave privada)',offlineTrust:'Confiança offline do verificador',trustedKey:'Chave pública Ed25519 confiável (PEM, hex ou Base64URL)',trustedSubject:'Identidade vinculada opcional',save:'Salvar configurações',dependencyGuide:'Diagnósticos não instalam ferramentas. Para planejar/instalar dependências, use os comandos documentados no manual.',fullManual:'Abrir manual offline completo',remoteGate:'Gate de processamento remoto',enabled:'habilitado no ambiente',requiresOptIn:'exige opt-in no ambiente',elapsed:'Decorrido',diagnosticsNoCalls:'Esta ação não executa ferramentas de inspeção nem consulta Gemini ou CA.',diagnosing:'Executando diagnóstico local…',name:'Nome',size:'Tamanho',state:'Estado',date:'Data',object:'Objeto',verdict:'Veredito',open:'Abrir',evidence:'Evidências privadas',downloadEvidence:'Baixar evidência referenciada',prepareSigning:'Preparar assinatura Wallet',downloadUnsigned:'Baixar pacote não assinado',signedPackage:'Importar pacote assinado pelo Wallet',finalizeSigning:'Validar e finalizar',verificationHistory:'Verificações anteriores',selectVlg:'Selecione um arquivo VLG.',paidConfirm:'Esta ação pode transmitir conteúdo sanitizado ao Gemini/Vertex e gerar custos. Confirma para esta inspeção?',selectOpinion:'Selecione um parecer SDP.',costCap:'Teto estimado configurado',helpInstall:'Instalação e diagnóstico: consulte docs/install-linux.md e execute o diagnóstico pelo botão. Nenhuma ferramenta é instalada automaticamente.',helpDecision:'Estados de análise e vereditos são distintos. undetermined não é aprovação, e ausência de achados não prova segurança. A V1 ainda não aprova automaticamente na cadeia real.',helpPrivacy:'O VLG fica em quarentena local. Evidências são privadas; código não confiável nunca é executado. Dados só são enviados remotamente após autorização explícita por inspeção.',helpWallet:'Assinatura externa: prepare o SDP, assine no COVIL Wallet, importe aqui e valide. Não exporte a chave privada. A integração com o aplicativo Wallet não está homologada.',helpCosts:'Vertex pode gerar cobrança. Limites aparecem nas configurações; abrir o app e executar diagnóstico não fazem chamadas pagas.',uploading:'Recebendo e validando em quarentena…',cancel:'Cancelar inspeção' },
  en: { probeVertex:'Test Vertex (token count)',keyAuto:'Automatic',keyHex:'Raw hexadecimal public key',caProbeKey:'Public key or Key ID to query',probeCa:'Validate CA and identity',importCa:'Import verified issuer',newInspection:'New inspection',history:'Inspection history',verify:'Verify opinion',settings:'Settings',diagnostics:'Environment diagnostics',help:'Offline help',overview:'Overview',v1Limit:'V1 does not have sufficient coverage for automatic approval in the real chain. Diagnostics run no scans and make no Gemini calls.',selectionNote:'Select a VLG. Its contents will not be executed.',package:'VLG package',preflight:'Choose a file to review its name and size before starting.',remoteConsent:'I authorize sending sanitized content from this VLG to Gemini/Vertex for this inspection (may incur charges).',costNotice:'Without authorization, no remote cognitive request is sent. Configured limit: load diagnostics.',start:'Start inspection',refresh:'Refresh',verifyNote:'Offline verification uses only an explicitly configured public key. If a CA URL is configured, online lookup happens when you verify.',opinionFile:'Signed opinion package .sdp',originalOptional:'Original VLG (optional)',settingsPrivacy:'ADC credentials are never read or displayed. Local settings do not grant remote authorization.',caUrl:'COVIL CA HTTPS base URL',inputTokens:'Maximum input tokens',outputTokens:'Output tokens per call',totalOutputTokens:'Total output tokens',generations:'Maximum generations',retries:'Additional attempts',complementary:'Complementary analyses',requestTimeout:'Request timeout (ms)',wallLimit:'Maximum total time (ms)',contextLimit:'Context limit (bytes)',costLimit:'Maximum estimated budget (USD)',issuer:'External issuance',issuerId:'Issuer ID supplied by CA',issuerName:'Issuer name',issuerPublic:'Issuer Ed25519 public key (PEM, hex or Base64URL; no private key)',offlineTrust:'Offline verifier trust',trustedKey:'Trusted Ed25519 public key (PEM, hex or Base64URL)',trustedSubject:'Optional bound identity',save:'Save settings',dependencyGuide:'Diagnostics do not install tools. Use the manual commands to plan/install dependencies.',fullManual:'Open full offline manual',remoteGate:'Remote processing gate',enabled:'enabled in environment',requiresOptIn:'environment opt-in required',elapsed:'Elapsed',diagnosticsNoCalls:'This action runs no inspection tools and does not query Gemini or the CA.',diagnosing:'Running local diagnostics…',name:'Name',size:'Size',state:'State',date:'Date',object:'Object',verdict:'Verdict',open:'Open',evidence:'Private evidence',downloadEvidence:'Download referenced evidence',prepareSigning:'Prepare Wallet signature',downloadUnsigned:'Download unsigned package',signedPackage:'Import Wallet-signed package',finalizeSigning:'Validate and finalize',verificationHistory:'Previous verifications',selectVlg:'Select a VLG file.',paidConfirm:'This can transmit sanitized content to Gemini/Vertex and incur charges. Authorize this inspection?',selectOpinion:'Select an SDP opinion package.',costCap:'Configured estimated cost cap',helpInstall:'Install and diagnose: see docs/install-linux.md and use the diagnostics action. Tools are not installed automatically.',helpDecision:'Analysis state and verdict are separate. undetermined is not approval, and no findings do not prove safety. V1 cannot yet automatically approve the real chain.',helpPrivacy:'The VLG remains in local quarantine. Evidence is private; untrusted code is never executed. Remote data processing requires explicit per-inspection authorization.',helpWallet:'External signature: prepare the SDP, sign in COVIL Wallet, import it here, and validate. Never export the private key. The Wallet application integration is not operationally homologated.',helpCosts:'Vertex may incur charges. Limits are shown in settings; opening the app and diagnostics make no paid calls.',uploading:'Receiving and validating into quarantine…',cancel:'Cancel inspection' },
};

export async function createOperatorApplication(options: OperatorApplicationOptions = {}): Promise<OperatorApplication> {
  const store = options.store ?? new OperatorStore(); await store.initialize();
  store.claimApplication();
  const runtime = options.runtime ?? new OperatorRuntime(store);
  const csrf = randomBytes(32).toString('base64url');
  const active = new Map<string, AbortController>();
  let expectedOrigin = '';

  const server = createServer(async (request, response) => {
    const host = request.headers.host;
    if (host !== expectedOrigin.replace('http://', '')) { sendJson(response, 421, { error: 'loopback_host_required' }); return; }
    const url = new URL(request.url ?? '/', expectedOrigin || 'http://127.0.0.1');
    if (url.pathname === '/' && request.method === 'GET') {
      const nonce = randomBytes(18).toString('base64url');
      const content = html(csrf, request.headers['accept-language'] ?? 'pt-BR', nonce);
      response.writeHead(200, { 'content-type':'text/html; charset=utf-8', 'content-length':Buffer.byteLength(content), 'cache-control':'no-store',
        'x-content-type-options':'nosniff', 'referrer-policy':'no-referrer', 'permissions-policy':'camera=(), microphone=(), geolocation=()',
        'content-security-policy':`default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}'; connect-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'` });
      response.end(content); return;
    }
    if (url.pathname === '/manual' && request.method === 'GET') {
      const info = await lstat(MANUAL_PATH);
      if (info.isSymbolicLink() || !info.isFile() || info.size > 64 * 1024) { sendJson(response, 503, { error:'offline_manual_unavailable' }); return; }
      const bytes = await readFile(MANUAL_PATH);
      response.writeHead(200, { 'content-type':'text/plain; charset=utf-8', 'content-length':bytes.length, 'cache-control':'no-store', 'x-content-type-options':'nosniff', 'content-security-policy':"default-src 'none'; sandbox" }); response.end(bytes); return;
    }
    if (!url.pathname.startsWith('/api/')) { sendJson(response, 404, { error:'not_found' }); return; }
    const origin = request.headers.origin;
    const unsafeMethod = request.method !== 'GET' && request.method !== 'HEAD';
    if ((origin !== undefined && origin !== expectedOrigin) || (unsafeMethod && (request.headers['x-covil-csrf'] !== csrf || origin !== expectedOrigin))) { sendJson(response, 403, { error:'same_origin_session_required' }); return; }
    try { await routeApi(request, response, url.pathname, runtime, store, active); }
    catch (error) { if (!response.headersSent) sendJson(response, error instanceof RequestFailure ? error.status : 400, { error: safeCode(error) }); else response.destroy(); }
  });
  try { await new Promise<void>((resolveListen, reject) => { server.once('error', reject); server.listen(options.port ?? 0, '127.0.0.1', () => { server.removeListener('error', reject); resolveListen(); }); }); }
  catch (error) { store.releaseApplication(); await store.close(); throw error; }
  const address = server.address(); if (!address || typeof address === 'string') throw new Error('operator_server_address_unavailable');
  expectedOrigin = `http://127.0.0.1:${address.port}`;
  if (options.openBrowser) openBrowser(expectedOrigin);
  return { server, store, runtime, url: expectedOrigin, close: async () => {
    for (const controller of active.values()) controller.abort(new Error('operator_shutdown'));
    await new Promise<void>(resolveClose => server.close(() => resolveClose()));
    store.releaseApplication();
    await store.close();
  } };
}

async function routeApi(request: IncomingMessage, response: ServerResponse, path: string, runtime: OperatorRuntime, store: OperatorStore, active: Map<string, AbortController>): Promise<void> {
  if (path === '/api/state' && request.method === 'GET') { sendJson(response, 200, await runtime.diagnose()); return; }
  if (path === '/api/diagnostics' && request.method === 'POST') { await readBody(request, MAX_JSON_BYTES); sendJson(response, 200, await runtime.diagnose()); return; }
  if (path === '/api/settings/vertex-probe' && request.method === 'POST') {
    const settings = cleanSettings(JSON.parse((await readBody(request, MAX_JSON_BYTES)).toString('utf8')));
    sendJson(response,200,await runtime.probeVertex(settings)); return;
  }
  if (path === '/api/settings/ca-probe' && request.method === 'POST') {
    const input = JSON.parse((await readBody(request, MAX_JSON_BYTES)).toString('utf8'));
    if (!input || typeof input.baseUrl !== 'string' || typeof input.key !== 'string' || typeof input.expectedSubject !== 'string' || input.baseUrl.length > 512 || input.key.length > 16384 || input.expectedSubject.length > 128) throw new RequestFailure(400,'ca_probe_input_invalid');
    sendJson(response,200,await runtime.probeCa(input.baseUrl.trim(),input.key,input.expectedSubject.trim(),typeof input.format === 'string' ? input.format : 'auto')); return;
  }
  if (path === '/api/settings' && request.method === 'GET') { sendJson(response, 200, await store.getSettings()); return; }
  if (path === '/api/settings' && request.method === 'POST') {
    const settings = cleanSettings(JSON.parse((await readBody(request, MAX_JSON_BYTES)).toString('utf8')));
    await store.saveSettings(settings); sendJson(response, 200, { saved:true, settings }); return;
  }
  if (path === '/api/history' && request.method === 'GET') { sendJson(response, 200, { runs:(await store.listRuns()).map(publicRun) }); return; }
  if (path === '/api/verifications' && request.method === 'GET') { sendJson(response, 200, { rows:await store.listVerifications() }); return; }
  if (path === '/api/inspections/start' && request.method === 'POST') {
    const input = JSON.parse((await readBody(request, MAX_JSON_BYTES)).toString('utf8')) as Record<string, unknown>;
    if (Object.keys(input).some(key => !['sourceName','remoteProcessingAuthorized'].includes(key)) || typeof input.sourceName !== 'string' || typeof input.remoteProcessingAuthorized !== 'boolean') throw new RequestFailure(400, 'inspection_start_invalid');
    if (input.remoteProcessingAuthorized) {
      const settings = await store.getSettings();
      if (!settings.vertexProject) throw new RequestFailure(409, 'vertex_project_not_configured');
      if (!remoteProcessingAllowed(settings)) throw new RequestFailure(403, 'remote_processing_environment_authorization_required');
    }
    const record = store.newRun(input.sourceName, input.remoteProcessingAuthorized);
    await store.saveRun(record); sendJson(response, 201, { id:record.id, state:record.state, remoteProcessingAuthorized:record.remoteProcessingAuthorized }); return;
  }
  const packageUpload = /^\/api\/inspections\/([0-9a-f-]{36})\/package$/.exec(path);
  if (packageUpload && request.method === 'PUT') {
    const id = packageUpload[1]!; const record = await store.getRun(id);
    if (record.state !== 'receiving') throw new RequestFailure(409, 'inspection_not_receiving');
    if (active.size > 0) throw new RequestFailure(409, 'another_inspection_is_active');
    if (!request.headers['content-type']?.startsWith('application/octet-stream')) throw new RequestFailure(415, 'vlg_octet_stream_required');
    const controller = new AbortController(); active.set(id, controller);
    let checkpointQueue = Promise.resolve();
    let checkpointFailed = false;
    const checkpoint = () => {
      const snapshot = structuredClone(record);
      checkpointQueue = checkpointQueue.then(() => store.saveRun(snapshot)).catch(() => { checkpointFailed = true; });
      return checkpointQueue;
    };
    record.state = 'processing'; record.stages.push({ at:new Date().toISOString(), stage:'upload', state:'started' }); await store.saveRun(record);
    let ingestion;
    try {
      ingestion = await runtime.ingestPackage({ bytes:request, progress:event => { record.stages.push(progressRecord(event)); void checkpoint(); } });
    } catch (error) {
      await checkpointQueue.catch(() => undefined);
      record.state = 'failed'; record.failureCode = safeCode(error); record.stages.push({ at:new Date().toISOString(), stage:'hom002', state:'failed', code:record.failureCode }); await store.saveRun(record); active.delete(id); sendJson(response, 400, { id, error:record.failureCode }); return;
    }
    record.objectSha256 = 'receipt' in ingestion ? ingestion.receipt.sha256 : ('sha256' in ingestion ? ingestion.sha256 : null);
    record.privateSource = { ingestion, deterministicRound:null, generatedAt:new Date().toISOString() };
    record.stages.push({ at:new Date().toISOString(), stage:'quarantine', state:ingestion.status, ...('reason' in ingestion ? { code:ingestion.reason } : {}) });
    await store.saveRun(record); sendJson(response, 202, { id, state:'processing', objectSha256:record.objectSha256 });
    const progress = (event: OperatorProgress) => { record.stages.push(progressRecord(event)); void checkpoint(); };
    void runtime.inspectIngested({ id, ingestion, remoteProcessingAuthorized:record.remoteProcessingAuthorized, signal:controller.signal, progress }).then(async output => {
      await checkpointQueue;
      record.state = controller.signal.aborted ? 'interrupted' : output.state;
      if (controller.signal.aborted) record.failureCode = 'operator_cancelled';
      else if (checkpointFailed) { record.state = 'failed'; record.failureCode = 'operator_checkpoint_failed'; }
      record.opinion = output.opinion; record.privateSource = output.privateSource;
      record.objectSha256 = output.opinion.objectSha256; record.inspectorSummaries = output.inspectorSummaries.map(result => ({ inspector:result.inspector, version:result.version, state:result.status, durationMs:Math.round(result.durationMs), exitCode:result.exitCode ?? null, findings:result.findings.length, coverage:result.coverage, limitations:result.limitations, evidence:result.evidence }));
      record.evidence = (output.evidenceStore?.listReferences() ?? output.inspectorSummaries.flatMap(result => result.evidence)).map(({ sha256, bytes, mediaType }) => ({ sha256, bytes, mediaType }));
      record.stages.push({ at:new Date().toISOString(), stage:'inspection', state:output.state }); await store.saveRun(record);
    }).catch(async error => {
      await checkpointQueue.catch(() => undefined);
      record.state = controller.signal.aborted ? 'interrupted' : 'failed'; record.failureCode = safeCode(error);
      record.stages.push({ at:new Date().toISOString(), stage:'inspection', state:record.state, code:record.failureCode }); await store.saveRun(record).catch(() => undefined);
    }).finally(() => active.delete(id));
    return;
  }
  const detail = /^\/api\/history\/([0-9a-f-]{36})$/.exec(path);
  if (detail && request.method === 'GET') { sendJson(response, 200, publicRun(await store.getRun(detail[1]!))); return; }
  const cancel = /^\/api\/inspections\/([0-9a-f-]{36})\/cancel$/.exec(path);
  if (cancel && request.method === 'POST') {
    await readBody(request, MAX_JSON_BYTES);
    const record = await store.getRun(cancel[1]!); const controller = active.get(record.id);
    if (!controller) throw new RequestFailure(409, 'inspection_not_cancellable');
    if (!record.stages.some(stage => stage.stage.startsWith('hom003') || stage.stage.startsWith('hom004'))) throw new RequestFailure(409, 'cancellation_not_supported_during_ingestion');
    controller.abort(new Error('operator_cancelled')); sendJson(response, 202, { id:record.id, state:'cancellation_requested' }); return;
  }
  const report = /^\/api\/history\/([0-9a-f-]{36})\/report$/.exec(path);
  if (report && request.method === 'GET') {
    const record = await store.getRun(report[1]!);
    if (!record.opinion) throw new RequestFailure(409, 'opinion_not_available');
    const bytes = Buffer.from(`${JSON.stringify(record.opinion, null, 2)}\n`);
    response.writeHead(200, { 'content-type':'application/json; charset=utf-8', 'content-disposition':'attachment; filename="covil-inspect-opinion.json"', 'content-length':bytes.length, 'x-content-type-options':'nosniff', 'cache-control':'no-store' }); response.end(bytes); return;
  }
  const signedArtifact = /^\/api\/inspections\/([0-9a-f-]{36})\/signed-opinion$/.exec(path);
  if (signedArtifact && request.method === 'GET') {
    const record = await store.getRun(signedArtifact[1]!);
    const bytes = await store.readArtifact(record.id, 'signed-opinion.sdp');
    response.writeHead(200, { 'content-type':'application/octet-stream', 'content-disposition':'attachment; filename="covil-opinion.sdp"', 'content-length':bytes.length, 'x-content-type-options':'nosniff', 'cache-control':'no-store' }); response.end(bytes); return;
  }
  const evidencePath = /^\/api\/evidence\/([0-9a-f-]{36})\/([a-f0-9]{64})$/.exec(path);
  if (evidencePath && request.method === 'GET') {
    const record = await store.getRun(evidencePath[1]!);
    if (!record.evidence.some(item => item.sha256 === evidencePath[2])) throw new RequestFailure(404, 'evidence_not_referenced');
    const bytes = await store.getEvidence(evidencePath[1]!, evidencePath[2]!);
    response.writeHead(200, { 'content-type':'application/octet-stream', 'content-disposition':'attachment; filename="evidence.bin"', 'content-length':bytes.length, 'x-content-type-options':'nosniff', 'cache-control':'no-store' }); response.end(bytes); return;
  }
  const prepare = /^\/api\/inspections\/([0-9a-f-]{36})\/signing-draft$/.exec(path);
  if (prepare && request.method === 'POST') {
    await readBody(request, MAX_JSON_BYTES);
    const record = await store.getRun(prepare[1]!); const settings = await store.getSettings();
    if (!settings.issuerId || !settings.issuerPublicKeyPem) throw new RequestFailure(409, 'issuer_public_key_not_configured');
    const { opinion, input } = await runtime.resolveOpinion(record); const publicKey = createPublicKey(settings.issuerPublicKeyPem);
    const prepared = prepareUnsignedOpinionPackage(opinion, publicKey, { issuerId:settings.issuerId, issuerName:settings.issuerName || 'COVIL Inspect', emittedAt:new Date().toISOString(), provenanceInput:input });
    const id = cryptoRandomId();
    const draft: OperatorSigningDraft = { schemaVersion:'covil.inspect.signing-draft/1', id, inspectionId:record.id, createdAt:new Date().toISOString(), keyId:prepared.keyId,
      publicKeyPem:publicKey.export({ type:'spki', format:'pem' }).toString(), issuerId:settings.issuerId, issuerName:settings.issuerName || 'COVIL Inspect', state:'awaiting_wallet_signature' };
    await store.saveDraft(draft); await store.writeArtifact(id, 'unsigned-opinion.sdp', prepared.bytes);
    sendJson(response, 201, { id, inspectionId:record.id, keyId:draft.keyId, hashes:prepared.hashes, state:draft.state }); return;
  }
  const unsignedDownload = /^\/api\/drafts\/([0-9a-f-]{36})\/unsigned$/.exec(path);
  if (unsignedDownload && request.method === 'GET') {
    const draft = await store.getDraft(unsignedDownload[1]!); const bytes = await store.readArtifact(draft.id, 'unsigned-opinion.sdp');
    response.writeHead(200, { 'content-type':'application/octet-stream', 'content-disposition':'attachment; filename="covil-opinion-unsigned.sdp"', 'content-length':bytes.length, 'x-content-type-options':'nosniff', 'cache-control':'no-store' }); response.end(bytes); return;
  }
  const signedUpload = /^\/api\/drafts\/([0-9a-f-]{36})\/signed$/.exec(path);
  if (signedUpload && request.method === 'POST') {
    const draft = await store.getDraft(signedUpload[1]!); if (draft.state !== 'awaiting_wallet_signature') throw new RequestFailure(409, 'signing_draft_already_finalized');
    const signed = await readBody(request, MAX_OPINION_BYTES); const unsigned = await store.readArtifact(draft.id, 'unsigned-opinion.sdp'); const publicKey = createPublicKey(draft.publicKeyPem);
    const finalized = await finalizeExternallySignedOpinionPackage(unsigned, signed, publicKey);
    const inspection = await store.getRun(draft.inspectionId);
    const source = inspection.privateSource as { ingestion?: IngestionResult } | undefined;
    let originalObject: Buffer | undefined;
    if (source?.ingestion?.status === 'ready') originalObject = await readQuarantine(store.paths.quarantine, source.ingestion.receipt);
    const resolver = async (keyId: string): Promise<OpinionKeyLookup> => keyId === draft.keyId ? { status:'found', publicKey, subjectId:null, keyState:'not_checked', source:'offline_trust_store' } : { status:'unknown' };
    const verification = await verifyOpinionPackage(finalized.bytes, { resolveKey:resolver, ...(originalObject ? { originalObject } : {}) });
    if (verification.packageIntegrity !== 'valid' || verification.signature !== 'valid') throw new RequestFailure(422, 'finalized_opinion_verification_failed');
    await store.writeArtifact(draft.inspectionId, 'signed-opinion.sdp', finalized.bytes);
    draft.state = 'finalized'; await store.saveDraft(draft);
    inspection.stages.push({ at:new Date().toISOString(), stage:'hom006', state:'emitted' }); await store.saveRun(inspection);
    sendJson(response, 200, { state:'emitted', hashes:finalized.hashes, verification }); return;
  }
  const verifyUpload = path === '/api/verify' && request.method === 'POST';
  if (verifyUpload) {
    const bytes = await readBody(request, MAX_OPINION_BYTES); const result = await runtime.verifyPackage(bytes);
    const id = cryptoRandomId(); const packageSha256 = createHash('sha256').update(bytes).digest('hex');
    const record: OperatorVerificationRecord = { schemaVersion:'covil.inspect.operator-verification/1', id, createdAt:new Date().toISOString(), packageSha256, result, originalObjectProvided:false };
    await store.writeArtifact(id, 'verified-opinion.sdp', bytes); await store.saveVerification(record); sendJson(response, 200, record); return;
  }
  const verifyObject = /^\/api\/verify\/([0-9a-f-]{36})\/original$/.exec(path);
  if (verifyObject && request.method === 'POST') {
    const id = verifyObject[1]!; const original = await readBody(request, MAX_VLG_BYTES); const record = await store.getVerification(id);
    const packageBytes = await store.readArtifact(id, 'verified-opinion.sdp'); const result = await runtime.verifyPackage(packageBytes, original);
    record.result = result; record.originalObjectProvided = true; await store.saveVerification(record); sendJson(response, 200, { ...record, result }); return;
  }
  sendJson(response, 404, { error:'not_found' });
}

function progressRecord(event: OperatorProgress) {
  const safe: OperatorRunRecord['stages'][number] = { at:new Date().toISOString(), stage:event.stage, state:event.state,
    ...(event.code && /^[a-z0-9_.:-]{1,100}$/.test(event.code) ? { code:event.code } : {}) };
  if (event.inspector && /^[a-z0-9-]{1,40}$/.test(event.inspector)) safe.stage = `${safe.stage}:${event.inspector}`;
  if (event.version && /^[A-Za-z0-9._+-]{1,80}$/.test(event.version)) safe.version = event.version;
  if (Number.isFinite(event.durationMs) && event.durationMs! >= 0) safe.durationMs = Math.round(event.durationMs!);
  if (event.findings !== undefined && Number.isSafeInteger(event.findings) && event.findings >= 0) safe.findings = event.findings;
  return safe;
}
function cryptoRandomId(): string { return randomUUID(); }
function openBrowser(url: string): void {
  if (process.platform !== 'linux' || !process.env.DISPLAY && !process.env.WAYLAND_DISPLAY) { process.stdout.write(`Interface local: ${url}\n`); return; }
  const child = spawn('xdg-open', [url], { shell:false, stdio:'ignore', detached:true }); child.once('error', () => process.stdout.write(`Interface local: ${url}\n`)); child.unref();
}
