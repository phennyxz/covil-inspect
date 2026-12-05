import { strictJson } from '../sdp.js';
import type { InspectorId } from './contracts.js';

export interface DomainUnit {kind:'dependency'|'library';path:string;name:string;version:string;ecosystem:string;vulnerabilities:string[]}
export interface NativeFileObservation {path:string;state:'ok'|'match'|'reported'|'excluded'|'error';rule?:string}
export interface NativeCoverageDetails {files:NativeFileObservation[];units:DomainUnit[];reportedFiles:string[];excludedFiles:string[];rules:string[];limitations:string[]}
const object=(value:unknown):Record<string,unknown>|undefined=>value!==null&&typeof value==='object'&&!Array.isArray(value)?value as Record<string,unknown>:undefined;
const array=(value:unknown):unknown[]=>Array.isArray(value)?value:[];
const token=(value:unknown):string|undefined=>typeof value==='string'&&value.length>0&&value.length<=256&&!/[\u0000-\u001f\u007f]/.test(value)?value:undefined;
function path(value:unknown,scope:ReadonlySet<string>):string|undefined{
  if(typeof value!=='string')return undefined;
  const local=value.startsWith('/input/')?value.slice(7):value.startsWith('input/')?value.slice(6):value;
  return scope.has(local)?local:undefined;
}
/** Native reports are observations, not proof of complete domain coverage. Never copy arbitrary report text. */
export function extractNativeCoverage(id:InspectorId,bytes:Buffer,scope:ReadonlySet<string>):NativeCoverageDetails{
  const result:NativeCoverageDetails={files:[],units:[],reportedFiles:[],excludedFiles:[],rules:[],limitations:['native_report_does_not_prove_complete_examination']};
  const files:NativeFileObservation[]=[];
  const reported=new Set<string>(),excluded=new Set<string>(),rules=new Set<string>(),units=new Map<string,DomainUnit>();
  const add=(unit:DomainUnit)=>{
    const key=JSON.stringify([unit.kind,unit.path,unit.ecosystem,unit.name,unit.version]);
    const old=units.get(key);
    if(old){old.vulnerabilities=[...new Set([...old.vulnerabilities,...unit.vulnerabilities])];if(old.vulnerabilities.length>1024)throw new Error('vulnerability_limit');return;}
    if(units.size>=4096)throw new Error('domain_unit_limit');
    if(unit.vulnerabilities.length>1024)throw new Error('vulnerability_limit');
    units.set(key,{...unit,vulnerabilities:[...new Set(unit.vulnerabilities)]});
  };
  try{
    if(id==='gitleaks'){
      const data=strictJson(bytes);
      if(!Array.isArray(data)||data.length>1024)throw new Error('invalid_sanitized_findings');
      for(const raw of data){const entry=object(raw),p=path(object(entry?.location)?.path,scope);if(!p||entry?.kind!=='secret-indicator'||entry.value!=='secret detected')throw new Error('invalid_sanitized_findings');reported.add(p);files.push({path:p,state:'match'});}
      result.files=files;
      result.reportedFiles=[...reported];result.limitations.push('gitleaks_filters_and_rule_execution_not_verified');return result;
    }
    if(id==='clamav'||id==='yara'){
      const lines=new TextDecoder('utf-8',{fatal:true}).decode(bytes).split('\n').filter(Boolean);
      for(const line of lines){
        const match=id==='clamav'?/^\/input\/(.*): (OK|(.{1,256}) FOUND)$/.exec(line):/^([A-Za-z_][A-Za-z0-9_]{0,127}) \/input\/(.*)$/.exec(line);
        if(!match)throw new Error('native_line_invalid');
        const p=path(id==='clamav'?match[1]:match[2],scope);
        if(!p)throw new Error('native_path_invalid');
        if(id==='clamav'&&reported.has(p))throw new Error('duplicate_native_path');
        reported.add(p);
        const rule=token(id==='clamav'?match[3]:match[1]);if((id==='yara'||match[3])&&!rule)throw new Error('invalid_native_rule');if(rule)rules.add(rule);
        files.push({path:p,state:rule?'match':'ok',...(rule?{rule}:{})});
      }
    }else{
      const data=strictJson(bytes),root=object(data);
      if(id==='osv-scanner'&&!Array.isArray(root?.results)||id==='retirejs'&&!Array.isArray(data)&&!Array.isArray(root?.data)||id==='semgrep'&&!Array.isArray(root?.results))throw new Error('invalid_native_report');
      if(root?.errors!==undefined&&!Array.isArray(root.errors))throw new Error('invalid_native_errors');
      if(array(root?.errors).length)result.limitations.push('native_analysis_errors_reported');
      if(id==='osv-scanner'){
        for(const raw of array(root?.results)){
          const entry=object(raw),p=path(object(entry?.source)?.path,scope);
          if(!p)throw new Error('native_path_invalid');
          reported.add(p);
          if(!Array.isArray(entry?.packages))throw new Error('invalid_package_list');
          for(const item of entry.packages){
            const pkg=object(item),identity=object(pkg?.package);
            const name=token(identity?.name),version=token(identity?.version),ecosystem=token(identity?.ecosystem);
            if(!name||!version||!ecosystem){result.limitations.push('dependency_identity_not_reported');continue;}
            if(pkg?.vulnerabilities!==undefined&&!Array.isArray(pkg.vulnerabilities))throw new Error('invalid_vulnerability_list');
            const vulnerabilities=array(pkg?.vulnerabilities).map(v=>token(object(v)?.id));
            if(vulnerabilities.some(v=>!v))throw new Error('invalid_vulnerability_id');
            add({kind:'dependency',path:p,name,version,ecosystem,vulnerabilities:vulnerabilities as string[]});
          }
        }
      }else if(id==='retirejs'){
        for(const raw of array(Array.isArray(data)?data:root?.data)){
          const entry=object(raw),p=path(entry?.file,scope);
          if(!p)throw new Error('native_path_invalid');
          reported.add(p);
          if(!Array.isArray(entry?.results))throw new Error('invalid_library_list');
          for(const item of entry.results){
            const lib=object(item),name=token(lib?.component),version=token(lib?.version);
            if(!name||!version){result.limitations.push('library_identity_not_reported');continue;}
            if(lib?.vulnerabilities!==undefined&&!Array.isArray(lib.vulnerabilities))throw new Error('invalid_vulnerability_list');
            const vulnerabilities:string[]=[];
            for(const raw of array(lib?.vulnerabilities)){
              const vulnerability=object(raw),ids=object(vulnerability?.identifiers);
              if(!vulnerability||vulnerability.identifiers!==undefined&&!ids)throw new Error('invalid_library_vulnerability');
              if(ids?.CVE!==undefined){if(!Array.isArray(ids.CVE)||!ids.CVE.every(v=>typeof v==='string'&&/^CVE-[0-9]{4}-[0-9]{4,}$/.test(v)))throw new Error('invalid_cve');vulnerabilities.push(...ids.CVE as string[]);}
              if(ids?.retid!==undefined){const retid=token(String(ids.retid));if(!retid||!/^\d+$/.test(retid))throw new Error('invalid_retid');vulnerabilities.push('retid:'+retid);}
              if(!ids?.CVE&&!ids?.retid)result.limitations.push('library_vulnerability_identifier_unavailable');
            }
            add({kind:'library',path:p,name,version,ecosystem:'javascript',vulnerabilities});
          }
        }
      }else if(id==='semgrep'){
        const paths=object(root?.paths);
        if(!Array.isArray(paths?.scanned))result.limitations.push('native_scanned_paths_not_reported');
        if(!Array.isArray(paths?.skipped))result.limitations.push('native_exclusions_not_reported');
        for(const raw of array(paths?.scanned)){const p=path(raw,scope);if(!p)throw new Error('native_path_invalid');reported.add(p);}
        for(const raw of array(paths?.skipped)){const p=path(object(raw)?.path,scope);if(!p)throw new Error('native_path_invalid');excluded.add(p);}
        for(const raw of array(root?.results)){const rule=token(object(raw)?.check_id);if(rule)rules.add(rule);}
        if(array(root?.errors).length){
          result.limitations.push('native_analysis_errors_reported');
          for(const raw of array(root?.errors)){const p=path(object(raw)?.path,scope);if(p)files.push({path:p,state:'error'});}
        }
      }
    }
    if([...reported].some(p=>excluded.has(p)))throw new Error('conflicting_native_scope');
    if(rules.size>1024)throw new Error('native_rule_limit');
    if(id!=='clamav'&&id!=='yara'){for(const p of reported)files.push({path:p,state:'reported'});for(const p of excluded)files.push({path:p,state:'excluded'});}
    if(files.length>8192)throw new Error('native_file_record_limit');
    result.files=files;
    result.units=[...units.values()];result.reportedFiles=[...reported];result.excludedFiles=[...excluded];result.rules=[...rules];
  }catch{result.limitations.push('native_metadata_unavailable_or_invalid');}
  result.limitations=[...new Set(result.limitations)];
  return result;
}
