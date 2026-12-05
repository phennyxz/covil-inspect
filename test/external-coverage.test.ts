import { test } from 'node:test';
import assert from 'node:assert/strict';
import { extractNativeCoverage } from '../src/deterministic/external-coverage.js';

const scope=new Set(['game.js','package-lock.json','other.js']);
const json=(value:unknown)=>Buffer.from(JSON.stringify(value));

test('ClamAV reports individual paths and signatures without implying pass',()=>{
  const result=extractNativeCoverage('clamav',Buffer.from('/input/game.js: OK\n/input/other.js: Test.Signature FOUND\n'),scope);
  assert.deepEqual(result.reportedFiles,['game.js','other.js']);
  assert.deepEqual(result.rules,['Test.Signature']);
  assert.ok(result.limitations.includes('native_report_does_not_prove_complete_examination'));
});
test('YARA reports matches but not unmatched coverage',()=>{
  const result=extractNativeCoverage('yara',Buffer.from('test_rule /input/game.js\n'),scope);
  assert.deepEqual(result.reportedFiles,['game.js']);
  assert.deepEqual(result.rules,['test_rule']);
  assert.deepEqual(result.excludedFiles,[]);
});
test('OSV reports distinct dependency identities and deduplicates repeated identities',()=>{
  const pkg={package:{name:'example',version:'1.0.0',ecosystem:'npm'},vulnerabilities:[{id:'TEST-1'}]};
  const result=extractNativeCoverage('osv-scanner',json({results:[{source:{path:'/input/package-lock.json'},packages:[pkg,pkg,{...pkg,package:{...pkg.package,version:'2.0.0'},vulnerabilities:[]}]}]}),scope);
  assert.equal(result.units.length,2);
  assert.deepEqual(result.units[0],{kind:'dependency',path:'package-lock.json',name:'example',version:'1.0.0',ecosystem:'npm',vulnerabilities:['TEST-1']});
  assert.equal(result.units[1]?.version,'2.0.0');
});
test('Retire reports library identity and vulnerability identifiers',()=>{
  const result=extractNativeCoverage('retirejs',json({data:[{file:'/input/game.js',results:[{component:'example',version:'1.0.0',vulnerabilities:[{identifiers:{CVE:['CVE-2020-1234']}}]}]}]}),scope);
  assert.deepEqual(result.units,[{kind:'library',path:'game.js',name:'example',version:'1.0.0',ecosystem:'javascript',vulnerabilities:['CVE-2020-1234']}]);
});
test('Gitleaks accepts only sanitized finding representation',()=>{
  const good=extractNativeCoverage('gitleaks',json([{kind:'secret-indicator',value:'secret detected',location:{path:'game.js',line:1}}]),scope);
  assert.deepEqual(good.reportedFiles,['game.js']);
  const bad=extractNativeCoverage('gitleaks',json([{kind:'secret-indicator',value:'raw-secret',location:{path:'game.js'}}]),scope);
  assert.deepEqual(bad.reportedFiles,[]);
  assert.ok(!JSON.stringify(bad).includes('raw-secret'));
});
test('Semgrep retains reported paths, exclusions, rule IDs and error limitation',()=>{
  const result=extractNativeCoverage('semgrep',json({results:[{check_id:'example-rule'}],paths:{scanned:['/input/game.js'],skipped:[{path:'/input/other.js'}]},errors:[{}]}),scope);
  assert.deepEqual(result.reportedFiles,['game.js']);
  assert.deepEqual(result.excludedFiles,['other.js']);
  assert.deepEqual(result.rules,['example-rule']);
  assert.ok(result.limitations.includes('native_analysis_errors_reported'));
});
test('foreign paths, conflicting paths and malformed output fail conservatively',()=>{
  for(const data of [{results:[],paths:{scanned:['foreign.js']}},{results:[],paths:{scanned:['game.js'],skipped:[{path:'game.js'}]}},{}]){
    const result=extractNativeCoverage('semgrep',json(data),scope);
    assert.deepEqual(result.reportedFiles,[]);
    assert.ok(result.limitations.includes('native_metadata_unavailable_or_invalid'));
  }
});

test('native OK and match remain separate and duplicate ClamAV paths invalidate the report',()=>{
  const valid=extractNativeCoverage('clamav',Buffer.from('/input/game.js: OK\n/input/other.js: Test.Signature FOUND\n'),scope);
  assert.deepEqual(valid.files,[{path:'game.js',state:'ok'},{path:'other.js',state:'match',rule:'Test.Signature'}]);
  const duplicate=extractNativeCoverage('clamav',Buffer.from('/input/game.js: OK\n/input/game.js: Test.Signature FOUND\n'),scope);
  assert.deepEqual(duplicate.files,[]);
  assert.ok(duplicate.limitations.includes('native_metadata_unavailable_or_invalid'));
});
test('domain lists with wrong types or excessive vulnerability counts fail closed',()=>{
  const source={path:'package-lock.json'};
  for(const packages of [{},[{package:{name:'example',version:'1',ecosystem:'npm'},vulnerabilities:Array.from({length:1025},(_,i)=>({id:'TEST-'+i}))}]]){
    const result=extractNativeCoverage('osv-scanner',json({results:[{source,packages}]}),scope);
    assert.deepEqual(result.units,[]);
    assert.ok(result.limitations.includes('native_metadata_unavailable_or_invalid'));
  }
});
test('Semgrep retains a path-specific error without pretending complete examination',()=>{
  const result=extractNativeCoverage('semgrep',json({results:[],paths:{scanned:['game.js'],skipped:[{path:'other.js'}]},errors:[{path:'game.js'}]}),scope);
  assert.deepEqual(result.files,[{path:'game.js',state:'error'},{path:'game.js',state:'reported'},{path:'other.js',state:'excluded'}]);
  assert.ok(result.limitations.includes('native_analysis_errors_reported'));
});

test('Retire verbose clean components without vulnerability property retain library identity',()=>{
  const component={component:'jquery',version:'3.7.1',detection:'filename'};
  const report=(item:unknown)=>json({data:[{file:'/input/game.js',results:[item]}],errors:[]});
  const clean=extractNativeCoverage('retirejs',report(component),scope);
  assert.deepEqual(clean.units,[{kind:'library',path:'game.js',name:'jquery',version:'3.7.1',ecosystem:'javascript',vulnerabilities:[]}]);
  for(const vulnerabilities of [null,{},'invalid'])assert.ok(extractNativeCoverage('retirejs',report({...component,vulnerabilities}),scope).limitations.includes('native_metadata_unavailable_or_invalid'));
});
