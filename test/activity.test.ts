import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ActivityRecorder } from '../src/deterministic/activity.js';
import { InspectionBudget } from '../src/deterministic/budget.js';
import { runScan } from '../src/deterministic/executor.js';

test('launcher alone does not establish native execution',()=>{
  const recorder=new ActivityRecorder();
  const id=recorder.request('native_scan','clamav');
  recorder.launcherStarted(id);
  recorder.finish(id,'failed',1,'sandbox_unavailable');
  const [record]=recorder.snapshot();
  assert.equal(record?.nativeExecution,'unknown');
  assert.equal(record?.startedAt,null);
  assert.ok(record?.launcherStartedAt);
});
test('refusal has no confirmed start and cannot be restarted',()=>{
  const recorder=new ActivityRecorder();
  const id=recorder.request('probe','yara');
  recorder.finish(id,'refused',null,'aggregate_budget');
  assert.equal(recorder.snapshot()[0]?.nativeExecution,'not_started');
  assert.throws(()=>recorder.start(id));
});
test('confirmed internal operation is completed and snapshots are independent',()=>{
  const recorder=new ActivityRecorder();
  const id=recorder.request('internal_analysis','covil-ast');
  recorder.start(id);
  recorder.finish(id,'completed');
  const snapshot=recorder.snapshot();
  assert.equal(snapshot[0]?.state,'completed');
  assert.equal(snapshot[0]?.nativeExecution,'confirmed');
  snapshot[0]!.state='failed';
  assert.equal(recorder.snapshot()[0]?.state,'completed');
});
test('bounded activity does not silently discard previous operations',()=>{
  const recorder=new ActivityRecorder(1);
  recorder.request('probe','yara');
  assert.throws(()=>recorder.request('native_scan','yara'));
  assert.equal(recorder.snapshot().length,1);
});
test('invalid scan request is recorded without execution',async()=>{
  const budget=new InspectionBudget();
  const result=await runScan({kind:'gitleaks',inputDirectory:'relative'},undefined,budget);
  assert.ok(result.failure);
  assert.equal(budget.activity.snapshot()[0]?.state,'refused');
  assert.equal(budget.activity.snapshot()[0]?.nativeExecution,'not_started');
  assert.equal(budget.snapshot().processes,0);
});
test('exhausted process budget does not count as native execution',async()=>{
  const budget=new InspectionBudget({wallMs:60000,configReadBytes:1024,processes:1,configEntries:10});
  budget.claimProcess();
  const result=await runScan({kind:'gitleaks',inputDirectory:'/input'},undefined,budget);
  assert.ok(result.failure);
  assert.equal(budget.activity.snapshot()[0]?.nativeExecution,'not_started');
  assert.equal(budget.activity.snapshot()[0]?.state,'refused');
});
