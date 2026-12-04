import { randomUUID } from 'node:crypto';

export type ActivityKind='probe'|'native_scan'|'internal_analysis';
export type ActivityState='requested'|'refused'|'started'|'completed'|'failed'|'interrupted';
export interface ActivityRecord {
  operationId:string;
  inspectorId:string;
  launcherStartedAt:string|null;
  nativeExecution:'unknown'|'confirmed'|'not_started';
  kind:ActivityKind;
  requestedAt:string;
  startedAt:string|null;
  endedAt:string|null;
  state:ActivityState;
  exitCode:number|null;
  reason:string|null;
}

/** Records observed lifecycle transitions, not budget reservations. */
export class ActivityRecorder {
  private readonly records=new Map<string,ActivityRecord>();
  constructor(private readonly limit=256){
    if(!Number.isSafeInteger(limit)||limit<1||limit>1024)throw new RangeError('Invalid activity limit');
  }
  request(kind:ActivityKind,inspectorId='unknown'):string {
    if(this.records.size>=this.limit)throw new RangeError('Activity record limit');
    const operationId=randomUUID();
    this.records.set(operationId,{operationId,kind,inspectorId,launcherStartedAt:null,nativeExecution:'unknown',requestedAt:new Date().toISOString(),startedAt:null,endedAt:null,state:'requested',exitCode:null,reason:null});
    return operationId;
  }
  launcherStarted(id:string):void {
    const r=this.require(id);if(r.state!=='requested'||r.launcherStartedAt!==null)throw new Error('Invalid launcher start');r.launcherStartedAt=new Date().toISOString();
  }
  start(id:string):void {
    const r=this.require(id);
    if(r.state!=='requested')throw new Error('Invalid activity start');
    r.nativeExecution='confirmed';r.startedAt=new Date().toISOString();r.state='started';
  }
  finish(id:string,state:'refused'|'completed'|'failed'|'interrupted',exitCode:number|null=null,reason:string|null=null):void {
    const r=this.require(id);
    if(r.state!=='requested'&&r.state!=='started')throw new Error('Activity already terminal');
    if(state==='refused'&&r.startedAt!==null||state==='completed'&&r.startedAt===null)throw new Error('Invalid activity termination');
    if(exitCode!==null&&(r.launcherStartedAt===null&&r.startedAt===null||r.kind==='internal_analysis'||!Number.isSafeInteger(exitCode)))throw new Error('Invalid activity exit code');
    if(r.startedAt===null&&r.launcherStartedAt===null)r.nativeExecution='not_started';
    r.state=state;r.endedAt=new Date().toISOString();r.exitCode=exitCode;r.reason=reason;
  }
  snapshot():ActivityRecord[]{return [...this.records.values()].map(r=>({...r}));}
  private require(id:string):ActivityRecord {
    const r=this.records.get(id);if(!r)throw new Error('Unknown activity');return r;
  }
}
