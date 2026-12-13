import test from 'node:test';
import assert from 'node:assert/strict';
import {TickLedger,demoKeys,canonical} from './tick-ledger.mjs';
test('nested JSON is covered and order independent',async()=>{
 const {privateKey,publicKey}=demoKeys();
 const ledger=new TickLedger({privateKey,publicKey,clockTick:()=>1,append:async()=>{}});
 const payload={data:{a:1,b:[2,{x:'original'}]}}, telemetry={sensor:{value:3}};
 const event=await ledger.record({actor:'a',action:'run',transactionId:'t',payload,telemetry});
 assert.equal(event.version,2);
 assert.equal(TickLedger.verifyContent(event,publicKey,{data:{b:[2,{x:'original'}],a:1}},telemetry),true);
 assert.equal(TickLedger.verifyContent(event,publicKey,{data:{a:1,b:[2,{x:'changed'}]}},telemetry),false);
 assert.equal(TickLedger.verifyContent(event,publicKey,payload,{sensor:{value:4}}),false);
 assert.equal(TickLedger.verify({...event,version:1},publicKey),false);
 assert.equal(TickLedger.verify({...event,actor:'b'},publicKey),false);
 assert.notEqual(canonical({data:{x:1}}),canonical({data:{x:2}}));
 assert.throws(()=>canonical({x:NaN}));
 assert.throws(()=>canonical({x:undefined}));
 assert.throws(()=>canonical([,1]));
});
const input=i=>({actor:'synthetic',action:'test',transactionId:String(i),payload:{i}});
function fixture(){
 const keys=demoKeys(), events=[];
 const opts={...keys,clockTick:async()=>1,readEvents:async()=>structuredClone(events),append:async e=>{await new Promise(r=>setImmediate(r));events.push(structuredClone(e));}};
 return {keys,events,opts};
}
test('100 concurrent writes form one signed chain',async()=>{
 const {keys,events,opts}=fixture(), ledger=new TickLedger(opts);
 await Promise.all(Array.from({length:100},(_,i)=>ledger.record(input(i))));
 assert.equal(events.length,100);
 events.forEach((e,i)=>{assert.equal(e.sequence,i+1);assert.equal(e.previousHash,i?events[i-1].digest:'0'.repeat(64));assert(TickLedger.verify(e,keys.publicKey));});
});
test('definite failure permits retry; committed error reconciles exact digest',async()=>{
 const {events,opts}=fixture();let mode='fail';
 const ledger=new TickLedger({...opts,append:async e=>{if(mode==='fail')throw Error('not committed');await opts.append(e);if(mode==='ambiguous')throw Error('lost acknowledgement');}});
 await assert.rejects(ledger.record(input(1)),/not committed/);assert.equal(ledger.sequence,0);
 mode='ambiguous';const e=await ledger.record(input(1));assert.equal(e.digest,events[0].digest);
 mode='ok';const next=await ledger.record(input(2));assert.equal(next.previousHash,e.digest);assert.equal(next.sequence,2);
});
test('unresolved persistence blocks queued and subsequent writes',async()=>{
 const {opts}=fixture();let count=0;
 const ledger=new TickLedger({...opts,readEvents:undefined,append:async()=>{count++;throw Error('unknown');}});
 const results=await Promise.allSettled([ledger.record(input(1)),ledger.record(input(2))]);
 assert(results.every(r=>r.status==='rejected'));assert.equal(count,1);assert.equal(ledger.sequence,0);
});
test('restart restores signed chain; altered persisted event rejected',async()=>{
 const {events,opts}=fixture();const first=await new TickLedger(opts).record(input(1));
 const next=await new TickLedger(opts).record(input(2));assert.equal(next.sequence,2);assert.equal(next.previousHash,first.digest);
 events[0].actor='tampered';await assert.rejects(new TickLedger(opts).record(input(3)),/invalid durable ledger chain/);assert.equal(events.length,2);
});
test('sequence overflow is rejected',async()=>{
 const {opts}=fixture(), ledger=new TickLedger(opts);await ledger.record(input(1));ledger.sequence=Number.MAX_SAFE_INTEGER;
 await assert.rejects(ledger.record(input(2)),/sequence exhausted/);
});
