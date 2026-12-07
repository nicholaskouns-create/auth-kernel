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
