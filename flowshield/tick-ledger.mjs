// FlowShield tick-signed transaction ledger. Node.js >=20, ESM.
// Supply a persistent signing key, durable append-only store, and trusted clock attestation in production.
import {createHash, sign, verify, generateKeyPairSync} from 'node:crypto';
// v2 commitments cover every nested JSON field; legacy v1 used a property whitelist.
export function canonical(value) {
 if(value===null || typeof value==='boolean' || typeof value==='string') return JSON.stringify(value);
 if(typeof value==='number') {
  if(!Number.isFinite(value)) throw Error('non-finite JSON number');
  return JSON.stringify(value);
 }
 if(Array.isArray(value)) {
  if(Reflect.ownKeys(value).length!==value.length+1 || !Array.from({length:value.length},(_,i)=>Object.hasOwn(value,i)).every(Boolean)) throw Error('non-JSON array');
  return '['+Array.from(value,canonical).join(',')+']';
 }
 if(typeof value==='object' && (Object.getPrototypeOf(value)===Object.prototype || Object.getPrototypeOf(value)===null)) {
  if(Reflect.ownKeys(value).some(k=>typeof k!=='string'||!Object.prototype.propertyIsEnumerable.call(value,k))) throw Error('non-JSON property');
  return '{'+Object.keys(value).sort().map(k=>JSON.stringify(k)+':'+canonical(value[k])).join(',')+'}';
 }
 throw Error('non-JSON value');
}
const hash = x => createHash('sha256').update(x).digest('hex');
export class TickLedger {
 #tail=Promise.resolve();
 #initialized=false;
 #blocked=false;
 constructor({privateKey, publicKey, clockTick, append, readEvents, clockSource='host-unattested'}) {
  Object.assign(this,{privateKey,publicKey,clockTick,append,readEvents,clockSource});
  this.sequence=0; this.previousHash='0'.repeat(64); this.lastMono=process.hrtime.bigint();
 }
 // readEvents must return a complete, strongly consistent durable snapshot from genesis.
 // Shared stores must atomically compare sequence and predecessor on append.
 async #readHead() {
  const events=await this.readEvents();
  if(!Array.isArray(events)) throw Error('invalid ledger snapshot');
  let previousHash='0'.repeat(64), sequence=0;
  for(const event of events) {
   if(!Number.isSafeInteger(event?.sequence)||event.sequence!==sequence+1||
      event.previousHash!==previousHash||!TickLedger.verify(event,this.publicKey)) throw Error('invalid durable ledger chain');
   sequence=event.sequence; previousHash=event.digest;
  }
  return {events,sequence,previousHash};
 }
 record(input) {
  const job=this.#tail.then(()=>this.#record(input));
  this.#tail=job.catch(()=>{});
  return job;
 }
 async #record({actor,action,transactionId,payload,telemetry={}}) {
  if(this.#blocked) throw Error('ledger persistence unresolved; reopen from verified durable state');
  if(!this.#initialized) {
   if(this.readEvents) {
    const head=await this.#readHead();
    this.sequence=head.sequence; this.previousHash=head.previousHash;
   }
   this.#initialized=true;
  }
  if(!Number.isSafeInteger(this.sequence)||this.sequence<0||this.sequence>=Number.MAX_SAFE_INTEGER) throw Error('ledger sequence exhausted');
  if(!actor||!action||!transactionId) throw Error('identity, action and transactionId required');
  const now=process.hrtime.bigint(); if(now<this.lastMono) throw Error('monotonic clock reversal');
  const tick=await this.clockTick();
  if(!Number.isSafeInteger(tick)||tick<0) throw Error('invalid quantum clock tick');
  const receipt={version:2,sequence:this.sequence+1,transactionId,actor,action,
   timestamp:new Date().toISOString(),monotonicNs:now.toString(),tick,
   clockSource:this.clockSource,payloadHash:hash(canonical(payload)),
   telemetryHash:hash(canonical(telemetry)),previousHash:this.previousHash};
  const digest=hash(canonical(receipt));
  const signature=sign(null,Buffer.from(digest,'hex'),this.privateKey).toString('base64');
  const event={...receipt,digest,signature};
  try {
   await this.append(event); // append MUST durably persist before acknowledging transaction
  } catch (error) {
   // A rejected append can have committed. Never guess or continue from a stale head.
   this.#blocked=true;
   if(!this.readEvents) throw error;
   const head=await this.#readHead();
   const prior=this.sequence===0?'0'.repeat(64):head.events[this.sequence-1]?.digest;
   if(prior!==this.previousHash) throw Error('durable ledger predecessor changed',{cause:error});
   if(head.sequence===this.sequence) {
    this.#blocked=false;
    throw error;
   }
   if(head.sequence!==event.sequence||head.previousHash!==digest) throw Error('durable ledger head conflict',{cause:error});
   this.#blocked=false; // exact signed event was persisted despite the error
  }
  this.sequence++;this.previousHash=digest;this.lastMono=now;
  return event;
 }
 static verify(event,publicKey) {
  try {
   const {digest,signature,...receipt}=event;
   if(receipt.version!==2) return false;
   return hash(canonical(receipt))===digest &&
    verify(null,Buffer.from(digest,'hex'),publicKey,Buffer.from(signature,'base64'));
  } catch { return false; }
 }
 static verifyContent(event,publicKey,payload,telemetry={}) {
  try {
   return TickLedger.verify(event,publicKey) &&
    event.payloadHash===hash(canonical(payload)) &&
    event.telemetryHash===hash(canonical(telemetry));
  } catch { return false; }
 }
}
export function demoKeys(){return generateKeyPairSync('ed25519');}
