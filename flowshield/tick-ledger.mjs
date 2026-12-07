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
 constructor({privateKey, publicKey, clockTick, append, clockSource='host-unattested'}) {
  Object.assign(this,{privateKey,publicKey,clockTick,append,clockSource});
  this.sequence=0; this.previousHash='0'.repeat(64); this.lastMono=process.hrtime.bigint();
 }
 async record({actor,action,transactionId,payload,telemetry={}}) {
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
  await this.append(event); // append MUST durably persist before acknowledging transaction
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
