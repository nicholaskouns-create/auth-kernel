import base64
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from receipt_gate import ReceiptGate, SecurityError, canonical, canonical_v2

NODE = r"""
const {generateKeyPairSync,createHash,sign}=require('node:crypto');
const {privateKey,publicKey}=generateKeyPairSync('ed25519');
const body={schema:'e47-signed-tick-v1',repository:'owner/repo',commit:'abc',run:'42',
 action:'deploy',nonce:'a'.repeat(32),previous:'0'.repeat(64),clock_id:'E47-NodeClock',
 tau:1e-7,coordinate_t:1.0,phase_time:1e-6,lapse:-0,observed_at_utc:'2026-12-07T00:00:00.000Z'};
const bytes=JSON.stringify(body,Object.keys(body).sort());
const digest=createHash('sha256').update(bytes).digest('hex');
console.log(JSON.stringify({bytes,pk:publicKey.export({format:'der',type:'spki'}).subarray(-32).toString('base64'),
 receipt:{...body,digest,signature:sign(null,Buffer.from(digest,'hex'),privateKey).toString('base64')}}));
"""

NODE_V2 = r"""
const {generateKeyPairSync,createHash,sign}=require('node:crypto');
const {privateKey,publicKey}=generateKeyPairSync('ed25519');
// e47-signed-tick-v2 as Time's security/e47-signed-tick.mjs issues it: exact fractions, ASCII text.
const body={schema:'e47-signed-tick-v2',repository:'owner/repo',commit:'abc',run:'42',
 action:'deploy',nonce:'b'.repeat(32),previous:'0'.repeat(64),clock_id:'E47-NodeClock',
 tau:'944473296573929/9444732965739290427392',coordinate_t:'944473296573929/9444732965739290427392',
 phase_time:'-3602879701896397/36028797018963968',lapse:'1/1',observed_at_utc:'2026-12-07T00:00:00.000Z'};
const bytes=JSON.stringify(body,Object.keys(body).sort());
const digest=createHash('sha256').update(bytes).digest('hex');
console.log(JSON.stringify({bytes,pk:publicKey.export({format:'der',type:'spki'}).subarray(-32).toString('base64'),
 receipt:{...body,digest,signature:sign(null,Buffer.from(digest,'hex'),privateKey).toString('base64')}}));
"""

class SerializationTests(unittest.TestCase):
    def test_node_ed25519_roundtrip(self):
        x=json.loads(subprocess.check_output(["node","-e",NODE]))
        receipt=x["receipt"]
        body={k:v for k,v in receipt.items() if k not in ("signature","digest")}
        body["coordinate_t"]=1.0
        body["lapse"]=-0.0
        self.assertEqual(canonical(body),x["bytes"].encode())
        receipt.update(body)
        with tempfile.TemporaryDirectory() as tmp:
            gate=ReceiptGate(Path(tmp)/"test.db",{"test":x["pk"]},{"deploy"})
            kwargs=dict(issuer="test",repo="owner/repo",commit_sha="abc",action="deploy",now=1796601600)
            # Derive the time directly from the fixture instead of assuming a clock epoch.
            from datetime import datetime
            kwargs["now"]=int(datetime.fromisoformat(body["observed_at_utc"].replace("Z","+00:00")).timestamp())
            for bad in ({**receipt,"tau":2e-7},{**receipt,"extra":{"hidden":1}},{**receipt,"lapse":float("nan")}):
                with self.assertRaises(SecurityError):
                    gate.authorize(bad,**kwargs)
            self.assertTrue(gate.authorize(receipt,**kwargs)["authorized"])
            with self.assertRaisesRegex(SecurityError,"replayed nonce"):
                gate.authorize(receipt,**kwargs)

    def test_v2_exact_fractions(self):
        x=json.loads(subprocess.check_output(["node","-e",NODE_V2]))
        receipt=x["receipt"]
        body={k:v for k,v in receipt.items() if k not in ("signature","digest")}
        self.assertEqual(canonical_v2(body),x["bytes"].encode())
        from datetime import datetime
        now=int(datetime.fromisoformat(body["observed_at_utc"].replace("Z","+00:00")).timestamp())
        with tempfile.TemporaryDirectory() as tmp:
            gate=ReceiptGate(Path(tmp)/"test.db",{"test":x["pk"]},{"deploy"})
            kwargs=dict(issuer="test",repo="owner/repo",commit_sha="abc",action="deploy",now=now)
            for bad in ({**receipt,"tau":"2/4"},{**receipt,"tau":1e-7},{**receipt,"tau":"-1/3"},
                        {**receipt,"lapse":"1/0"},{**receipt,"clock_id":"E47-Nodeclock\u00e9"},
                        {**receipt,"tau":"944473296573929/9444732965739290427393"},
                        {**receipt,"schema":"e47-signed-tick-v1"}):
                with self.assertRaises(SecurityError):
                    gate.authorize(bad,**kwargs)
            self.assertTrue(gate.authorize(receipt,**kwargs)["authorized"])
            with self.assertRaisesRegex(SecurityError,"replayed nonce"):
                gate.authorize(receipt,**kwargs)

if __name__=="__main__":
    unittest.main()
