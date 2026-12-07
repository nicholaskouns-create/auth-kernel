import base64
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from receipt_gate import ReceiptGate, SecurityError, canonical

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

if __name__=="__main__":
    unittest.main()
