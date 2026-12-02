# E₄₇ kernel membership ZK — encrypted verification capsule

**Vault revision:** E47-ZK-Vault-v1  
**Home:** `nicholaskouns-create/auth-kernel/research/e47-zk-vault/`  
**Status:** source capsule AES-256-GCM encrypted; exact finite-field and seven-qubit simulator executed; **no compiled SNARK, no production cryptographic deployment**.

## Files

- [Encrypted authenticated source capsule](./e47_zk_primitive_v1.aes256gcm.json)
- This manifest and the recovery instructions

The plaintext capsule includes `e47_zk_validate.py`, a reproducible stdout record, and a qualification README. It is not checked in as plaintext.

## Cryptographic envelope

- AES-256-GCM with a newly generated independent 32-byte key, random 12-byte nonce, and 16-byte authentication tag.
- Associated data: `auth-kernel:E47-ZK-PRIMITIVE:v1:2026-12-01`.
- Key: supplied **separately to the owner**, and not stored in this repository, Git history, or a public site.
- **Encrypted JSON SHA-256:** `e35937b221a2826d90d48a8f4dd09f52de47dd85801d7e68f1143b490194746e`.
- **Decrypted ZIP SHA-256:** `7227278396700f3f94df8f302d9eae054f8aeebd7ffaa1a9072001b33b614a14`.
- **Validation source SHA-256:** `407072c9d0b6275da078c62f01f0e9572cb414aa9ec6bd9f14e2fc7e9af9e5d3`.

## Recovery

Download the encrypted JSON above and the separately delivered `E47_ZK_PRIVATE_RECOVERY_KEY.txt`. Install the Python package `cryptography`, then run:

```python
import base64, hashlib, json, pathlib, re
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

envelope = json.loads(pathlib.Path("e47_zk_primitive_v1.aes256gcm.json").read_text())
secret = pathlib.Path("E47_ZK_PRIVATE_RECOVERY_KEY.txt").read_text()
key = base64.b64decode(re.search(r"Key \(base64\): ([A-Za-z0-9+/=]+)", secret).group(1))
decode = base64.b64decode
plaintext = AESGCM(key).decrypt(
    decode(envelope["nonce_b64"]),
    decode(envelope["ciphertext_and_tag_b64"]),
    decode(envelope["aad_b64"]),
)
pathlib.Path("e47_zk_primitive_source_bundle.zip").write_bytes(plaintext)
print("Recovered ZIP SHA-256:", hashlib.sha256(plaintext).hexdigest())
```

Decryption rejects a modified ciphertext, nonce, AAD, or incorrect key. Verify the printed ZIP digest against the public manifest, then unpack and execute `python e47_zk_validate.py`.

## Validation boundary

- Reproduced: field modulus primality, `rank(K)=78`, `dim(ker K)=47`, modular `P²=P` and `KP=0`, finite-field basis identities, challenge-response extraction, seven-qubit projector rank 47 and reflection unitarity.
- Not reproduced: full transcript distributions by statistical sampling, malicious-verifier zero knowledge, compiled commitment-bound SNARK, backend soundness reduction, hardware quantum execution, throughput/latency claims.
- The public E₄₇ mathematical definition, earlier conversation attachments, and previously disclosed source copies are **not** made confidential retroactively by encrypting this repository capsule.
- This repository is currently **public**; ciphertext availability does not imply private repository access, branch protection or repository-level permission changes.
