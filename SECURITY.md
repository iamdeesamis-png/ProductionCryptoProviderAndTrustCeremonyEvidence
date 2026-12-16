# Security boundaries

- Only the already-installed /usr/bin/openssl 3.5.7 CLI is invoked; no installation or network access.
- Python subprocess uses fixed argument arrays, no shell, bounded timeout and temporary message/signature files.
- Test private keys and X.509 certificates under fixtures/synthetic are synthetic-only and must never be used for production.
- Ceremony validation pins each event signer key to an authorized fingerprint registry; a self-selected signer key is not trusted.
- Signature and X.509 passes apply only to generated synthetic fixtures. They do not establish production trust.
- Revocation and TSA signatures are test records authenticated with test Ed25519 keys; no real responder is contacted.
- Monitor independence fields are assertions to be proven in person, not actual legal/control verification.
- Production evidence gate fails closed when independent provenance, custody, fingerprint cross-check or cryptographic validation is absent.
- Repo31/30/29/28 and ReadinessProof are read-only inputs. No upstream modifications.
- Audit is local hash-chain tamper evidence, not externally immutable.
- No real production keys/certs/identities, credentials, connections, network, installs, spend, deployment, execution or release.
