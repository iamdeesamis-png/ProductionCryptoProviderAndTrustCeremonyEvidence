# ProductionCryptoProviderAndTrustCeremonyEvidence — Repo32

Offline Python standard-library orchestration using the already-installed OpenSSL 3.5.7 CLI on Penguin. It performs real cryptographic verification over explicitly synthetic, locally generated test keys and certificates. It does not establish a production trust root, production provider approval, real operator identity, real custody or production ceremony evidence.

## Provider inventory (observed locally)

- Python 3.13.5; ssl linked to OpenSSL 3.5.7.
- /usr/bin/openssl, OpenSSL 3.5.7.
- Active OpenSSL default provider.
- Ed25519, ECDSA, RSA signature implementations present.
- Python cryptography and PyNaCl packages absent.
- No package installation performed.

## Commands

    python3 -m ptce inventory
    python3 -m ptce evaluate-live
    python3 -m ptce verify-ceremony
    python3 -m ptce verify-audit
    python3 -m ptce verify-bundle
    python3 -m unittest discover -s tests -v

## Implemented

- Strict OpenSSL subprocess adapter with argument arrays, fixed operation allowlist, bounded timeout and temporary message/signature files.
- Ed25519 raw-message verification, ECDSA P-256/SHA-256 verification, RSA-PSS/SHA-256 verification.
- OpenSSL X.509 chain validation against an explicitly supplied root and intermediate, code-signing purpose, validity/path/CA constraints, plus SHA-256 certificate fingerprint extraction.
- Synthetic revocation and TSA records authenticated by Ed25519 test signatures, with status, freshness, serial/digest binding and nonce checks.
- Trust ceremony transcript schema and validator: four roles, distinct people, Ed25519 signed events, signer-key fingerprint pins, root fingerprint consistency, custody evidence, independent witness, security review and two fingerprint-publication channels.
- Monitor identity registry with public-key fingerprint pinning and operator/infrastructure/control-domain independence checks.
- Production evidence gate blocks synthetic evidence, absent independent review, unverified provenance, missing custody/fingerprint cross-check or failed cryptographic evidence.
- Repo31/30/29/28 integration and ReadinessProof L3 evidence mapping.
- Redacted hash-chained audit and offline bundle.

## Synthetic-only boundary

All private keys and certificates under fixtures/synthetic/ are generated solely for tests and are non-production. They are local ephemeral test credentials. Never trust or reuse them. A synthetic ceremony transcript that validates only proves the validator works against known test keys. It does not prove a real in-person ceremony occurred.

## Live production result

BLOCK: production crypto provider NOT VERIFIED FOR PRODUCTION; trust ceremony evidence MISSING; production certificate chain, revocation, TSA and monitor identities NOT VERIFIED; Readiness L0_BLOCKED; L3 NOT REACHED. Production evidence is not accepted.

## Exact in-person production steps — not performed

1. Appoint and independently identify owner, root-key custodian, independent witness, security reviewer, CA, TSA and monitor operators. Establish distinct people and separation of duties.
2. Conduct a witnessed root-key ceremony in an approved secure facility. Verify HSM model/security boundary, key generation, administrators, dual control, backups, recovery, destruction and custody logs.
3. Obtain root public key/certificate fingerprint directly from the HSM ceremony. Have at least two independent reviewers compare and publish the fingerprint through two separately administered authenticated channels.
4. Issue intermediate and leaf certificates under approved policies. Independently validate DER, chain signatures, CA constraints, EKU, name constraints, validity, algorithm strength and root fingerprint.
5. Provision authenticated CRL/OCSP responders. Verify responder identity/signatures, serial status, freshness, cache behavior and revoked/suspended fail-closed behavior.
6. Establish TSA operator identity and certificate chain. Verify signed timestamp tokens, policy OID, evidence digest, nonce, time source, accuracy, freshness and replay resistance.
7. Approve a production crypto provider and exact algorithm profiles through independent security review. Pin version/build provenance and run vendor/standards test vectors and negative vectors on the production configuration.
8. Enroll independent monitor identities. Verify operator, infrastructure and control-domain separation in person; pin monitor public-key fingerprints out-of-band and record revocation/rotation procedures.
9. Collect signed ceremony transcript, custody records, HSM attestations where available, certificate chain, revocation proof, TSA token, monitor registry and independent fingerprint-publication receipts.
10. Have independent reviewers re-verify all evidence from a separate workstation and channel. Submit accepted records to Repo31/30/29/28 and ReadinessProof; L3 remains closed until its evidence owner accepts them.

## Limitations

OpenSSL is a real cryptographic implementation, but its presence alone is not a production trust policy or assurance. This repository does not contact a CA, TSA, OCSP/CRL responder, monitor or witness. It creates no production keys, certificates, identities, credentials or connections. Production evidence acceptance remains BLOCK until independently verifiable real evidence is provided.

Run python3 run_disposable.py for temporary synthetic test keys. Historical evidence predates sanitization.
