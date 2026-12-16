from pathlib import Path
import json
from .ceremony import accept_production_evidence
def readj(p):
 try:
  x=json.loads(Path(p).read_text());return x if isinstance(x,dict) else {}
 except Exception:return {}
def live_decision(base=Path.home()/"work"):
 r31=readj(base/"ProductionTrustVerifierAndGossipMonitor/examples/live-production-trust-gossip-decision.json")
 r30=readj(base/"ProductionTransparencyWitnessIntegration/examples/live-production-transparency-witness-decision.json")
 r29=readj(base/"IndependentWitnessProof/examples/live-independent-witness-decision.json")
 r28=readj(base/"ProductionIdentityTrustProof/examples/live-identity-trust-decision.json")
 r23=readj(base/"ReadinessProof/examples/live-readiness-report.json")
 gate=accept_production_evidence({"synthetic":False,"independent_review":False,"source_provenance":"MISSING","custody_record":False,"fingerprint_crosscheck":False},[])
 return {"schema":"ProductionCryptoTrustCeremonyLiveDecision/1","decision":"BLOCK",
 "production_crypto_provider":"NOT_VERIFIED_FOR_PRODUCTION","trust_ceremony_evidence":"MISSING",
 "production_certificate_chain":"NOT_VERIFIED","production_revocation":"NOT_VERIFIED","production_tsa":"NOT_VERIFIED",
 "independent_monitor_identity":"NOT_VERIFIED","production_evidence_acceptance":gate,
 "readiness_level":r23.get("readiness",{}).get("level","L0_BLOCKED"),"l3_status":"NOT_REACHED",
 "upstream":{"repo31_crypto":"NOT_VERIFIED","repo31_gossip":r31.get("gossip_monitors","NOT_VERIFIED"),
 "repo30_checkpoints":r30.get("production_checkpoints","NOT_VERIFIED"),
 "repo29_witnesses":r29.get("witness_status","NOT_VERIFIED"),
 "repo28_identity":r28.get("production_identity",{}).get("status","NOT_VERIFIED")},
 "l3_evidence":{"verified":0,"required":["production-crypto-provider","x509-trust-chain","revocation","authenticated-tsa","trust-ceremony-transcript","independent-monitor-identities","fingerprint-publication","custody-record","repo30-checkpoints","repo29-witness-quorum","repo28-identity-binding"]},
 "blockers":["NO_PRODUCTION_CRYPTO_PROVIDER_TRUST_POLICY_OR_APPROVED_KEY_CUSTODY","TRUST_CEREMONY_EVIDENCE_MISSING",
 "NO_INDEPENDENTLY_VERIFIED_PRODUCTION_CERTIFICATE_CHAIN","NO_AUTHENTICATED_PRODUCTION_REVOCATION","NO_AUTHENTICATED_PRODUCTION_TSA",
 "NO_INDEPENDENTLY_VERIFIED_MONITOR_IDENTITIES","NO_INDEPENDENT_FINGERPRINT_PUBLICATION_OR_CUSTODY_RECORD",
 "REPO31_REPO30_REPO29_REPO28_PRODUCTION_EVIDENCE_NOT_VERIFIED","READINESS_L0_BLOCKED","L3_NOT_REACHED"],
 "execution":{"deployment_permitted":False,"deployment_executed":False,"release_executed":False}}
