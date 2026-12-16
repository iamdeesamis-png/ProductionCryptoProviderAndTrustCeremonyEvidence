from __future__ import annotations
import hashlib,json
from pathlib import Path
from .provider import OpenSSLProvider
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
def digest(x):return hashlib.sha256(canonical(x)).hexdigest()
REQUIRED_ROLES={"owner","custodian","independent_witness","security_reviewer"}
def validate_ceremony(transcript,provider=None,now=None):
 p=provider or OpenSSLProvider();e=[]
 if transcript.get("schema")!="TrustCeremonyTranscript/1":e.append("CEREMONY_SCHEMA_INVALID")
 if transcript.get("synthetic") is not True:e.append("CEREMONY_PROVENANCE_NOT_VERIFIED")
 events=transcript.get("events",[])
 authorized=transcript.get("authorized_signers",{})
 if not isinstance(authorized,dict):authorized={}
 if not isinstance(events,list):
  e.append("CEREMONY_EVENTS_INVALID");events=[]
 if len(events)<4:e.append("CEREMONY_QUORUM_INCOMPLETE")
 roles=set();persons=set();custody=set();pubchannels=set();valid_signatures=0
 for event in events if isinstance(events,list) else []:
  role=event.get("role");person=event.get("person_id")
  if role not in REQUIRED_ROLES:e.append("CEREMONY_ROLE_INVALID")
  roles.add(role);persons.add(person)
  if role=="custodian" and event.get("custody_verified") is True:custody.add(person)
  if role=="independent_witness" and event.get("independent") is not True:e.append("CEREMONY_WITNESS_NOT_INDEPENDENT")
  if role=="security_reviewer" and event.get("review_scope")!="root-key-custody-and-fingerprint":e.append("CEREMONY_REVIEW_SCOPE_INVALID")
  channels=event.get("fingerprint_publication_channels",[])
  if role=="owner":
   pubchannels.update(c for c in channels if isinstance(c,str))
  signed={k:event.get(k) for k in ("event_id","role","person_id","action","timestamp","fingerprint","custody_verified","independent","review_scope","fingerprint_publication_channels")}
  sig=event.get("signature",{});key=event.get("verification_key")
  if not isinstance(key,str) or not Path(key).is_file():e.append("CEREMONY_SIGNER_KEY_MISSING");continue
  pin=authorized.get(person)
  actual=p.public_key_fingerprint(key)
  if not pin or not actual.get("valid") or pin!=actual.get("fingerprint"):e.append("CEREMONY_SIGNER_KEY_NOT_PINNED")
  r=p.verify("Ed25519",key,canonical(signed),bytes.fromhex(sig.get("signature_hex","")) if isinstance(sig.get("signature_hex"),str) else b"")
  if r["valid"]:valid_signatures+=1
  else:e.append("CEREMONY_SIGNATURE_INVALID")
 if len(roles)<4 or not REQUIRED_ROLES.issubset(roles):e.append("CEREMONY_ROLE_QUORUM_SHORTFALL")
 if len(persons)<4:e.append("CEREMONY_SEPARATION_OF_DUTIES_FAILED")
 if len(authorized)<4:e.append("CEREMONY_AUTHORIZED_SIGNER_REGISTRY_INCOMPLETE")
 if len(custody)<1:e.append("CEREMONY_CUSTODY_EVIDENCE_MISSING")
 if len(pubchannels)<2:e.append("CEREMONY_FINGERPRINT_PUBLICATION_SHORTFALL")
 if valid_signatures!=(len(events) if isinstance(events,list) else 0):e.append("CEREMONY_TRANSCRIPT_AUTHENTICATION_FAILED")
 if now is not None:
  for ev in events:
   if not isinstance(ev.get("timestamp"),int) or ev["timestamp"]>now+60 or now-ev["timestamp"]>86400:e.append("CEREMONY_EVENT_TIME_INVALID")
 fp={x.get("fingerprint") for x in events if x.get("fingerprint")}
 if len(fp)!=1:e.append("CEREMONY_FINGERPRINT_MISMATCH")
 return {"valid":not e,"status":"PASS_SYNTHETIC_CEREMONY" if not e else "BLOCK","production_trust_ceremony_verified":False,"roles":sorted(str(x) for x in roles),"distinct_people":len(persons),"authenticated_events":valid_signatures,"errors":list(dict.fromkeys(e))}
def accept_production_evidence(evidence,verifications):
 errors=[]
 if evidence.get("synthetic") is True:errors.append("SYNTHETIC_EVIDENCE_NOT_PRODUCTION")
 if evidence.get("independent_review") is not True:errors.append("INDEPENDENT_REVIEW_MISSING")
 if evidence.get("source_provenance")!="INDEPENDENTLY_VERIFIABLE":errors.append("SOURCE_PROVENANCE_NOT_VERIFIABLE")
 if not verifications or any(v.get("valid") is not True or not str(v.get("status","")).startswith("PASS") for v in verifications):errors.append("CRYPTOGRAPHIC_EVIDENCE_NOT_VERIFIED")
 if evidence.get("custody_record") is not True:errors.append("CUSTODY_RECORD_MISSING")
 if evidence.get("fingerprint_crosscheck") is not True:errors.append("FINGERPRINT_CROSSCHECK_MISSING")
 return {"accepted":not errors,"decision":"ACCEPT" if not errors else "BLOCK","production_assurance":False,"errors":errors}
def validate_monitor_identities(registry,provider=None):
 p=provider or OpenSSLProvider();e=[]
 if registry.get("schema")!="MonitorIdentityRegistry/1":e.append("MONITOR_REGISTRY_SCHEMA_INVALID")
 monitors=registry.get("monitors",[])
 if not isinstance(monitors,list):return {"valid":False,"status":"BLOCK","errors":["MONITOR_REGISTRY_INVALID"]}
 operators=set();infrastructure=set();domains=set();fingerprints=set()
 for m in monitors:
  operators.add(m.get("operator_id"));infrastructure.add(m.get("infrastructure_id"));domains.add(m.get("control_domain"))
  fp=m.get("key_fingerprint");fingerprints.add(fp)
  actual=p.public_key_fingerprint(m.get("public_key","")) if m.get("public_key") else {"valid":False}
  if not actual.get("valid") or actual.get("fingerprint")!=fp:e.append("MONITOR_IDENTITY_KEY_PIN_MISMATCH")
  if m.get("synthetic") is not True:e.append("MONITOR_PRODUCTION_IDENTITY_NOT_VERIFIED")
 if len(monitors)<2:e.append("MONITOR_QUORUM_SHORTFALL")
 if len(operators)<2:e.append("MONITOR_OPERATOR_INDEPENDENCE_FAILED")
 if len(infrastructure)<2:e.append("MONITOR_INFRASTRUCTURE_INDEPENDENCE_FAILED")
 if len(domains)<2:e.append("MONITOR_CONTROL_DOMAIN_INDEPENDENCE_FAILED")
 if len(fingerprints)!=len(monitors):e.append("MONITOR_KEY_REUSE_DETECTED")
 return {"valid":not e,"status":"PASS_SYNTHETIC_MONITOR_IDENTITIES" if not e else "BLOCK","production_monitor_identity_verified":False,"monitor_count":len(monitors),"errors":list(dict.fromkeys(e))}
