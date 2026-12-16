from .ceremony import canonical
from .provider import OpenSSLProvider
def verify_signed_record(record,public_key,algorithm="Ed25519",provider=None):
 p=provider or OpenSSLProvider()
 signed={k:v for k,v in record.items() if k not in ("signature","verification_key","synthetic")}
 sig=record.get("signature",{})
 try:b=bytes.fromhex(sig.get("signature_hex",""))
 except (TypeError,ValueError):b=b""
 r=p.verify(algorithm,public_key,canonical(signed),b)
 return {**r,"synthetic":record.get("synthetic") is True}
def validate_revocation(record,certificate_serial,now,public_key,provider=None,max_age=3600):
 e=[]
 if record.get("schema") not in ("RevocationEvidence/1","SyntheticRevocationEvidence/1"):e.append("REVOCATION_SCHEMA_INVALID")
 if record.get("serial")!=certificate_serial:e.append("REVOCATION_SERIAL_MISMATCH")
 if record.get("status") not in ("GOOD","REVOKED","SUSPENDED"):e.append("REVOCATION_STATUS_UNKNOWN")
 if record.get("status") in ("REVOKED","SUSPENDED"):e.append("CERT_"+record["status"])
 if not isinstance(record.get("this_update"),int) or not isinstance(record.get("next_update"),int) or now<record.get("this_update",0) or now>record.get("next_update",0) or now-record.get("this_update",0)>max_age:e.append("REVOCATION_STALE")
 sig=verify_signed_record(record,public_key,provider=provider)
 if not sig["valid"]:e.append("REVOCATION_SIGNATURE_INVALID")
 return {"valid":not e,"status":"PASS_SYNTHETIC_EVIDENCE" if not e else "BLOCK","production_revocation_verified":False,"errors":e}
def validate_timestamp(token,evidence_digest,now,public_key,provider=None,max_age=300,max_skew=60):
 e=[]
 if token.get("schema") not in ("TimestampEvidence/1","SyntheticTimestampEvidence/1"):e.append("TSA_SCHEMA_INVALID")
 if token.get("evidence_digest")!=evidence_digest:e.append("TSA_EVIDENCE_BINDING_INVALID")
 if not isinstance(token.get("issued_at"),int) or now-token.get("issued_at",now)>max_age:e.append("TSA_STALE")
 if isinstance(token.get("issued_at"),int) and token["issued_at"]>now+max_skew:e.append("TSA_FUTURE")
 if not token.get("nonce") or not token.get("authority_id"):e.append("TSA_IDENTITY_OR_NONCE_MISSING")
 sig=verify_signed_record(token,public_key,provider=provider)
 if not sig["valid"]:e.append("TSA_SIGNATURE_INVALID")
 return {"valid":not e,"status":"PASS_SYNTHETIC_EVIDENCE" if not e else "BLOCK","production_tsa_verified":False,"errors":e}
