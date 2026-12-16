import copy,json,subprocess,tempfile,unittest,hashlib
from pathlib import Path
from ptce.provider import OpenSSLProvider
from ptce.ceremony import canonical,validate_ceremony,accept_production_evidence,validate_monitor_identities
from ptce.evidence import validate_revocation,validate_timestamp
from ptce.pipeline import live_decision
ROOT=Path(__file__).resolve().parents[1];F=ROOT/"fixtures/synthetic";P=OpenSSLProvider()
def sign_event(ev,key):
 with tempfile.TemporaryDirectory() as d:
  m=Path(d)/"msg";s=Path(d)/"sig";m.write_bytes(canonical({k:v for k,v in ev.items() if k not in ("signature","verification_key","synthetic")}))
  subprocess.run(["openssl","pkeyutl","-sign","-inkey",str(key),"-rawin","-in",str(m),"-out",str(s)],check=True,capture_output=True)
  return s.read_bytes().hex()
def transcript():
 roles=["owner","custodian","independent_witness","security_reviewer"];events=[]
 for role in roles:
  key=F/f"ceremony-{role}-private.pem";pub=F/f"ceremony-{role}-public.pem"
  e={"event_id":"event-"+role,"role":role,"person_id":"person-"+role,"action":"synthetic test trust ceremony","timestamp":1900000000,
  "fingerprint":"a"*64,"custody_verified":role=="custodian","independent":role=="independent_witness",
  "review_scope":"root-key-custody-and-fingerprint" if role=="security_reviewer" else None,
  "fingerprint_publication_channels":["out-of-band-channel-a","out-of-band-channel-b"] if role=="owner" else []}
  e["verification_key"]=str(pub);e["signature"]={"signature_hex":sign_event(e,key)}
  events.append(e)
 pins={}
 for role in roles:
  fp=P.public_key_fingerprint(F/f"ceremony-{role}-public.pem")
  pins["person-"+role]=fp["fingerprint"]
 return {"schema":"TrustCeremonyTranscript/1","synthetic":True,"authorized_signers":pins,"events":events}
class Repo32Tests(unittest.TestCase):
 def test_provider_present(self):self.assertTrue(P.inventory()["available"])
 def test_ed25519_real_synthetic_signature_verifies(self):
  r=P.verify("Ed25519",F/"ed25519-test-public.pem",(F/"message.bin").read_bytes(),(F/"ed25519-test.sig").read_bytes());self.assertTrue(r["valid"])
 def test_ecdsa_real_synthetic_signature_verifies(self):
  r=P.verify("ECDSA-P256-SHA256",F/"ecdsa-test-public.pem",(F/"message.bin").read_bytes(),(F/"ecdsa-test.sig").read_bytes());self.assertTrue(r["valid"])
 def test_rsa_pss_real_synthetic_signature_verifies(self):
  r=P.verify("RSA-PSS-SHA256",F/"rsa-test-public.pem",(F/"message.bin").read_bytes(),(F/"rsa-test.sig").read_bytes());self.assertTrue(r["valid"])
 def test_bad_ed25519_signature_blocked(self):
  s=bytearray((F/"ed25519-test.sig").read_bytes());s[0]^=1
  self.assertFalse(P.verify("Ed25519",F/"ed25519-test-public.pem",(F/"message.bin").read_bytes(),bytes(s))["valid"])
 def test_bad_ecdsa_signature_blocked(self):
  s=bytearray((F/"ecdsa-test.sig").read_bytes());s[-1]^=1
  self.assertFalse(P.verify("ECDSA-P256-SHA256",F/"ecdsa-test-public.pem",(F/"message.bin").read_bytes(),bytes(s))["valid"])
 def test_bad_rsa_pss_signature_blocked(self):
  s=bytearray((F/"rsa-test.sig").read_bytes());s[-1]^=1
  self.assertFalse(P.verify("RSA-PSS-SHA256",F/"rsa-test-public.pem",(F/"message.bin").read_bytes(),bytes(s))["valid"])
 def test_wrong_message_blocked(self):
  self.assertFalse(P.verify("Ed25519",F/"ed25519-test-public.pem",b"tampered",(F/"ed25519-test.sig").read_bytes())["valid"])
 def test_unknown_algorithm_blocked(self):
  self.assertEqual(P.verify("SHA1",F/"ed25519-test-public.pem",b"x",b"x")["status"],"BLOCK")
 def test_real_x509_synthetic_chain_validates(self):
  r=P.verify_certificate_chain(F/"leaf-test.pem",F/"intermediate-test.pem",F/"root-test.pem");self.assertTrue(r["valid"])
 def test_x509_chain_break_blocked(self):
  with tempfile.TemporaryDirectory() as d:
   bad=Path(d)/"bad.pem";bad.write_text("not a certificate")
   self.assertFalse(P.verify_certificate_chain(F/"leaf-test.pem",bad,F/"root-test.pem")["valid"])
 def test_expired_x509_chain_blocked(self):
  r=P.verify_certificate_chain(F/"leaf-test.pem",F/"intermediate-test.pem",F/"root-test.pem",attime=2200000000)
  self.assertFalse(r["valid"])
 def test_certificate_fingerprint_available(self):
  r=P.certificate_fingerprint(F/"root-test.pem");self.assertTrue(r["valid"]);self.assertEqual(len(r["fingerprint"]),64)
 def test_valid_ceremony_transcript(self):
  r=validate_ceremony(transcript(),now=1900000001);self.assertTrue(r["valid"])
 def test_forged_ceremony_transcript_blocked(self):
  t=transcript();t["events"][0]["action"]="attacker changed action"
  self.assertIn("CEREMONY_SIGNATURE_INVALID",validate_ceremony(t,now=1900000001)["errors"])
 def test_ceremony_separation_of_duties(self):
  t=transcript();t["events"][1]["person_id"]=t["events"][0]["person_id"]
  self.assertIn("CEREMONY_SEPARATION_OF_DUTIES_FAILED",validate_ceremony(t,now=1900000001)["errors"])
 def test_unpinned_signer_key_blocked(self):
  t=transcript();t["authorized_signers"]["person-owner"]="0"*64
  self.assertIn("CEREMONY_SIGNER_KEY_NOT_PINNED",validate_ceremony(t,now=1900000001)["errors"])
 def test_ceremony_fingerprint_publication_quorum(self):
  t=transcript();t["events"][0]["fingerprint_publication_channels"]=["single"]
  t["events"][0]["signature"]={"signature_hex":sign_event({k:v for k,v in t["events"][0].items() if k not in ("signature","verification_key")},F/"ceremony-owner-private.pem")}
  self.assertIn("CEREMONY_FINGERPRINT_PUBLICATION_SHORTFALL",validate_ceremony(t,now=1900000001)["errors"])
 def test_ceremony_custody_missing(self):
  t=transcript();t["events"][1]["custody_verified"]=False
  ev={k:v for k,v in t["events"][1].items() if k not in ("signature","verification_key")}
  t["events"][1]["signature"]={"signature_hex":sign_event(ev,F/"ceremony-custodian-private.pem")}
  self.assertIn("CEREMONY_CUSTODY_EVIDENCE_MISSING",validate_ceremony(t,now=1900000001)["errors"])
 def test_ceremony_expired_event_blocked(self):
  t=transcript();t["events"][0]["timestamp"]=1
  ev={k:v for k,v in t["events"][0].items() if k not in ("signature","verification_key")}
  t["events"][0]["signature"]={"signature_hex":sign_event(ev,F/"ceremony-owner-private.pem")}
  self.assertIn("CEREMONY_EVENT_TIME_INVALID",validate_ceremony(t,now=1900000001)["errors"])
 def test_monitor_identity_registry_passes_synthetic(self):
  ms=[]
  for i,role in enumerate(("owner","custodian")):
   key=F/f"ceremony-{role}-public.pem"
   ms.append({"monitor_id":f"m{i}","operator_id":f"op{i}","infrastructure_id":f"infra{i}","control_domain":f"domain{i}","public_key":str(key),"key_fingerprint":P.public_key_fingerprint(key)["fingerprint"],"synthetic":True})
  self.assertTrue(validate_monitor_identities({"schema":"MonitorIdentityRegistry/1","monitors":ms})["valid"])
 def test_monitor_collusion_blocked(self):
  ms=[]
  for i,role in enumerate(("owner","custodian")):
   key=F/f"ceremony-{role}-public.pem"
   ms.append({"monitor_id":f"m{i}","operator_id":"same","infrastructure_id":"same","control_domain":"same","public_key":str(key),"key_fingerprint":P.public_key_fingerprint(key)["fingerprint"],"synthetic":True})
  r=validate_monitor_identities({"schema":"MonitorIdentityRegistry/1","monitors":ms})
  self.assertIn("MONITOR_OPERATOR_INDEPENDENCE_FAILED",r["errors"])
 def test_production_acceptance_requires_independent_evidence(self):
  r=accept_production_evidence({"synthetic":False,"independent_review":True,"source_provenance":"INDEPENDENTLY_VERIFIABLE","custody_record":True,"fingerprint_crosscheck":True},[{"valid":True,"status":"PASS"}]);self.assertTrue(r["accepted"])
 def test_synthetic_evidence_rejected_for_production(self):
  r=accept_production_evidence({"synthetic":True},[]);self.assertFalse(r["accepted"]);self.assertIn("SYNTHETIC_EVIDENCE_NOT_PRODUCTION",r["errors"])
 def test_missing_crypto_proof_blocks_acceptance(self):
  r=accept_production_evidence({"synthetic":False},[]);self.assertIn("CRYPTOGRAPHIC_EVIDENCE_NOT_VERIFIED",r["errors"])
 def test_revocation_good_signed_fixture(self):
  rec={"schema":"SyntheticRevocationEvidence/1","serial":"TEST-01","status":"GOOD","this_update":1900000000,"next_update":1900003600,"nonce":"n1","synthetic":True}
  rec["signature"]={"signature_hex":sign_event(rec,F/"ceremony-owner-private.pem")}
  self.assertTrue(validate_revocation(rec,"TEST-01",1900000010,F/"ceremony-owner-public.pem")["valid"])
 def test_revoked_certificate_blocked(self):
  rec={"schema":"SyntheticRevocationEvidence/1","serial":"TEST-01","status":"REVOKED","this_update":1900000000,"next_update":1900003600,"nonce":"n2","synthetic":True}
  rec["signature"]={"signature_hex":sign_event(rec,F/"ceremony-owner-private.pem")}
  self.assertIn("CERT_REVOKED",validate_revocation(rec,"TEST-01",1900000010,F/"ceremony-owner-public.pem")["errors"])
 def test_stale_revocation_blocked(self):
  rec={"schema":"SyntheticRevocationEvidence/1","serial":"TEST-01","status":"GOOD","this_update":1890000000,"next_update":1890003600,"nonce":"n3","synthetic":True}
  rec["signature"]={"signature_hex":sign_event(rec,F/"ceremony-owner-private.pem")}
  self.assertIn("REVOCATION_STALE",validate_revocation(rec,"TEST-01",1900000010,F/"ceremony-owner-public.pem")["errors"])
 def test_forged_revocation_blocked(self):
  rec={"schema":"SyntheticRevocationEvidence/1","serial":"TEST-01","status":"GOOD","this_update":1900000000,"next_update":1900003600,"nonce":"n4","synthetic":True,"signature":{"signature_hex":"00"}}
  self.assertIn("REVOCATION_SIGNATURE_INVALID",validate_revocation(rec,"TEST-01",1900000010,F/"ceremony-owner-public.pem")["errors"])
 def test_tsa_fresh_signed_fixture(self):
  t={"schema":"SyntheticTimestampEvidence/1","authority_id":"synthetic-tsa","evidence_digest":"a"*64,"issued_at":1900000000,"nonce":"tsa-n1","synthetic":True}
  t["signature"]={"signature_hex":sign_event(t,F/"ceremony-owner-private.pem")}
  self.assertTrue(validate_timestamp(t,"a"*64,1900000010,F/"ceremony-owner-public.pem")["valid"])
 def test_stale_tsa_blocked(self):
  t={"schema":"SyntheticTimestampEvidence/1","authority_id":"synthetic-tsa","evidence_digest":"a"*64,"issued_at":1890000000,"nonce":"tsa-n2","synthetic":True}
  t["signature"]={"signature_hex":sign_event(t,F/"ceremony-owner-private.pem")}
  self.assertIn("TSA_STALE",validate_timestamp(t,"a"*64,1900000010,F/"ceremony-owner-public.pem")["errors"])
 def test_tsa_digest_binding_blocked(self):
  t={"schema":"SyntheticTimestampEvidence/1","authority_id":"synthetic-tsa","evidence_digest":"a"*64,"issued_at":1900000000,"nonce":"tsa-n3","synthetic":True}
  t["signature"]={"signature_hex":sign_event(t,F/"ceremony-owner-private.pem")}
  self.assertIn("TSA_EVIDENCE_BINDING_INVALID",validate_timestamp(t,"b"*64,1900000010,F/"ceremony-owner-public.pem")["errors"])
 def test_live_pipeline_blocked_l0(self):
  r=live_decision();self.assertEqual(r["decision"],"BLOCK");self.assertEqual(r["production_crypto_provider"],"NOT_VERIFIED_FOR_PRODUCTION")
  self.assertEqual(r["trust_ceremony_evidence"],"MISSING");self.assertEqual(r["readiness_level"],"L0_BLOCKED");self.assertEqual(r["l3_status"],"NOT_REACHED")
 def test_execution_disabled(self):
  self.assertFalse(any(live_decision()["execution"].values()))
 def test_fuzz_signature_garbage_fails_closed(self):
  for b in (b"",b"x",b"\x00"*64,b"\xff"*128):
   self.assertFalse(P.verify("Ed25519",F/"ed25519-test-public.pem",b"test",b)["valid"])
 def test_fuzz_ceremony_shape_fails_closed(self):
  for v in (None,True,{},[],0):
   t={"schema":"TrustCeremonyTranscript/1","synthetic":True,"authorized_signers":{},"events":v}
   self.assertFalse(validate_ceremony(t)["valid"])
if __name__=="__main__":unittest.main(verbosity=2)
