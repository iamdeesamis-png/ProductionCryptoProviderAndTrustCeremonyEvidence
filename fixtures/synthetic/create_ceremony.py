"""Create a signed synthetic ceremony transcript using local test-only Ed25519 keys."""
import hashlib,json,subprocess,tempfile
from pathlib import Path
D=Path(__file__).resolve().parent
def canon(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
roles=("owner","custodian","independent_witness","security_reviewer")
events=[];pins={}
for role in roles:
 pub=D/f"ceremony-{role}-public.pem";priv=D/f"ceremony-{role}-private.pem"
 der=subprocess.check_output(["openssl","pkey","-pubin","-in",str(pub),"-outform","DER"])
 person="person-"+role;pins[person]=hashlib.sha256(der).hexdigest()
 e={"event_id":"synthetic-"+role,"role":role,"person_id":person,"action":"synthetic test trust ceremony",
 "timestamp":1900000000,"fingerprint":"a"*64,"custody_verified":role=="custodian",
 "independent":role=="independent_witness","review_scope":"root-key-custody-and-fingerprint" if role=="security_reviewer" else None,
 "fingerprint_publication_channels":["offline-channel-a","offline-channel-b"] if role=="owner" else []}
 with tempfile.TemporaryDirectory() as td:
  msg=Path(td)/"event.json";sig=Path(td)/"event.sig";msg.write_bytes(canon(e))
  subprocess.run(["openssl","pkeyutl","-sign","-inkey",str(priv),"-rawin","-in",str(msg),"-out",str(sig)],check=True,capture_output=True)
  e["signature"]={"signature_hex":sig.read_bytes().hex()}
 e["verification_key"]=str(pub);events.append(e)
out={"schema":"TrustCeremonyTranscript/1","synthetic":True,"authorized_signers":pins,"events":events,
"notice":"Synthetic-only demonstration. No production people, keys, custody, fingerprint publication or ceremony."}
(D/"ceremony-transcript.json").write_text(json.dumps(out,indent=2,sort_keys=True)+"\n")
