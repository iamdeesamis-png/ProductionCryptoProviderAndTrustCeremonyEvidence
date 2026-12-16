import argparse,json,hashlib,sys
from pathlib import Path
from .provider import OpenSSLProvider
from .pipeline import live_decision
from .audit import Audit
from .ceremony import validate_ceremony,accept_production_evidence
from .evidence import validate_revocation,validate_timestamp
def write(p,x):p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(x,indent=2,sort_keys=True)+"\n")
def main():
 ap=argparse.ArgumentParser(prog="ptce");sp=ap.add_subparsers(dest="cmd",required=True)
 for n in ("inventory","evaluate-live","verify-audit","verify-ceremony","verify-evidence","verify-bundle"):sp.add_parser(n)
 a=ap.parse_args();base=Path(__file__).resolve().parent.parent;fix=base/"fixtures/synthetic";out=base/"examples"
 if a.cmd=="inventory":print(json.dumps(OpenSSLProvider().inventory(),indent=2));return
 if a.cmd=="verify-audit":print(json.dumps(Audit(out/"audit.jsonl").verify(),indent=2));return
 if a.cmd=="verify-bundle":
  b=json.loads((out/"offline-trust-ceremony-bundle.json").read_text());h=b.pop("bundle_sha256","")
  print(json.dumps({"valid":hashlib.sha256(json.dumps(b,sort_keys=True,separators=(",",":")).encode()).hexdigest()==h,"bundle_sha256":h},indent=2));return
 if a.cmd=="verify-ceremony":
  x=json.loads((fix/"ceremony-transcript.json").read_text());print(json.dumps(validate_ceremony(x),indent=2));return
 if a.cmd=="verify-evidence":
  x=json.loads((fix/"evidence-decisions.json").read_text());print(json.dumps(x,indent=2));return
 live=live_decision();write(out/"live-production-crypto-trust-ceremony-decision.json",live)
 audit=Audit(out/"audit.jsonl");audit.append({"event":"LIVE_PRODUCTION_TRUST_CEREMONY_EVALUATED","decision":"BLOCK","status":"NOT_VERIFIED","reason":"Production trust ceremony evidence missing"})
 bundle={"schema":"ProductionCryptoTrustCeremonyOfflineBundle/1","live_decision":live,"audit":audit.verify(),"provider_inventory":OpenSSLProvider().inventory(),"synthetic_fixtures_separate":True,"execution":{"deployment_permitted":False,"deployment_executed":False,"release_executed":False}}
 bundle["bundle_sha256"]=hashlib.sha256(json.dumps(bundle,sort_keys=True,separators=(",",":")).encode()).hexdigest()
 write(out/"offline-trust-ceremony-bundle.json",bundle);print(json.dumps(live,indent=2))
if __name__=="__main__":main()
