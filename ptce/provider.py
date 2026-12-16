"""OpenSSL CLI adapter. Uses only an already-installed provider; never installs or fetches."""
from __future__ import annotations
import hashlib,shutil,subprocess,tempfile
from pathlib import Path
PROFILES={"Ed25519":"ed25519","ECDSA-P256-SHA256":"ecdsa","RSA-PSS-SHA256":"rsa-pss"}
class ProviderUnavailable(RuntimeError):pass
class OpenSSLProvider:
 def __init__(self, executable=None, timeout=5):
  self.executable=executable or shutil.which("openssl");self.timeout=timeout
 def inventory(self):
  if not self.executable:return {"available":False,"reason":"openssl CLI absent"}
  def run(args):
   try:
    r=subprocess.run([self.executable,*args],capture_output=True,text=True,timeout=self.timeout,check=False)
    return {"exit_code":r.returncode,"stdout":r.stdout,"stderr":r.stderr}
   except Exception as e:return {"exit_code":None,"stdout":"","stderr":type(e).__name__}
  v=run(["version"]);p=run(["list","-providers"]);a=run(["list","-signature-algorithms"])
  text=(a["stdout"] or "").upper()
  return {"available":v["exit_code"]==0,"executable":self.executable,"version":v["stdout"].strip(),
   "providers":p["stdout"],"algorithms":{"Ed25519":"ED25519" in text,"ECDSA":"ECDSA" in text,"RSA":"RSA" in text},
   "python_crypto_packages":{"cryptography":"NOT_CHECKED_BY_PROVIDER_ADAPTER","nacl":"NOT_CHECKED_BY_PROVIDER_ADAPTER"}}
 def _run(self,args):
  if not self.executable:raise ProviderUnavailable("OpenSSL CLI unavailable")
  try:r=subprocess.run([self.executable,*args],capture_output=True,timeout=self.timeout,check=False)
  except Exception as e:raise ProviderUnavailable(type(e).__name__) from e
  return r.returncode==0
 def verify(self,algorithm,public_key,data,signature):
  if algorithm not in PROFILES:return {"valid":False,"status":"BLOCK","reason":"algorithm not allowlisted","provider":"OpenSSL"}
  pub=Path(public_key); 
  if not pub.is_file():return {"valid":False,"status":"BLOCK","reason":"public key file missing","provider":"OpenSSL"}
  with tempfile.TemporaryDirectory(prefix="ptce-verify-") as td:
   d=Path(td);msg=d/"message.bin";sig=d/"signature.bin";msg.write_bytes(data);sig.write_bytes(signature)
   if algorithm=="Ed25519":args=["pkeyutl","-verify","-pubin","-inkey",str(pub),"-rawin","-in",str(msg),"-sigfile",str(sig)]
   elif algorithm=="ECDSA-P256-SHA256":args=["dgst","-sha256","-verify",str(pub),"-signature",str(sig),str(msg)]
   else:args=["dgst","-sha256","-verify",str(pub),"-signature",str(sig),"-sigopt","rsa_padding_mode:pss","-sigopt","rsa_pss_saltlen:digest",str(msg)]
   try:ok=self._run(args)
   except ProviderUnavailable as e:return {"valid":False,"status":"NOT_VERIFIED","reason":str(e),"provider":"OpenSSL"}
  return {"valid":ok,"status":"PASS_SYNTHETIC_CRYPTO" if ok else "BLOCK","reason":"OpenSSL signature verification passed" if ok else "signature verification failed","provider":"OpenSSL","production_assurance":False}
 def verify_certificate_chain(self,leaf,intermediate,root,purpose="codesign",attime=None):
  for p in (leaf,intermediate,root):
   if not Path(p).is_file():return {"valid":False,"status":"BLOCK","reason":"certificate file missing"}
  try:
   with tempfile.TemporaryDirectory(prefix="ptce-chain-") as td:
    untrusted=Path(td)/"intermediate.pem";untrusted.write_bytes(Path(intermediate).read_bytes())
    args=[self.executable,"verify","-CAfile",str(root),"-untrusted",str(untrusted),"-purpose",purpose]
    if attime is not None:args.extend(["-attime",str(int(attime))])
    args.append(str(leaf))
    r=subprocess.run(args,capture_output=True,text=True,timeout=self.timeout,check=False)
  except Exception as e:return {"valid":False,"status":"NOT_VERIFIED","reason":type(e).__name__}
  return {"valid":r.returncode==0,"status":"PASS_SYNTHETIC_X509" if r.returncode==0 else "BLOCK","reason":(r.stdout+r.stderr).strip(),"provider":"OpenSSL","production_assurance":False}
 def public_key_fingerprint(self,public_key):
  try:
   r=subprocess.run([self.executable,"pkey","-pubin","-in",str(public_key),"-outform","DER"],capture_output=True,timeout=self.timeout,check=False)
   if r.returncode:return {"valid":False,"status":"BLOCK"}
   return {"valid":True,"status":"PASS_SYNTHETIC_KEY","fingerprint":hashlib.sha256(r.stdout).hexdigest(),"production_assurance":False}
  except Exception:return {"valid":False,"status":"NOT_VERIFIED"}
 def certificate_fingerprint(self,cert):
  try:r=subprocess.run([self.executable,"x509","-in",str(cert),"-noout","-fingerprint","-sha256"],capture_output=True,text=True,timeout=self.timeout,check=False)
  except Exception:return {"valid":False,"status":"NOT_VERIFIED"}
  if r.returncode:return {"valid":False,"status":"BLOCK","reason":r.stderr.strip()}
  return {"valid":True,"status":"PASS_SYNTHETIC_X509","fingerprint":r.stdout.strip().split("=",1)[-1].replace(":","").lower(),"production_assurance":False}
