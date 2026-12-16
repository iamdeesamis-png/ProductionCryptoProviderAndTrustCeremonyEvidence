import json,hashlib
from pathlib import Path
from .ceremony import canonical
def h(b):return hashlib.sha256(b).hexdigest()
class Audit:
 def __init__(self,path):self.path=Path(path)
 def append(self,event):
  rows=self.path.read_text().splitlines() if self.path.exists() else []
  prev=json.loads(rows[-1])["hash"] if rows else "0"*64
  safe={k:event[k] for k in ("event","decision","status","reason","evidence_digest","provider") if k in event}
  x={"seq":len(rows)+1,"previous_hash":prev,"event":safe,"secrets_included":False}
  x["hash"]=h(canonical(x));self.path.parent.mkdir(parents=True,exist_ok=True)
  with self.path.open("a") as f:f.write(canonical(x).decode()+"\n")
  return x
 def verify(self):
  prev="0"*64;n=0
  if not self.path.exists():return {"valid":True,"entries":0,"head":prev}
  for line in self.path.read_text().splitlines():
   x=json.loads(line);v=x.pop("hash")
   if x.get("seq")!=n+1 or x.get("previous_hash")!=prev or h(canonical(x))!=v:raise ValueError("audit chain invalid")
   prev=v;n+=1
  return {"valid":True,"entries":n,"head":prev}
