# Verschlüsselt ein Update für Nicos Handy: python3 verschluesseln.py klartext.json briefing.json
# klartext.json: {"id","zeit"(ms),"titel","kurz","abschnitte":[{"titel","text"}]}. Nur das Handy hat den passenden geheimen Schlüssel.
import sys,json,os,base64
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
d=json.load(open(sys.argv[1],encoding='utf8')); assert d['id'] and isinstance(d['zeit'],int) and d['titel'] and d['abschnitte'] and all(a['titel'] and a['text'] for a in d['abschnitte'])
pub=serialization.load_der_public_key(base64.b64decode(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'handy.pub')).read()))
k,n=AESGCM.generate_key(256),os.urandom(12); b=lambda x:base64.b64encode(x).decode()
o={'id':d['id'],'k':b(pub.encrypt(k,padding.OAEP(padding.MGF1(hashes.SHA256()),hashes.SHA256(),None))),'n':b(n),'d':b(AESGCM(k).encrypt(n,json.dumps(d,ensure_ascii=False).encode(),d['id'].encode()))}
if d.get('ab'): o['ab']=int(d['ab'])  # frühestens dann melden
json.dump(o,open(sys.argv[2],'w'))
