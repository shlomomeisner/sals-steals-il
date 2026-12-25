import base64,hashlib,io,os,subprocess,sys,tempfile,zipfile
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey as K,X25519PublicKey as P
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305 as C
from cryptography.hazmat.primitives.serialization import Encoding as E,PublicFormat as F
s=os.environ.pop("LOCK","").strip()
if len(s)<32:sys.exit("LOCK" if not s else "LOCK is too short")
k=K.from_private_bytes(hashlib.scrypt(s.encode(),salt=b"reader",n=2**15,r=8,p=1,maxmem=2**27,dklen=32))
u=k.public_key().public_bytes(E.Raw,F.Raw)
if sys.argv[1]=="key":open(sys.argv[2],"w").write(base64.b64encode(u).decode());sys.exit()
try:
    b=open("bundle","rb").read()
    z=zipfile.ZipFile(io.BytesIO(C(hashlib.sha256(k.exchange(P.from_public_bytes(b[:32]))+b[:32]+u).digest()).decrypt(b[32:44],b[44:],None)))
    t=tempfile.mkdtemp();z.extractall(t)
except Exception:sys.exit("could not open the bundle")
sys.exit(subprocess.run([sys.executable,"main.py",sys.argv[1],os.path.abspath(sys.argv[2])],cwd=t,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode)
