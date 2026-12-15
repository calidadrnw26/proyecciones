"""Abre o cierra el paquete cifrado con el código y los datos de las proyecciones.
  python3 fuente.py abrir  fuente.enc.json <PIN corporativo> <carpeta>
  python3 fuente.py cerrar <carpeta> <PIN corporativo> fuente.enc.json
El PIN corporativo está en el doc del proyecto claude/Proyecciones_PINs.md."""
import sys, os, json, base64, secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
IT = 300000
kdf = lambda pin, salt: PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=IT).derive(pin.encode())
if sys.argv[1] == "abrir":
    o = json.load(open(sys.argv[2])); d = lambda k: base64.b64decode(o[k])
    files = json.loads(AESGCM(kdf(sys.argv[3], d("salt"))).decrypt(d("iv"), d("ct"), None))
    for p, txt in files.items():
        f = os.path.join(sys.argv[4], p); os.makedirs(os.path.dirname(f) or ".", exist_ok=True); open(f, "w").write(txt)
    print("abierto:", len(files), "archivos")
else:
    root = sys.argv[2]; files = {}
    for r, _, F in os.walk(root):
        for n in F:
            p = os.path.relpath(os.path.join(r, n), root)
            if p.split(os.sep)[0] in ("site", "unico", "salida", "pdf", ".git") or "/site/" in p or p.endswith((".pdf", ".png", ".log", ".enc.json")) or n in ("pins.json", "fuente.py", ".env") or n.startswith(".env") and n != ".env.example" or p.split(os.sep)[:2] in (["foodbot", "muestras"], ["foodbot", "cache"]) or "__pycache__" in p.split(os.sep) or n.startswith(("data_semana", "days_calc", "resumen_", "pdf_tmp")): continue
            files[p] = open(os.path.join(r, n)).read()
    salt, iv = secrets.token_bytes(16), secrets.token_bytes(12)
    ct = AESGCM(kdf(sys.argv[3], salt)).encrypt(iv, json.dumps(files, ensure_ascii=False).encode(), None)
    b = lambda x: base64.b64encode(x).decode()
    json.dump({"salt": b(salt), "iv": b(iv), "ct": b(ct), "it": IT}, open(sys.argv[4], "w"))
    print("cerrado:", len(files), "archivos")
