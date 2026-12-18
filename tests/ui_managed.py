"""Disposable HTTPS fixture for Node Playwright. Isolated credentials and simulated inventory."""
import base64
import datetime
import json
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0,"backend")
import web
from gateway import Managed, Server, LocalHandler
from accounts import totp
from membership import Members


def fixture(d,s):
    import os
    from unittest.mock import patch
    os.environ["CREDENTIALS_DIRECTORY"]=str(d)
    (d/"otp.key").write_bytes(secrets.token_bytes(32))
    secret=base64.b32encode(secrets.token_bytes(20)).decode()
    password=secrets.token_urlsafe(27)
    key=ec.generate_private_key(ec.SECP256R1())
    name=x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,"localhost")])
    now=datetime.datetime.now(datetime.timezone.utc)
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name)
          .serial_number(x509.random_serial_number()).public_key(key.public_key())
          .not_valid_before(now-datetime.timedelta(minutes=1))
          .not_valid_after(now+datetime.timedelta(hours=1))
          .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]),False)
          .sign(key,hashes.SHA256()))
    (d/"key").write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    (d/"crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(d/"crt",d/"key")
    s.socket=context.wrap_socket(s.socket,server_side=True)
    s.host="127.0.0.1:"+str(s.server_port)
    with patch("time.time",return_value=time.time()-30):
        pair,_=Members(d/"accounts.db").founder("founder",password,secret,["local"])
    s.hub=Managed(d/"accounts.db")
    web.DEMO=True
    web.journal=web.Journal(d/"history.db")
    web.agent=web.demo
    threading.Thread(target=s.serve_forever,daemon=True).start()
    try:
        subprocess.run(["node","tests/ui_managed.cjs"],input=json.dumps(dict(host=s.host,pair=pair,
            password=password,otp=totp(secret,int(time.time())//30))),text=True,check=True,timeout=70)
    finally:
        s.shutdown()


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp, Server(("127.0.0.1",0),LocalHandler) as server:
        fixture(Path(tmp),server)
