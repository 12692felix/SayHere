"""SayHere v1: speak into your phone, text appears at your laptop cursor."""
import datetime
import ipaddress
import secrets
import socket
import sys
import threading
from pathlib import Path

import qrcode
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from typer import press, type_text

PORT = 8765
TOKEN_FILE = Path(__file__).with_name("token.txt")
if not TOKEN_FILE.exists():  # delete the file to disconnect old phones
    TOKEN_FILE.write_text(secrets.token_urlsafe(16))
TOKEN = TOKEN_FILE.read_text().strip()
PAGE = Path(__file__).with_name("index.html")
lock = threading.Lock()  # one action types at a time
last_length = 0  # size of the last message, for Undo
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


class Message(BaseModel):
    text: str = Field(max_length=5000)


def check_token(x_token: str = Header("")):
    if not secrets.compare_digest(x_token.encode(), TOKEN.encode()):
        raise HTTPException(401, "Scan the QR code again")


@app.get("/")
def page():
    return FileResponse(PAGE)


def asset(name: str):
    app.get("/" + name)(lambda: FileResponse(PAGE.with_name(name)))


for name in ("manifest.json", "sw.js", "icon-192.png", "icon-512.png"):
    asset(name)


@app.get("/ping", dependencies=[Depends(check_token)])
def ping():
    return {"ok": True}


@app.post("/send", dependencies=[Depends(check_token)])
def send(message: Message):
    global last_length
    text = " ".join(message.text.split())  # no line breaks, so nothing auto-submits
    if not text:
        raise HTTPException(400, "Nothing to send")
    with lock:
        try:
            type_text(text + " ")
            last_length = len(text) + 1
        except OSError as error:
            raise HTTPException(500, str(error))
    return {"typed": len(text)}


@app.post("/key/{name}", dependencies=[Depends(check_token)])
def key(name: str):
    global last_length
    if name not in ("enter", "backspace", "undo"):
        raise HTTPException(404, "Unknown key")
    with lock:
        if name == "undo" and not last_length:
            raise HTTPException(400, "Nothing to undo")
        try:
            if name == "undo":
                press("backspace", last_length)
            else:
                press(name)
        except OSError as error:
            raise HTTPException(500, str(error))
        last_length = 0  # the cursor text has changed
    return {"ok": True}


def certificate(ip: str):
    """A private authority for this one address, so Chrome fully trusts the page."""
    folder = Path(__file__).parent
    ca_file = folder / f"sayhere-ca-{ip}.crt"
    cert_file, key_file = folder / f"server-{ip}.pem", folder / f"serverkey-{ip}.pem"
    if not all(f.exists() for f in (ca_file, cert_file, key_file)):
        ca_key = ec.generate_private_key(ec.SECP256R1())  # never saved to disk
        key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"SayHere {ip}")])
        host = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ip)])
        address = ipaddress.ip_address(ip)
        now = datetime.datetime.now(datetime.timezone.utc)

        def build(subject, public):
            return (x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name)
                    .public_key(public).serial_number(x509.random_serial_number())
                    .not_valid_before(now - datetime.timedelta(days=1))
                    .not_valid_after(now + datetime.timedelta(days=365)))

        usage = dict.fromkeys(("content_commitment", "key_encipherment", "data_encipherment",
                               "key_agreement", "encipher_only", "decipher_only",
                               "digital_signature", "crl_sign"), False)
        ca = (build(ca_name, ca_key.public_key())
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
              .add_extension(x509.KeyUsage(key_cert_sign=True, **usage), critical=True)
              .add_extension(x509.NameConstraints(
                  [x509.IPAddress(ipaddress.ip_network(f"{ip}/32"))], None), critical=True)
              .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)
              .sign(ca_key, hashes.SHA256()))
        leaf = (build(host, key.public_key())
                .add_extension(x509.SubjectAlternativeName([x509.IPAddress(address)]), False)
                .add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]), False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False)
                .sign(ca_key, hashes.SHA256()))
        pem = serialization.Encoding.PEM
        ca_file.write_bytes(ca.public_bytes(pem))
        cert_file.write_bytes(leaf.public_bytes(pem))
        key_file.write_bytes(key.private_bytes(
            pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return str(cert_file), str(key_file)


def lan_ip() -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("8.8.8.8", 80))  # picks the network card; sends nothing
            return s.getsockname()[0]
        except OSError:
            return socket.gethostbyname(socket.gethostname())


if __name__ == "__main__":
    if sys.platform != "win32":
        sys.exit("SayHere v1 types on Windows only.")
    ip = sys.argv[1] if len(sys.argv) > 1 else lan_ip()
    url = f"https://{ip}:{PORT}/#{TOKEN}"  # the part after # never reaches server logs
    qr = qrcode.QRCode(border=2)
    qr.add_data(url)
    qr.print_ascii(invert=True)
    print(f"\nScan the code, or open on your phone:\n{url}\n")
    cert, key_path = certificate(ip)
    uvicorn.run(app, host="0.0.0.0", port=PORT, log_level="warning",
                ssl_certfile=cert, ssl_keyfile=key_path)