# -*- coding: utf-8 -*-
import hashlib, ssl, urllib.request, base64
from ldap3 import Server, Connection, ALL, BASE
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
import cryptography.x509.ocsp as ocsp

HOST = '192.168.204.166'
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE

server = Server(HOST, get_info=ALL)
conn = Connection(server, auto_bind=True)
conn.search('cn=43816C9EC7C7A7A40CD295D8BE08415C9172C36A,ou=cACertificates,dc=ca,dc=local',
            '(objectClass=*)', search_scope=BASE, attributes=['cACertificate;binary'])
ca_der = conn.entries[0]['cACertificate;binary'].raw_values[0]
conn.unbind()
ca_cert = x509.load_der_x509_certificate(ca_der)
print('=== CA cert (from LDAP cn=43816C9E...) ===')
print('  Subject :', ca_cert.subject.rfc4514_string())
print('  SHA1    :', hashlib.sha1(ca_der).hexdigest().upper())
print('  SHA1(DN DER):', hashlib.sha1(ca_cert.subject.public_bytes()).hexdigest().upper())
print('  Valid   :', ca_cert.not_valid_before_utc, '->', ca_cert.not_valid_after_utc)

with open('user_sign_cert_ldap_test_20260819160232.pem', 'rb') as f:
    user_cert = x509.load_pem_x509_certificate(f.read())

# verify with explicit hash digest
hash_alg = user_cert.signature_hash_algorithm
d = hashes.Hash(hash_alg); d.update(user_cert.tbs_certificate_bytes); digest = d.finalize()
import cryptography.exceptions as ce
try:
    ca_cert.public_key().verify(user_cert.signature, digest, padding.PKCS1v15(), hash_alg)
    print('  User cert signature: VALID with this CA key')
    CA_OK = True
except ce.InvalidSignature:
    print('  User cert signature: INVALID with this CA key (CA may have been renewed)')
    CA_OK = False

# build OCSP request (still try - responder may answer unknown)
builder = ocsp.OCSPRequestBuilder().add_certificate(user_cert, ca_cert, hashes.SHA1())
req_der = builder.build().public_bytes(serialization.Encoding.DER)
print()
print('=== Probe OCSP endpoints ===')
b64 = base64.b64encode(req_der).decode()
candidates = [
    ('POST', '/ejbca/publicweb/status/ocsp', req_der),
    ('POST', '/ocsp', req_der),
    ('POST', '/status/ocsp', req_der),
    ('POST', '/publicweb/status/ocsp', req_der),
    ('GET',  '/ejbca/publicweb/status/ocsp/' + b64, None),
    ('GET',  '/ocsp/' + b64, None),
]
for method, path, data in candidates:
    try:
        if method == 'POST':
            req = urllib.request.Request('https://%s:8443%s' % (HOST, path), data=data, method='POST')
            req.add_header('Content-Type', 'application/ocsp-request')
        else:
            req = urllib.request.Request('https://%s:8443%s' % (HOST, path))
        with urllib.request.urlopen(req, timeout=8, context=ctx) as r:
            body = r.read(300)
            ctype = r.headers.get('Content-Type', '')
            print('  [%s %s] HTTP %d %s body=%s' % (method, path[:52], r.status, ctype, body[:36]))
    except urllib.error.HTTPError as e:
        print('  [%s %s] HTTP %d' % (method, path[:52], e.code))
    except Exception as e:
        print('  [%s %s] %s' % (method, path[:52], e))

import socket
print()
print('=== Open ports on CA host ===')
for port in (80, 443, 8080, 8081, 8180, 8443, 8444, 9443):
    s = socket.socket(); s.settimeout(2)
    try:
        s.connect((HOST, port)); print('  port %d: OPEN' % port)
    except Exception:
        pass
    finally:
        s.close()
