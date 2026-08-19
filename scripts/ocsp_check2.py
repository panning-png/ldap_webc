# -*- coding: utf-8 -*-
import hashlib, ssl, urllib.request, base64
from ldap3 import Server, Connection, ALL, BASE
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import Encoding
import cryptography.x509.ocsp as ocsp

HOST = '192.168.204.166'
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE

# 1. Fetch CA cert from LDAP
server = Server(HOST, get_info=ALL)
conn = Connection(server, auto_bind=True)
conn.search('cn=43816C9EC7C7A7A40CD295D8BE08415C9172C36A,ou=cACertificates,dc=ca,dc=local',
            '(objectClass=*)', search_scope=BASE, attributes=['cACertificate;binary'])
if not conn.entries:
    print('CA cert fetch failed'); raise SystemExit
ca_der = conn.entries[0]['cACertificate;binary'].raw_values[0]
conn.unbind()
ca_cert = x509.load_der_x509_certificate(ca_der)
print('=== CA cert from LDAP ===')
print('  Subject:', ca_cert.subject.rfc4514_string())
print('  SHA1   :', hashlib.sha1(ca_der).hexdigest().upper())
print('  OU name check (43816C9E...):', hashlib.sha1(ca_der).hexdigest().upper() == '43816C9EC7C7A7A40CD295D8BE08415C9172C36A')

# 2. Verify user cert signature
with open('user_sign_cert_ldap_test_20260819160232.pem', 'rb') as f:
    user_cert = x509.load_pem_x509_certificate(f.read())
import cryptography.exceptions as ce
try:
    ca_cert.public_key().verify(user_cert.signature, user_cert.tbs_certificate_bytes,
                                user_cert.signature_hash_algorithm)
    print('  User cert signature by this CA: VALID')
except ce.InvalidSignature:
    print('  User cert signature: INVALID')

# 3. Build OCSP request
builder = ocsp.OCSPRequestBuilder().add_certificate(user_cert, ca_cert, hashes.SHA1())
req_der = builder.build().public_bytes(serialization.Encoding.DER)
print()
print('=== OCSP request built (%d bytes) ===' % len(req_der))

# 4. Probe candidate OCSP endpoints
b64 = base64.b64encode(req_der).decode()
candidates = [
    ('POST', '/ejbca/publicweb/status/ocsp', req_der),
    ('POST', '/ocsp', req_der),
    ('POST', '/status/ocsp', req_der),
    ('POST', '/publicweb/status/ocsp', req_der),
    ('POST', '/ejbca/status/ocsp', req_der),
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
            body = r.read(200)
            ctype = r.headers.get('Content-Type', '')
            print('  [%s %s] HTTP %d %s first=%s' % (method, path[:55], r.status, ctype, body[:40]))
    except urllib.error.HTTPError as e:
        print('  [%s %s] HTTP %d' % (method, path[:55], e.code))
    except Exception as e:
        print('  [%s %s] %s' % (method, path[:55], e))

# 5. Try port 8443 without /ejbca prefix and other common ports for OCSP
import socket
for port in (8080, 8443, 8444, 443, 80, 9443, 8180):
    s = socket.socket(); s.settimeout(2)
    try:
        s.connect((HOST, port)); print('  port %d OPEN' % port)
    except Exception:
        pass
    finally:
        s.close()
