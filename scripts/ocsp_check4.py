# -*- coding: utf-8 -*-
import hashlib, ssl, urllib.request, base64, re
from ldap3 import Server, Connection, ALL, BASE
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
import cryptography.x509.ocsp as ocsp
import cryptography.exceptions as ce

HOST = '192.168.204.166'
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE

# 1. CA cert entry metadata + fixed signature verify
server = Server(HOST, get_info=ALL)
conn = Connection(server, auto_bind=True)
conn.search('cn=43816C9EC7C7A7A40CD295D8BE08415C9172C36A,ou=cACertificates,dc=ca,dc=local',
            '(objectClass=*)', search_scope=BASE, attributes=['cACertificate;binary', 'createTimestamp', 'modifyTimestamp'])
e = conn.entries[0]
ca_der = e['cACertificate;binary'].raw_values[0]
print('CA entry created:', e.createTimestamp.value, 'modified:', e.modifyTimestamp.value)
conn.unbind()

ca_cert = x509.load_der_x509_certificate(ca_der)
with open('user_sign_cert_ldap_test_20260819160232.pem', 'rb') as f:
    user_cert = x509.load_pem_x509_certificate(f.read())

# cryptography 50: verify(signature, data, padding, algorithm), data = raw message
try:
    ca_cert.public_key().verify(user_cert.signature, user_cert.tbs_certificate_bytes,
                                padding.PKCS1v15(), user_cert.signature_hash_algorithm)
    print('Signature: VALID (this CA key signed the cert)')
    CA_OK = True
except ce.InvalidSignature:
    print('Signature: INVALID (LDAP CA cert is a renewed key, not the signing key)')
    CA_OK = False

# 2. Build OCSP request
builder = ocsp.OCSPRequestBuilder().add_certificate(user_cert, ca_cert, hashes.SHA1())
req_der = builder.build().public_bytes(serialization.Encoding.DER)
b64 = base64.b64encode(req_der).decode()

# 3. POST attempts with verbose headers
print()
print('=== POST /ocsp variants ===')
for path in ['/ocsp', '/ejbca/publicweb/status/ocsp']:
    for ctype in ['application/ocsp-request']:
        try:
            req = urllib.request.Request('https://%s:8443%s' % (HOST, path), data=req_der, method='POST')
            req.add_header('Content-Type', ctype)
            req.add_header('Accept', 'application/ocsp-response')
            with urllib.request.urlopen(req, timeout=8, context=ctx) as r:
                print('  POST %s -> HTTP %d' % (path, r.status))
        except urllib.error.HTTPError as ex:
            print('  POST %s -> HTTP %d, headers: %s' % (path, ex.code, dict(ex.headers)))
            if ex.code == 405:
                print('     Allow:', ex.headers.get('Allow'), '| Server:', ex.headers.get('Server'))

# 4. Search frontend JS for OCSP endpoint hints
print()
print('=== Scan SPA JS for ocsp/status endpoints ===')
try:
    req = urllib.request.Request('https://%s:8443/' % HOST)
    with urllib.request.urlopen(req, timeout=8, context=ctx) as r:
        html = r.read().decode('utf-8', 'ignore')
    m = re.findall(r'src="([^"]+\.js)"', html)
    print('  JS files:', m)
    for js in m[:4]:
        with urllib.request.urlopen('https://%s:8443%s' % (HOST, js), timeout=10, context=ctx) as r:
            code = r.read().decode('utf-8', 'ignore')
        print('  %s (%d bytes), ocsp mentions: %d' % (js, len(code), code.lower().count('ocsp')))
        for kw in ['ocsp', 'crl', 'publicweb']:
            for mm in re.finditer(kw, code, re.I):
                s = max(0, mm.start() - 60); seg = code[s:mm.end() + 60]
                print('    ...%s...' % seg.replace('\n', ' ')[:130])
except Exception as ex:
    print('  JS scan failed:', ex)

# 5. Also try OCSP GET with base64 per RFC 5019 on candidate paths
print()
print('=== RFC5019 GET candidates ===')
for path in ['/ejbca/publicweb/status/ocsp/' + b64, '/ocsp/' + b64]:
    try:
        req = urllib.request.Request('https://%s:8443%s' % (HOST, path))
        req.add_header('Accept', 'application/ocsp-response')
        with urllib.request.urlopen(req, timeout=8, context=ctx) as r:
            print('  GET %s -> HTTP %d %s' % (path[:45], r.status, r.headers.get('Content-Type')))
    except urllib.error.HTTPError as ex:
        print('  GET %s -> HTTP %d' % (path[:45], ex.code))
