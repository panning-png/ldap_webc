# -*- coding: utf-8 -*-
import ssl, urllib.request
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import Encoding

HOST = '192.168.204.166'
BASE = 'https://%s:8443' % HOST
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE

def get(url, ctype=None):
    req = urllib.request.Request(url)
    if ctype: req.add_header('Content-Type', ctype)
    with urllib.request.urlopen(req, timeout=10, context=ctx) as r:
        return r.status, r.read()

print('=== 1. Check EJBCA root page ===')
try:
    st, body = get(BASE + '/ejbca/')
    print('  HTTP', st, '->', body[:80])
except Exception as e:
    print('  FAILED:', e)

print()
print('=== 2. Download CA certificate (issuer CN=test_rsa,C=CN) ===')
ca_der = None
url = BASE + '/ejbca/publicweb/webdist/certdist?cmd=cacert&issuer=CN%3Dtest_rsa%2CC%3DCN'
try:
    st, body = get(url)
    print('  HTTP', st, 'bytes:', len(body))
    if body[:5] == b'-----':
        ca_cert = x509.load_pem_x509_certificate(body)
        ca_der = ca_cert.public_bytes(Encoding.DER)
        print('  PEM format OK')
    else:
        ca_cert = x509.load_der_x509_certificate(body)
        ca_der = body
        print('  DER format OK')
    print('  CA Subject:', ca_cert.subject.rfc4514_string())
    print('  CA Serial  :', hex(ca_cert.serial_number))
    with open('ca_test_rsa.der', 'wb') as f:
        f.write(ca_der)
except Exception as e:
    print('  FAILED:', e)

print()
print('=== 3. Verify local cert signature against CA cert ===')
with open('user_sign_cert_ldap_test_20260819160232.pem', 'rb') as f:
    user_cert = x509.load_pem_x509_certificate(f.read())
import cryptography.exceptions
try:
    ca_cert.public_key().verify(
        user_cert.signature, user_cert.tbs_certificate_bytes,
        user_cert.signature_hash_algorithm)
    print('  Signature: VALID')
except cryptography.exceptions.InvalidSignature:
    print('  Signature: INVALID')
except Exception as e:
    print('  Signature check error:', e)

print()
print('=== 4. OCSP request ===')
from cryptography import ocsp
builder = ocsp.OCSPRequestBuilder()
builder = builder.add_certificate(user_cert, ca_cert, hashes.SHA1())
req = builder.build()
req_der = req.public_bytes(serialization.Encoding.DER)
print('  OCSP request built:', len(req_der), 'bytes')
for path in ['/ejbca/publicweb/status/ocsp', '/ejbca/publicweb/status/ocsp/']:
    try:
        st, body = get(BASE + path + '', ctype=None)
        print('  GET %s -> HTTP %d' % (path, st))
    except Exception as e:
        print('  GET %s failed: %s' % (path, e))

# POST OCSP
try:
    req2 = urllib.request.Request(BASE + '/ejbca/publicweb/status/ocsp',
                                  data=req_der, method='POST')
    req2.add_header('Content-Type', 'application/ocsp-request')
    with urllib.request.urlopen(req2, timeout=10, context=ctx) as r:
        ocsp_der = r.read()
    print('  POST OCSP -> HTTP %d, response %d bytes' % (r.status, len(ocsp_der)))
    resp = ocsp.load_der_ocsp_response(ocsp_der)
    print('  OCSP response_status:', resp.response_status.name)
    if resp.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL:
        cs = resp.certificate_status
        print('  Certificate status:', cs.name)
        if cs == ocsp.OCSPCertStatus.REVOKED:
            print('  Revocation time:', resp.revocation_time)
            print('  Revocation reason:', resp.revocation_reason.name if resp.revocation_reason else 'n/a')
        print('  This update:', resp.this_update)
        print('  Next update:', resp.next_update)
except Exception as e:
    print('  OCSP POST FAILED:', type(e).__name__, e)
