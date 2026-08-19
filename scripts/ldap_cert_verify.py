# -*- coding: utf-8 -*-
import hashlib
from ldap3 import Server, Connection, ALL, BASE, LEVEL, SUBTREE

HOST = '192.168.204.166'
BASE_DN = 'dc=ca,dc=local'
CERT_DN = 'cn=7B40BAB93CA5F94CD3DE8B143A1C254B2FF3CA87,ou=20260819,ou=43816C9EC7C7A7A40CD295D8BE08415C9172C36A,ou=userCertificates,dc=ca,dc=local'

with open('user_sign_cert_ldap_test_20260819160232.pem', 'rb') as f:
    local_der = f.read()

server = Server(HOST, get_info=ALL)
conn = Connection(server, auto_bind=True)

print('=== 1. Fetch userCertificate;binary from LDAP and compare ===')
conn.search(CERT_DN, '(objectClass=*)', search_scope=BASE,
            attributes=['userCertificate;binary', 'cn', 'objectClass'])
if conn.entries:
    e = conn.entries[0]
    raw = e['userCertificate;binary'].raw_values[0]
    print('  LDAP cert DER bytes:', len(raw))
    print('  Local PEM file size:', len(local_der))
    print('  SHA256(LDAP cert):', hashlib.sha256(raw).hexdigest().upper())
    # local file is PEM; convert to DER for hash compare
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    cert = x509.load_pem_x509_certificate(local_der)
    local_der_bytes = cert.public_bytes(serialization.Encoding.DER)
    print('  SHA256(Local DER):', hashlib.sha256(local_der_bytes).hexdigest().upper())
    print('  MATCH:', raw == local_der_bytes)
    # check revocation-related attributes
    rev_attrs = [a for a in e.entry_attributes if 'revoc' in a.lower() or 'crl' in a.lower()]
    print('  Revocation attributes on entry:', rev_attrs if rev_attrs else '(none)')
else:
    print('  fetch failed:', conn.result)

print()
print('=== 2. Dump ARL entries (ou=ARLDistributePoints) ===')
conn.search('ou=ARLDistributePoints,%s' % BASE_DN, '(objectClass=*)',
            search_scope=LEVEL, attributes=['*', '+'])
for e in conn.entries:
    print('  DN:', e.entry_dn)
    for attr in sorted(e.entry_attributes):
        vals = e[attr].values
        if ';binary' in attr:
            print('    %s: [binary, %d bytes]' % (attr, len(e[attr].raw_values[0])))
        else:
            print('    %s: %s' % (attr, vals))

print()
print('=== 3. Check CRL OU (revocation lists for user certs) ===')
conn.search('ou=CRLDistributePoints,%s' % BASE_DN, '(objectClass=*)',
            search_scope=LEVEL, attributes=['*', '+'])
print('  entries:', len(conn.entries))
for e in conn.entries:
    print('  DN:', e.entry_dn)

print()
print('=== 4. Verify issuer CA cert entry exists (ou=43816C...) ===')
ca_ou = 'ou=43816C9EC7C7A7A40CD295D8BE08415C9172C36A,ou=userCertificates,%s' % BASE_DN
conn.search(ca_ou, '(objectClass=*)', search_scope=BASE, attributes=['ou', 'description', 'objectClass'])
print('  CA sub-OU:', ca_ou)
print('  ->', conn.entries[0].entry_to_json() if conn.entries else conn.result)

conn.unbind()
