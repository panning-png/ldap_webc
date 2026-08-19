# -*- coding: utf-8 -*-
import hashlib
from cryptography import x509
from cryptography.hazmat.primitives import serialization

PATH = 'user_sign_cert_ldap_test_20260819160232.pem'
with open(PATH, 'rb') as f:
    data = f.read()
cert = x509.load_pem_x509_certificate(data)

der = cert.public_bytes(serialization.Encoding.DER)
sha1 = hashlib.sha1(der).hexdigest().upper()
sha256 = hashlib.sha256(der).hexdigest().upper()

print('=== CERTIFICATE INFO ===')
print('Subject   :', cert.subject.rfc4514_string())
print('Issuer    :', cert.issuer.rfc4514_string())
print('Serial    :', hex(cert.serial_number))
print('Serial(dec):', cert.serial_number)
print('ValidFrom :', cert.not_valid_before_utc)
print('ValidTo   :', cert.not_valid_after_utc)
print('SHA1 fp   :', sha1)
print('SHA256 fp :', sha256)
print('SigAlgo   :', cert.signature_algorithm_oid._name)
print('KeyUsage  :', cert.extensions.get_extension_for_class(x509.KeyUsage).value if len(cert.extensions) else 'n/a')

print()
print('=== CRL Distribution Points ===')
try:
    crldp = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    for dp in crldp:
        for name in dp.full_name:
            print('  CRL DP:', name.value)
except x509.ExtensionNotFound:
    print('  (none)')

print()
print('=== OCSP (AIA) ===')
try:
    aia = cert.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
    for d in aia:
        if d.access_method == x509.oid.AuthorityInformationAccessOID.OCSP:
            print('  OCSP URL:', d.access_location.value)
        else:
            print('  AIA:', d.access_method.dotted_string, d.access_location.value)
except x509.ExtensionNotFound:
    print('  (none)')

print()
print('=== SUBJECT ALT NAME ===')
try:
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    print('  SAN:', san.get_values_for_type(x509.DNSName), san.get_values_for_type(x509.IPAddress))
except x509.ExtensionNotFound:
    print('  (none)')

# save extracted values for LDAP lookup
with open('cert_info.txt', 'w') as f:
    f.write('sha1=%s\n' % sha1)
    f.write('sha256=%s\n' % sha256)
    f.write('serial_hex=%x\n' % cert.serial_number)
    f.write('serial_dec=%d\n' % cert.serial_number)
    f.write('issuer=%s\n' % cert.issuer.rfc4514_string())
    f.write('subject=%s\n' % cert.subject.rfc4514_string())
print('saved to cert_info.txt')
