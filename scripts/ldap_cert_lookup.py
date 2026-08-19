# -*- coding: utf-8 -*-
from ldap3 import Server, Connection, ALL, BASE, LEVEL, SUBTREE

HOST = '192.168.204.166'
BASE_DN = 'dc=ca,dc=local'
SHA1 = '531FD0D71A48E3100A04320DAF63BDD468DE2C35'
SERIAL_HEX = '7b40bab93ca5f94cd3de8b143a1c254b2ff3ca87'

server = Server(HOST, get_info=ALL)
conn = Connection(server, auto_bind=True)

print('=== 1. Direct lookup by fingerprint DN ===')
dn = 'ou=%s,ou=userCertificates,%s' % (SHA1, BASE_DN)
conn.search(dn, '(objectClass=*)', search_scope=BASE, attributes=['*', '+'])
if conn.entries:
    e = conn.entries[0]
    print('FOUND:', e.entry_dn)
    for attr in sorted(e.entry_attributes):
        vals = e[attr].values
        if attr == 'userCertificate;binary':
            print('  %s: [binary, %d bytes]' % (attr, len(e[attr].raw_values[0])))
        else:
            print('  %s: %s' % (attr, vals))
else:
    print('NOT FOUND ->', conn.result)

print()
print('=== 2. Full subtree scan for serial / fingerprint match ===')
hits = []
gen = conn.extend.standard.paged_search(
    BASE_DN, '(objectClass=*)', search_scope=SUBTREE,
    attributes=['*', '+'], paged_size=500, generator=True)
for entry in gen:
    if entry is None: continue
    if isinstance(entry, dict):
        attrs = entry.get('attributes') or {}
    else:
        attrs = {k: v.values for k, v in entry.attributes.items()}
    text = str(attrs).lower()
    if SERIAL_HEX.lower() in text or SHA1.lower() in text:
        hits.append((entry if not isinstance(entry, dict) else entry.get('dn'), attrs))
for dn, attrs in hits:
    print('MATCH at:', dn)
    for k, v in attrs.items():
        if k == 'userCertificate;binary':
            print('   %s: [binary]' % k)
        else:
            print('   %s: %s' % (k, v))

print()
print('=== 3. Existing entry schema sample (first userCertificates entry) ===')
conn.search('ou=userCertificates,%s' % BASE_DN, '(objectClass=*)',
            search_scope=LEVEL, attributes=['*', '+'])
for e in conn.entries[:1]:
    print('DN:', e.entry_dn)
    for attr in sorted(e.entry_attributes):
        if attr == 'userCertificate;binary':
            print('  %s: [binary, %d bytes]' % (attr, len(e[attr].raw_values[0])))
        else:
            print('  %s: %s' % (attr, e[attr].values))
conn.unbind()
