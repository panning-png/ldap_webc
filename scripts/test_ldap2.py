# -*- coding: utf-8 -*-
import socket
from ldap3 import Server, Connection, ALL, LEVEL, SUBTREE, BASE

HOST = '192.168.204.166'
BASE_DN = 'dc=ca,dc=local'

print('=' * 60)
print('TEST 1: LDAPS port 636')
s = socket.socket(); s.settimeout(3)
try:
    s.connect((HOST, 636)); print('  TCP 636 (LDAPS): OPEN')
except Exception as e:
    print('  TCP 636 (LDAPS): CLOSED ->', e)
finally:
    s.close()

print('=' * 60)
print('TEST 2: StartTLS support on 389')
server = Server(HOST, get_info=ALL)
conn = Connection(server, auto_bind=True)
try:
    r = conn.start_tls()
    print('  StartTLS:', 'OK' if r else 'FAILED')
except Exception as e:
    print('  StartTLS failed ->', type(e).__name__, e)
finally:
    try: conn.unbind()
    except Exception: pass

print('=' * 60)
print('TEST 3: First-level entries under', BASE_DN)
conn = Connection(server, auto_bind=True)
conn.search(BASE_DN, '(objectClass=*)', search_scope=LEVEL,
            attributes=['objectClass'])
if conn.entries:
    for e in conn.entries:
        print('  DN:', e.entry_dn)
        print('    objectClass:', e.objectClass.values)
else:
    print('  No entries or access denied ->', conn.result)

print('=' * 60)
print('TEST 4: Total entry count & types (anonymous, paged)')
total = 0
by_class = {}
try:
    gen = conn.extend.standard.paged_search(
        BASE_DN, '(objectClass=*)', search_scope=SUBTREE,
        attributes=['objectClass'], paged_size=500, generator=True)
    for entry in gen:
        total += 1
        for oc in entry.objectClass.values:
            by_class[oc] = by_class.get(oc, 0) + 1
    print('  Total entries:', total)
    for oc in sorted(by_class, key=by_class.get, reverse=True):
        print('    %-30s %d' % (oc, by_class[oc]))
except Exception as e:
    print('  Failed ->', type(e).__name__, e)

print('=' * 60)
print('TEST 5: Schema subentry')
conn.search('cn=Subschema', '(objectClass=*)', search_scope=BASE,
            attributes=['objectClasses', 'attributeTypes'])
print('  Schema query:', 'OK' if conn.entries else conn.result)

conn.unbind()
print('=' * 60)
print('ALL TESTS DONE')
