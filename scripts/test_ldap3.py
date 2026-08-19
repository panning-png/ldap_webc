# -*- coding: utf-8 -*-
from ldap3 import Server, Connection, ALL, SUBTREE, BASE, LEVEL

HOST = '192.168.204.166'
BASE_DN = 'dc=ca,dc=local'

server = Server(HOST, get_info=ALL)
conn = Connection(server, auto_bind=True)

print('TEST 4: Total entry count (anonymous, paged)')
total = 0
by_class = {}
try:
    gen = conn.extend.standard.paged_search(
        BASE_DN, '(objectClass=*)', search_scope=SUBTREE,
        attributes=['objectClass'], paged_size=500, generator=True)
    for entry in gen:
        if entry is None: continue
        total += 1
        if isinstance(entry, dict):
            ocs = (entry.get('attributes') or {}).get('objectClass', [])
        else:
            ocs = entry.objectClass.values
        for oc in ocs:
            by_class[oc] = by_class.get(oc, 0) + 1
    print('  Total entries:', total)
    for oc in sorted(by_class, key=by_class.get, reverse=True):
        print('    %-32s %d' % (oc, by_class[oc]))
except Exception as e:
    print('  Failed ->', type(e).__name__, e)

print('TEST 6: Sample entries in each OU')
for ou in ['ou=cACertificates', 'ou=userCertificates',
           'ou=CRLDistributePoints', 'ou=ARLDistributePoints']:
    d = ou + ',' + BASE_DN
    conn.search(d, '(objectClass=*)', search_scope=LEVEL,
                attributes=['objectClass'], size_limit=3)
    print('  [%s]' % ou, '->', 'OK, %d entries' % len(conn.entries)
          if conn.entries else ('EMPTY' if conn.result['result'] == 0
          else conn.result['description']))
    for e in conn.entries[:3]:
        print('     sample:', e.entry_dn)

print('TEST 7: cn=Monitor (OpenLDAP monitoring)')
try:
    conn.search('cn=Monitor', '(objectClass=*)', search_scope=BASE,
                attributes=['monitoredInfo'])
    print('  monitor root:', 'readable' if conn.entries else conn.result['description'])
    conn.search('cn=Monitor', '(objectClass=monitor*)', search_scope=LEVEL,
                attributes=['objectClass'])
    print('  monitor children:', len(conn.entries))
except Exception as e:
    print('  Failed ->', type(e).__name__, e)

print('TEST 8: Root DSE anonymous write check (no modification, just ACL probe)')
conn.search('', '(objectClass=*)', search_scope=BASE, attributes=['namingContexts'])
print('  Root DSE readable:', bool(conn.entries))

conn.unbind()
print('ALL TESTS DONE')
