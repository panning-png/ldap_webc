# -*- coding: utf-8 -*-
from ldap3 import Server, Connection, ALL, LEVEL
import socket, urllib.request, ssl

HOST = '192.168.204.166'
BASE_DN = 'dc=ca,dc=local'

server = Server(HOST, get_info=ALL)
conn = Connection(server, auto_bind=True)

print('=== ARL container contents ===')
conn.search('ou=ARLDistributePoints,%s' % BASE_DN, '(objectClass=*)',
            search_scope=LEVEL, attributes=['ou'])
arls = [e.entry_dn for e in conn.entries]
for dn in arls:
    conn.search(dn, '(objectClass=*)', search_scope=LEVEL, attributes=['*', '+'])
    for e in conn.entries:
        print('  DN:', e.entry_dn)
        for attr in sorted(e.entry_attributes):
            if ';binary' in attr:
                print('    %s: [binary, %d bytes]' % (attr, len(e[attr].raw_values[0])))
            else:
                print('    %s: %s' % (attr, e[attr].values))
conn.unbind()

print()
print('=== Probe CA web services on %s ===' % HOST)
for port in (8080, 8443):
    s = socket.socket(); s.settimeout(3)
    try:
        s.connect((HOST, port)); print('  port %d: OPEN' % port)
    except Exception as e:
        print('  port %d: closed (%s)' % (port, e))
    finally:
        s.close()

print()
print('=== Try EJBCA publicweb paths ===')
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
for path in ['/ejbca/publicweb/status/ocsp', '/ejbca/publicweb/webdist/certdist?cmd=cacert&issuer=CN%3Dtest_rsa%2CC%3DCN', '/ejbca/']:
    url = 'http://%s:8080%s' % (HOST, path)
    try:
        req = urllib.request.Request(url, method='GET')
        with urllib.request.urlopen(req, timeout=5, context=ctx) as r:
            body = r.read(200)
            print('  [%s] HTTP %d, first bytes: %s' % (path, r.status, body[:60]))
    except Exception as e:
        print('  [%s] FAILED: %s' % (path, e))
