import sys
from ldap3 import Server, Connection, ALL, NONE

HOST = '192.168.204.166'
PORT = 389

server = Server(HOST, port=PORT, get_info=ALL, connect_timeout=8)
print(f'[1] 连接 {HOST}:{PORT} ...')
conn = Connection(server, auto_bind=True, receive_timeout=8)  # anonymous bind
print(f'    匿名绑定: 成功')

print(f'[2] 服务器信息:')
info = server.info
if info:
    print(f'    vendorName:   {info.vendor_name}')
    print(f'    vendorVersion:{info.vendor_version}')
    print(f'    namingContexts: {info.naming_contexts}')
    if info.supported_ldap_versions:
        print(f'    supportedLDAPVersion: {info.supported_ldap_versions}')
else:
    print('    未能获取服务器信息(server.info 为空)')

print(f'[3] Root DSE 完整属性:')
conn.search(search_base='', search_filter='(objectClass=*)',
            search_scope='BASE', attributes=['*', '+'])
if conn.entries:
    e = conn.entries[0]
    for attr in sorted(e.entry_attributes):
        print(f'    {attr}: {e[attr].values}')
else:
    print('    Root DSE 查询失败:', conn.result)

print(f'[4] 尝试查询子节点 (namingContexts 下一级):')
for ctx in (info.naming_contexts or [])[:3]:
    conn.search(search_base=ctx, search_filter='(objectClass=*)',
                search_scope='BASE', attributes=['objectClass'], size_limit=1)
    print(f'    {ctx} -> {"OK" if conn.result["result"] == 0 else conn.result}')

conn.unbind()
print('测试完成,LDAP 服务运行正常。')
