# -*- coding: utf-8 -*-
"""LDAP 目录监控仪表盘 — 数据采集 + HTTP 服务 (纯标准库)

用法:
    python ldap_dashboard.py [端口]     # 默认 8000
    python ldap_dashboard.py --ldap <主机> --port <端口> --cert <PEM路径>

访问: http://127.0.0.1:8000/
"""
import base64
import hashlib
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from ldap3 import Server, Connection, ALL, BASE, LEVEL, SUBTREE

HOST = '192.168.204.166'
BASE_DN = 'dc=ca,dc=local'
CERT_FILE = 'sample_certs/user_sign_cert_ldap_test_20260819160232.pem'
HTML_FILE = 'ldap_dashboard.html'
PORT = 8000

# ---- 命令行参数 ----
args = sys.argv[1:]
i = 0
while i < len(args):
    a = args[i]
    if a == '--ldap' and i + 1 < len(args):
        HOST = args[i + 1]; i += 2
    elif a == '--port' and i + 1 < len(args):
        PORT = int(args[i + 1]); i += 2
    elif a == '--cert' and i + 1 < len(args):
        CERT_FILE = args[i + 1]; i += 2
    else:
        if a.isdigit():
            PORT = int(a)
        i += 1


def iso(ts):
    if ts is None:
        return None
    if getattr(ts, 'tzinfo', None) is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.isoformat()


def _canon_serial(s):
    """序列号规范形:大写 + 补零到偶数位(hex() 会丢前导 0,目录 cn 则补齐)"""
    s = str(s).strip().upper()
    if s.startswith('0X'):
        s = s[2:]
    if len(s) % 2:
        s = '0' + s
    return s


def _counter(entry, attr, default=0):
    try:
        v = entry[attr].value
        return int(v) if v is not None else default
    except Exception:
        return default


# ---------------- 数据采集 ----------------

def collect():
    out = {
        'ts': time.time(),
        'server': {'host': HOST, 'baseDN': BASE_DN, 'vendor': 'OpenLDAP'},
        'tree': [], 'byClass': {}, 'cas': [], 'monitor': {}, 'cert': None,
    }
    server = Server(HOST, port=389, get_info=ALL, connect_timeout=8)
    conn = Connection(server, auto_bind=True, receive_timeout=10)

    # Root DSE
    if server.info:
        out['server']['namingContexts'] = [str(x) for x in server.info.naming_contexts]
        out['server']['ldapVersion'] = server.info.supported_ldap_versions
        out['server']['vendor'] = (server.info.vendor_name or 'OpenLDAP')

    # ---- 目录树 + objectClass 统计 ----
    root = {'name': BASE_DN, 'dn': BASE_DN, 'type': 'base',
            'children': [], 'meta': {}}
    conn.search(BASE_DN, '(objectClass=*)', search_scope=SUBTREE,
                attributes=['objectClass', 'createTimestamp', 'modifyTimestamp',
                            'userCertificate;binary', 'cACertificate;binary',
                            'certificateRevocationList;binary', 'cn', 'ou'],
                paged_size=500)
    nodes = {e.entry_dn: e for e in conn.entries}

    def classify(ocs):
        s = set(ocs)
        if 'pkiUser' in s:
            return 'pkiUser'
        if 'cRLDistributionPoint' in s:
            return 'cRLDistributionPoint'
        if 'dcObject' in s or 'organization' in s:
            return 'directoryRoot'
        if 'organizationalUnit' in s:
            return 'organizationalUnit'
        return 'other'

    for dn, e in nodes.items():
        out['byClass'][classify(e.objectClass.values)] = \
            out['byClass'].get(classify(e.objectClass.values), 0) + 1
    # 建树
    for dn in sorted(nodes, key=len):
        e = nodes[dn]
        if dn == BASE_DN:
            continue
        parent_dn = dn.split(',', 1)[1] if ',' in dn else BASE_DN
        node = {
            'name': dn.split(',', 1)[0],
            'dn': dn,
            'type': 'ou' if 'organizationalUnit' in e.objectClass.values else 'leaf',
            'class': classify(e.objectClass.values),
            'objectClass': [str(x) for x in e.objectClass.values],
            'created': iso(e.createTimestamp.value) if e.createTimestamp.value else None,
            'certBytes': len(e['userCertificate;binary'].raw_values[0])
                         if 'userCertificate;binary' in e.entry_attributes
                         and e['userCertificate;binary'].raw_values else 0,
            'caCertBytes': len(e['cACertificate;binary'].raw_values[0])
                        if 'cACertificate;binary' in e.entry_attributes
                        and e['cACertificate;binary'].raw_values else 0,
            'crlBytes': len(e['certificateRevocationList;binary'].raw_values[0])
                        if 'certificateRevocationList;binary' in e.entry_attributes
                        and e['certificateRevocationList;binary'].raw_values else 0,
            'children': [],
        }
        # 挂在父节点下(父节点可能不在结果集,兜底挂根)
        p = nodes.get(parent_dn)
        if p is not None:
            pnode = next((c for c in walk_find(root, parent_dn)), None)
        else:
            pnode = None
        if pnode is None:
            pnode = root
        pnode['children'].append(node)
    out['tree'] = [root]

    # ---- 各 CA 统计 ----
    ca_ids = set()
    cert_map = {}   # dn -> serial hex
    conn.search('ou=userCertificates,%s' % BASE_DN, '(objectClass=*)',
                search_scope=LEVEL, attributes=['ou'])
    for e in conn.entries:
        ca_ids.add(str(e.ou.value))
    # 证书条目: cn=<序列号> 在 ca/date 子 OU 下
    serial_by_dn = {}
    for dn, e in nodes.items():
        if e.entry_dn.count(',') >= 3 and 'pkiUser' in e.objectClass.values:
            m = re.match(r'cn=([0-9A-F]+),', dn)
            if m:
                serial_by_dn[dn] = m.group(1)

    for cid in sorted(ca_ids):
        ca = {'id': cid, 'subject': None, 'certs': 0, 'revoked': [], 'crl': None, 'arl': None}
        # CA 证书主题
        conn.search('cn=%s,ou=cACertificates,%s' % (cid, BASE_DN),
                    '(objectClass=*)', search_scope=BASE, attributes=['cACertificate;binary'])
        if conn.entries:
            raw = conn.entries[0]['cACertificate;binary'].raw_values[0]
            try:
                from cryptography import x509
                ca['subject'] = x509.load_der_x509_certificate(raw).subject.rfc4514_string()
                ca['caSha1'] = hashlib.sha1(raw).hexdigest().upper()
            except Exception:
                pass
        # 证书数
        ca['certs'] = sum(1 for d in serial_by_dn if ',ou=%s,ou=userCertificates' % cid in d)
        # ARL
        conn.search('cn=arl,ou=%s,ou=ARLDistributePoints,%s' % (cid, BASE_DN),
                    '(objectClass=*)', search_scope=BASE,
                    attributes=['certificateRevocationList;binary'])
        if conn.entries and conn.entries[0]['certificateRevocationList;binary'].raw_values:
            try:
                from cryptography import x509
                crl = x509.load_der_x509_crl(
                    conn.entries[0]['certificateRevocationList;binary'].raw_values[0])
                ca['arl'] = {
                    'lastUpdate': iso(crl.last_update_utc),
                    'nextUpdate': iso(crl.next_update_utc),
                    'expired': bool(crl.next_update_utc and crl.next_update_utc < datetime.now(timezone.utc)),
                    'revoked': [_canon_serial(hex(r.serial_number)[2:]) for r in crl],
                }
                ca['revoked'] = ca['arl']['revoked']
            except Exception:
                pass
        # CRL(用户证书吊销列表)
        conn.search('cn=crl,ou=%s,ou=CRLDistributePoints,%s' % (cid, BASE_DN),
                    '(objectClass=*)', search_scope=BASE,
                    attributes=['certificateRevocationList;binary'])
        if conn.entries and conn.entries[0]['certificateRevocationList;binary'].raw_values:
            try:
                from cryptography import x509
                crl = x509.load_der_x509_crl(
                    conn.entries[0]['certificateRevocationList;binary'].raw_values[0])
                ca['crl'] = {
                    'lastUpdate': iso(crl.last_update_utc),
                    'nextUpdate': iso(crl.next_update_utc),
                    'expired': bool(crl.next_update_utc and crl.next_update_utc < datetime.now(timezone.utc)),
                    'revoked': [_canon_serial(hex(r.serial_number)[2:]) for r in crl],
                }
                ca['revoked'] += ca['crl']['revoked']
            except Exception:
                pass
        out['cas'].append(ca)

    # ---- cn=Monitor 运行指标(该定制 OpenLDAP 要求 '*'/'+' 方式读取) ----
    mon = {'connections': {}, 'connList': [], 'ops': [], 'stats': {}, 'threads': {}, 'listeners': []}

    def _val(entry, *names):
        for n in names:
            try:
                v = entry[n].value
                if v is None:
                    continue
                s = str(v)
                return int(s) if s.lstrip('-').isdigit() else s
            except Exception:
                continue
        return None

    try:
        conn.search('cn=Connections,cn=Monitor', '(objectClass=*)', search_scope=LEVEL,
                    attributes=['*', '+'])
        for e in conn.entries:
            cn = str(e.cn.value)
            v = _val(e, 'monitorCounter')
            if v is not None:
                mon['connections'][cn.lower()] = v
            elif cn.startswith('Connection '):
                mon['connList'].append({
                    'number': cn.split(' ', 1)[1],
                    'peer': str(e.monitorConnectionPeerAddress.value)
                            if e.monitorConnectionPeerAddress.value else '',
                    'ops': _val(e, 'monitorConnectionOpsCompleted') or 0,
                    'start': str(e.monitorConnectionStartTime.value)
                             if e.monitorConnectionStartTime.value else '',
                })
    except Exception:
        pass
    try:
        conn.search('cn=Operations,cn=Monitor', '(objectClass=*)', search_scope=LEVEL,
                    attributes=['*', '+'])
        for e in conn.entries:
            mon['ops'].append({
                'name': str(e.cn.value),
                'initiated': _val(e, 'monitorOpInitiated') or 0,
                'completed': _val(e, 'monitorOpCompleted') or 0,
            })
    except Exception:
        pass
    try:
        conn.search('cn=Statistics,cn=Monitor', '(objectClass=*)', search_scope=LEVEL,
                    attributes=['*', '+'])
        for e in conn.entries:
            v = _val(e, 'monitorCounter')
            if v is not None:
                mon['stats'][str(e.cn.value).lower()] = v
    except Exception:
        pass
    try:
        conn.search('cn=Threads,cn=Monitor', '(objectClass=*)', search_scope=LEVEL,
                    attributes=['*', '+'])
        for e in conn.entries:
            mon['threads'][str(e.cn.value).lower()] = _val(e, 'monitoredInfo', 'monitorCounter')
    except Exception:
        pass
    try:
        conn.search('cn=Listeners,cn=Monitor', '(objectClass=*)', search_scope=LEVEL,
                    attributes=['*', '+'])
        for e in conn.entries:
            mon['listeners'].append({
                'addr': str(e.monitorConnectionLocalAddress.value)
                        if e.monitorConnectionLocalAddress.value else 'unknown',
            })
    except Exception:
        pass
    out['monitor'] = mon

    # ---- 测试证书状态 ----
    out['cert'] = cert_status(nodes, serial_by_dn, out['cas'])
    conn.unbind()
    return out


def walk_find(root, dn):
    """DFS 查找节点(生成器)"""
    for c in root.get('children', []):
        if c['dn'] == dn:
            yield c
        yield from walk_find(c, dn)


def cert_status(nodes, serial_by_dn, cas=None):
    if not os.path.exists(CERT_FILE):
        return {'available': False}
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives.serialization import Encoding

        with open(CERT_FILE, 'rb') as f:
            pem = f.read()
        cert = x509.load_pem_x509_certificate(pem)
        serial = _canon_serial('%X' % cert.serial_number)
        der = cert.public_bytes(Encoding.DER)
        st = {
            'available': True, 'subject': cert.subject.rfc4514_string(),
            'issuer': cert.issuer.rfc4514_string(), 'serial': serial,
            'sha256': hashlib.sha256(der).hexdigest().upper(),
            'notBefore': iso(cert.not_valid_before_utc),
            'notAfter': iso(cert.not_valid_after_utc),
        }
        # 条目是否在 LDAP
        entry = None
        for dn, s in serial_by_dn.items():
            if _canon_serial(s) == serial:
                entry = nodes.get(dn)
                break
        st['published'] = entry is not None
        if entry is not None:
            st['entryDN'] = entry.entry_dn
            if 'userCertificate;binary' in entry.entry_attributes and entry['userCertificate;binary'].raw_values:
                st['contentMatch'] = (hashlib.sha256(
                    entry['userCertificate;binary'].raw_values[0]).hexdigest().upper()
                    == st['sha256'])
        # 签名验证(用 cACertificates 中该 CA 的证书)
        st['signatureValid'] = None
        for ca in nodes.values():
            if 'cACertificate;binary' in ca.entry_attributes and ca['cACertificate;binary'].raw_values:
                try:
                    ca_cert = x509.load_der_x509_certificate(
                        ca['cACertificate;binary'].raw_values[0])
                    ca_cert.public_key().verify(
                        cert.signature, cert.tbs_certificate_bytes,
                        padding.PKCS1v15(), cert.signature_hash_algorithm)
                    st['signatureValid'] = True
                    st['caSubject'] = ca_cert.subject.rfc4514_string()
                    break
                except Exception:
                    continue
        # 有效期
        now = datetime.now(timezone.utc)
        st['validNow'] = cert.not_valid_before_utc <= now <= cert.not_valid_after_utc
        st['daysLeft'] = (cert.not_valid_after_utc - now).days
        # 吊销状态:定位签发 CA → 查它发布的 CRL/ARL 是否含本序列号
        st['revoked'] = None
        st['revocationKnown'] = False
        st['revocationSource'] = None
        st['revocationListExpired'] = None
        ca_id = None
        if st.get('entryDN'):
            m = re.search(r'ou=([0-9A-F]{40}),ou=userCertificates', st['entryDN'])
            if m:
                ca_id = m.group(1)
        ca = next((c for c in (cas or []) if c['id'] == ca_id), None)
        if ca is not None:
            lst = ca['crl'] or ca['arl']
            if lst is not None:
                st['revocationKnown'] = True
                st['revoked'] = serial in lst.get('revoked', [])
                st['revocationSource'] = 'CRL' if ca['crl'] else 'ARL'
                st['revocationListExpired'] = bool(lst.get('expired'))
                st['revocationListNextUpdate'] = lst.get('nextUpdate')
        return st
    except Exception as ex:
        return {'available': True, 'error': str(ex)}


# ---------------- 按序列号查询证书状态 ----------------

def _ca_revoked(conn, ca_id):
    """取某 CA 的吊销列表(优先 CRL,没有则 ARL)"""
    for kind, ou in (('CRL', 'CRLDistributePoints'), ('ARL', 'ARLDistributePoints')):
        try:
            conn.search('cn=%s,ou=%s,ou=%s,%s' % (kind.lower(), ca_id, ou, BASE_DN),
                        '(objectClass=*)', search_scope=BASE,
                        attributes=['certificateRevocationList;binary'])
        except Exception:
            continue
        if conn.entries and conn.entries[0]['certificateRevocationList;binary'].raw_values:
            try:
                from cryptography import x509
                crl = x509.load_der_x509_crl(
                    conn.entries[0]['certificateRevocationList;binary'].raw_values[0])
                return {
                    'source': kind,
                    'revoked': [_canon_serial(hex(r.serial_number)[2:]) for r in crl],
                    'revokedInts': [r.serial_number for r in crl],
                    'nextUpdate': iso(crl.next_update_utc),
                    'expired': bool(crl.next_update_utc
                                    and crl.next_update_utc < datetime.now(timezone.utc)),
                }
            except Exception:
                continue
    return None


def _verify_cert_sig(ca_cert, cert):
    """三态验签:True=有效 / False=无效 / None=无法验证(算法不支持)"""
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding
    oid = cert.signature_algorithm_oid
    if oid == x509.ObjectIdentifier('1.2.156.10197.1.501'):
        return None  # SM2 签名方案,密码库不支持标准验证
    pub = ca_cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        try:
            pub.verify(cert.signature, cert.tbs_certificate_bytes,
                       padding.PKCS1v15(), cert.signature_hash_algorithm)
            return True
        except Exception:
            return False
    if isinstance(pub, ec.EllipticCurvePublicKey):
        try:
            pub.verify(cert.signature, cert.tbs_certificate_bytes,
                       ec.ECDSA(cert.signature_hash_algorithm))
            return True
        except Exception:
            return False
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        if isinstance(pub, mldsa.MLDSAPublicKey):
            pub.verify(cert.signature, cert.tbs_certificate_bytes)
            return True
    except Exception:
        pass
    return None


def _lookup_entry(conn, canon_s, raw_s):
    """按序列号定位 pkiUser 条目(兼容目录 cn 补零/不补零两种写法)"""
    forms = []
    for f in (canon_s, raw_s):
        if f and f not in forms:
            forms.append(f)
    for f in forms:
        conn.search(BASE_DN, '(cn=%s)' % f, search_scope=SUBTREE, attributes=['*', '+'])
        for e in conn.entries:
            if 'pkiUser' in e.objectClass.values \
                    and _canon_serial(str(e.cn.value)) == canon_s:
                return e
    return None


def query_cert(serial_hex):
    """纯 LDAP 实时查询:按序列号定位条目 → 解析 → 验签 → 查吊销列表"""
    s = (serial_hex or '').strip().upper()
    if s.startswith('0X'):
        s = s[2:]
    if not s or not re.fullmatch(r'[0-9A-F]{1,64}', s):
        return {'error': 'invalid_serial',
                'message': '序列号格式无效(应为 1-64 位十六进制)'}
    raw_s = s
    s = _canon_serial(s)
    out = {'serial': s, 'found': False}
    server = Server(HOST, port=389, get_info=ALL, connect_timeout=8)
    conn = Connection(server, auto_bind=True, receive_timeout=10)
    try:
        entry = _lookup_entry(conn, s, raw_s)
        if entry is not None:
            from cryptography import x509

            out['found'] = True
            out['entryDN'] = entry.entry_dn
            out['created'] = iso(entry.createTimestamp.value) if entry.createTimestamp.value else None
            raw = None
            if 'userCertificate;binary' in entry.entry_attributes \
                    and entry['userCertificate;binary'].raw_values:
                raw = entry['userCertificate;binary'].raw_values[0]
            if raw is None:
                out['error'] = 'no_cert'
                out['message'] = '条目存在但缺少 userCertificate;binary'
                return out
            cert = x509.load_der_x509_certificate(raw)
            out['subject'] = cert.subject.rfc4514_string()
            out['issuer'] = cert.issuer.rfc4514_string()
            out['sha256'] = hashlib.sha256(raw).hexdigest().upper()
            out['notBefore'] = iso(cert.not_valid_before_utc)
            out['notAfter'] = iso(cert.not_valid_after_utc)
            now = datetime.now(timezone.utc)
            out['validNow'] = cert.not_valid_before_utc <= now <= cert.not_valid_after_utc
            out['daysLeft'] = (cert.not_valid_after_utc - now).days
            # 签发 CA:条目 DN 中的 ou=<CA标识>
            m = re.search(r'ou=([0-9A-F]{40}),ou=userCertificates', entry.entry_dn)
            ca_id = m.group(1) if m else None
            # 验签:遍历目录内所有 CA 证书,验过者即真实签发者
            out['signatureValid'] = None
            out['signatureAlg'] = cert.signature_algorithm_oid.dotted_string
            conn.search('ou=cACertificates,%s' % BASE_DN, '(objectClass=*)',
                        search_scope=SUBTREE, attributes=['cACertificate;binary'])
            for ce in conn.entries:
                if not ce['cACertificate;binary'].raw_values:
                    continue
                try:
                    ca_cert = x509.load_der_x509_certificate(
                        ce['cACertificate;binary'].raw_values[0])
                except Exception:
                    continue
                res = _verify_cert_sig(ca_cert, cert)
                if res is True:
                    out['signatureValid'] = True
                    out['caSubject'] = ca_cert.subject.rfc4514_string()
                    break
                if res is False:
                    out['signatureValid'] = False
            # 吊销:查签发 CA 的 CRL/ARL
            out['revocationKnown'] = False
            out['revoked'] = None
            lst = _ca_revoked(conn, ca_id) if ca_id else None
            if lst is not None:
                out['revocationKnown'] = True
                out['revoked'] = int(s, 16) in lst['revokedInts']
                out['revocationSource'] = lst['source']
                out['revocationListExpired'] = lst['expired']
                out['revocationListNextUpdate'] = lst['nextUpdate']
        else:
            # 条目不在目录:扫所有 CA 的吊销列表(可能已被吊销并清理)
            conn.search('ou=userCertificates,%s' % BASE_DN, '(objectClass=*)',
                        search_scope=LEVEL, attributes=['ou'])
            ca_ids = sorted({str(e.ou.value) for e in conn.entries})
            for cid in ca_ids:
                lst = _ca_revoked(conn, cid)
                if lst and int(s, 16) in lst['revokedInts']:
                    out['revoked'] = True
                    out['revocationKnown'] = True
                    out['revocationSource'] = lst['source']
                    out['revocationListNextUpdate'] = lst['nextUpdate']
                    out['revocationListExpired'] = lst['expired']
                    break
    finally:
        conn.unbind()
    return out


# ---------------- 证书详情(Windows 证书查看器式) ----------------

def cert_info(params):
    """按 DN 或序列号取证书完整信息:常规字段 + 密钥用法 + 指纹 + 吊销状态"""
    dn = (params.get('dn') or [''])[0]
    serial_raw = (params.get('serial') or [''])[0].strip().upper()
    if serial_raw.startswith('0X'):
        serial_raw = serial_raw[2:]
    serial = _canon_serial(serial_raw) if re.fullmatch(r'[0-9A-F]{1,64}', serial_raw) else ''
    out = {'found': False}
    server = Server(HOST, port=389, get_info=ALL, connect_timeout=8)
    conn = Connection(server, auto_bind=True, receive_timeout=10)
    try:
        raw_der = None
        source = None
        entry = None
        if dn:
            conn.search(dn, '(objectClass=*)', search_scope=BASE,
                        attributes=['userCertificate;binary', 'cACertificate;binary'])
            if conn.entries:
                entry = conn.entries[0]
                for attr, src in (('userCertificate;binary', 'userCertificates'),
                                  ('cACertificate;binary', 'cACertificates')):
                    if attr in entry.entry_attributes and entry[attr].raw_values:
                        raw_der = entry[attr].raw_values[0]
                        source = src
                        break
        elif serial:
            e = _lookup_entry(conn, serial, serial_raw)
            if e is not None and 'userCertificate;binary' in e.entry_attributes \
                    and e['userCertificate;binary'].raw_values:
                entry, raw_der, source = e, e['userCertificate;binary'].raw_values[0], 'userCertificates'
            else:
                conn.search('ou=cACertificates,%s' % BASE_DN, '(objectClass=*)',
                            search_scope=SUBTREE, attributes=['cACertificate;binary'])
                for ce in conn.entries:
                    if not ce['cACertificate;binary'].raw_values:
                        continue
                    try:
                        from cryptography import x509
                        c = x509.load_der_x509_certificate(
                            ce['cACertificate;binary'].raw_values[0])
                    except Exception:
                        continue
                    if _canon_serial('%X' % c.serial_number) == serial:
                        entry = ce
                        raw_der = ce['cACertificate;binary'].raw_values[0]
                        source = 'cACertificates'
                        break
        if raw_der is None:
            return out
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec, rsa

        cert = x509.load_der_x509_certificate(raw_der)
        s = _canon_serial('%X' % cert.serial_number)
        out.update({
            'found': True, 'source': source,
            'entryDN': entry.entry_dn if entry is not None else None,
            'serial': s, 'serialDec': str(cert.serial_number),
            'version': cert.version.value,
            'subject': cert.subject.rfc4514_string(),
            'issuer': cert.issuer.rfc4514_string(),
            'notBefore': iso(cert.not_valid_before_utc),
            'notAfter': iso(cert.not_valid_after_utc),
            'signatureAlg': cert.signature_algorithm_oid.dotted_string,
            'sha1': hashlib.sha1(raw_der).hexdigest().upper(),
            'sha256': hashlib.sha256(raw_der).hexdigest().upper(),
            'derB64': base64.b64encode(raw_der).decode('ascii'),
        })
        now = datetime.now(timezone.utc)
        out['validNow'] = cert.not_valid_before_utc <= now <= cert.not_valid_after_utc
        out['daysLeft'] = (cert.not_valid_after_utc - now).days
        try:
            pub = cert.public_key()
        except Exception as ex:
            # 曲线/算法不受支持(如 SM2):从异常信息提取曲线 OID 展示
            m = re.search(r'Curve ([\d.]+) is not supported', str(ex))
            if m:
                out['keyAlg'] = {'1.2.156.10197.1.301': 'SM2(sm2p256v1)',
                                 '1.2.156.10197.1.302': 'SM2(sm2p384v1)',
                                 '1.2.156.10197.1.303': 'SM2(sm2p521v1)',
                                 '1.2.156.10197.1.304': 'SM2(bp256r1)'}.get(
                    m.group(1), 'EC(%s)' % m.group(1))
            else:
                out['keyAlg'] = '不支持(%s)' % ex
            out['keyBits'] = None
            pub = None
        if isinstance(pub, rsa.RSAPublicKey):
            out['keyAlg'], out['keyBits'] = 'RSA', pub.key_size
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            out['keyAlg'], out['keyBits'] = pub.curve.name, pub.key_size
        elif pub is not None:
            out['keyAlg'], out['keyBits'] = type(pub).__name__, None

        def _ext(oid):
            try:
                return cert.extensions.get_extension_for_oid(oid).value
            except Exception:
                return None

        ku = _ext(x509.oid.ExtensionOID.KEY_USAGE)
        ku_list = []
        if ku is not None:
            for k in ('digital_signature', 'content_commitment',
                      'key_encipherment', 'data_encipherment',
                      'key_agreement', 'key_cert_sign',
                      'crl_sign', 'encipher_only', 'decipher_only'):
                try:
                    if getattr(ku, k):
                        ku_list.append(k)
                except Exception:
                    continue  # encipher_only/decipher_only 在 key_agreement 为假时不可访问
        out['keyUsage'] = ku_list
        eku = _ext(x509.oid.ExtensionOID.EXTENDED_KEY_USAGE)
        out['extKeyUsage'] = []
        if eku is not None:
            try:
                out['extKeyUsage'] = [u.dotted_string for u in eku]
            except Exception:
                pass
        bc = _ext(x509.oid.ExtensionOID.BASIC_CONSTRAINTS)
        out['isCA'] = bool(bc.ca) if bc is not None else False
        san = _ext(x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        out['san'] = []
        if san is not None:
            try:
                out['san'] = [str(n.value) for n in san]
            except Exception:
                pass
        # 吊销状态:用户证书查签发 CA;CA 证书扫全部吊销列表
        out['revoked'] = None
        out['revocationKnown'] = False
        lst = None
        if source == 'userCertificates' and out['entryDN']:
            m = re.search(r'ou=([0-9A-F]{40}),ou=userCertificates', out['entryDN'])
            ca_id = m.group(1) if m else None
            lst = _ca_revoked(conn, ca_id) if ca_id else None
        else:
            conn.search('ou=userCertificates,%s' % BASE_DN, '(objectClass=*)',
                        search_scope=LEVEL, attributes=['ou'])
            ca_ids = sorted({str(e.ou.value) for e in conn.entries})
            for cid in ca_ids:
                l = _ca_revoked(conn, cid)
                if l and int(s, 16) in l['revokedInts']:
                    lst = l
                    break
        if lst is not None:
            out['revocationKnown'] = True
            out['revoked'] = int(s, 16) in lst['revokedInts']
            out['revocationSource'] = lst['source']
            out['revocationListExpired'] = lst['expired']
            out['revocationListNextUpdate'] = lst['nextUpdate']
        return out
    finally:
        conn.unbind()


# ---------------- HTTP 服务 ----------------

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass  # 静默

    def _json(self, obj, code=200):
        payload = json.dumps(obj, ensure_ascii=False).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(payload)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path == '/api/data':
            try:
                payload = json.dumps(collect(), ensure_ascii=False).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json; charset=utf-8')
                self.send_header('Content-Length', str(len(payload)))
                self.send_header('Cache-Control', 'no-store')
                self.end_headers()
                self.wfile.write(payload)
            except Exception as ex:
                body = json.dumps({'error': str(ex)}).encode('utf-8')
                self.send_response(500)
                self.send_header('Content-Type', 'application/json; charset=utf-8')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        elif self.path.startswith('/api/certinfo'):
            # 证书详情(Windows 证书查看器式): /api/certinfo?dn=<条目DN> 或 ?serial=<序列号>
            try:
                self._json(cert_info(parse_qs(urlparse(self.path).query)))
            except Exception as ex:
                self._json({'error': 'ldap_error', 'message': 'LDAP 查询失败: %s' % ex}, 500)
        elif self.path.startswith('/api/cert'):
            # 按序列号实时查询证书状态: /api/cert?serial=7B40...
            try:
                serial = (parse_qs(urlparse(self.path).query).get('serial') or [''])[0]
                self._json(query_cert(serial))
            except Exception as ex:
                self._json({'error': 'ldap_error', 'message': 'LDAP 查询失败: %s' % ex}, 500)
        elif self.path in ('/', '/index.html'):
            try:
                with open(HTML_FILE, 'rb') as f:
                    body = f.read()
                self.send_response(200)
                self.send_header('Content-Type', 'text/html; charset=utf-8')
                self.send_header('Content-Length', str(len(body)))
                self.send_header('Cache-Control', 'no-store')
                self.end_headers()
                self.wfile.write(body)
            except FileNotFoundError:
                self.send_error(404, HTML_FILE + ' not found')
        else:
            self.send_error(404)


def main():
    srv = ThreadingHTTPServer(('127.0.0.1', PORT), Handler)
    print('LDAP dashboard running:  http://127.0.0.1:%d/' % PORT)
    print('LDAP target: %s:389  (base %s)' % (HOST, BASE_DN))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print('\nbye')


if __name__ == '__main__':
    main()
