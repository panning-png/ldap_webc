# LDAP 证书目录监控仪表盘

针对 EJBCA 风格 PKI 发布目录(OpenLDAP)的实时监控与证书状态查询仪表盘。零前端依赖、纯 Python 标准库后端,单页应用内置手写 SVG 图表,支持明暗双主题。

## 功能

**目录总览**
- 7 项 KPI:目录条目、CA 数量、已发布证书、当前连接、累计操作、收发字节、线程状态(部分带迷你走势线)
- 目录树(DIT)全量浏览:组织单元、证书条目、吊销列表,吊销证书带红叉徽标
- 条目类型分布、目录操作量(cn=Monitor)图表
- 各 CA 证书发布量与 CRL/ARL 发布状态(过期/未发布标记)
- 全部条目明细表视图,CA 筛选联动所有视图,自动刷新(5/15/60 秒)

**证书状态查询(按序列号)**
- 输入证书序列号(十六进制,大小写/`0x` 前缀/前导零自动归一化)直接查询状态
- 判定维度:已发布 ✓ / 内容一致(SHA256,本地文件模式)/ CA 签名验证 / 有效期 / 吊销状态(CRL/ARL 核对,含列表过期提醒)
- 条目已删除但列入吊销列表时仍能识别"已吊销"
- 验签为三态:RSA PKCS1v15 / ECDSA / 无法验证(SM2 等算法不受密码库支持时如实标注,不误报无效)

**证书详情弹窗(点击目录树中的证书条目)**
- Windows 证书查看器式展示:颁发给/颁发者/有效期/序列号(hex+dec)/版本/签名算法/公钥/SHA1/SHA256 指纹
- 密钥用法与扩展用途中文徽章、基本约束(CA)、使用者可选名称(SAN)
- 吊销状态分组 + 下载 `.cer` 文件

## 快速开始

```bash
pip install -r requirements.txt
python ldap_dashboard.py                # 默认连接 192.168.204.166:389,端口 8000
# python ldap_dashboard.py --ldap <LDAP主机> --port <端口> --cert <本地证书PEM>
```

浏览器打开 <http://127.0.0.1:8000/>。

## 架构

```
ldap_dashboard.py  后端:ldap3 采集 + ThreadingHTTPServer(纯标准库)
ldap_dashboard.html 前端:单文件,无构建、无外部依赖,手写 SVG 图表
```

### HTTP API

| 端点 | 说明 |
|---|---|
| `GET /api/data` | 全量快照:目录树、CA 统计、cn=Monitor 指标、本地测试证书状态 |
| `GET /api/cert?serial=<hex>` | 按序列号实时查证书:定位条目 → 解析 → 验签 → 吊销核对 |
| `GET /api/certinfo?dn=<DN>` 或 `?serial=<hex>` | 证书完整信息(常规 + 密钥用途 + 指纹 + 吊销状态 + base64 DER) |

### 目录假设(目标为 EJBCA 风格发布目录)

```
cn=<序列号大写hex>,ou=<日期YYYYMMDD>,ou=<CA标识>,ou=userCertificates,<base>
cn=<CA标识>,ou=cACertificates,<base>                    → cACertificate;binary
cn=arl,ou=<CA标识>,ou=ARLDistributePoints,<base>        → certificateRevocationList;binary
cn=crl,ou=<CA标识>,ou=CRLDistributePoints,<base>        → certificateRevocationList;binary
```

## 已知限制

- **需要 LDAP 匿名可读**。本仪表盘以匿名绑定工作;接入生产环境前请先评估目录的访问控制(此测试环境本身匿名开放,存在信息暴露风险)。
- **SM2 证书验签不受支持**(Python `cryptography` 无 SM2 验证),界面会标注"无法验证(算法 OID)"而非误报无效;SM2 公钥以曲线名 `SM2(sm2p256v1)` 展示。
- 自定义 OpenLDAP 的 `cn=Monitor` 子树的属性必须用 `['*','+']` 方式读取,按属性名请求会被拒;Statistics 为扁平结构(单 Bytes 计数器)。
- OCSP 未使用:目标 CA 系统的 OCSP 响应器未对外暴露,吊销判定基于目录发布的 CRL/ARL。
- 吊销列表过期时仅作提示,结果按"仅供参考"处理。

## 目录结构

```
ldap_dashboard.py             后端(唯一入口)
ldap_dashboard.html           前端
requirements.txt              Python 依赖
sample_certs/                 公开示例材料:测试用户证书、CA 证书(.cer)、CRL
scripts/                      探索性小工具:LDAP 连通性测试、证书解析/验签、ARL 核对、OCSP 探测
```

> `sample_certs/` 仅包含**公开**证书对象(证书、CRL),不含任何私钥。请勿将 CA 系统导出的私钥文件(如 `enc_private_key_*.raw.b64`、`.pfx`、`.key`)提交到仓库。

## License

待定。
