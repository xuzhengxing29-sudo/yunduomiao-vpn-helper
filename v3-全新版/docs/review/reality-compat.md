# Reality 与 mihomo 回环实测

2026-12-13，Windows amd64，官方 mihomo v1.19.33，Chrome 指纹，VLESS TCP + `xtls-rprx-vision`。服务端、TLS 靶站、代理监听和 HTTP 验证端都只绑定 IPv4 回环，不使用系统代理、TUN、DNS 劫持、外网探测或真实服务器。发行包从两个项目的 GitHub Releases 下载，并逐个按发布资产的 `digest` 校验 SHA-256。

## 结果

| 官方 Xray 服务端 | 省略混合密钥交换选项 | `reality-opts.support-x25519mlkem768: true` |
| --- | --- | --- |
| 26.11.9、26.10.31、26.10.21、26.9.30、26.9.9 | 拒绝认证 | 认证和 HTTP 通过 |
| 26.7.28、26.7.11 | 拒绝认证 | 仍拒绝认证 |
| 26.6.27、26.6.22、26.6.1、26.5.9、26.5.3 | 认证和 HTTP 通过 | 认证和 HTTP 通过 |
| 26.4.25、26.4.17、26.4.15 | 认证通过，回环出站被拒 | 认证通过，回环出站被拒 |
| 26.4.13、26.3.27、26.3.23、26.2.6、25.12.8 | 认证和 HTTP 通过 | 认证和 HTTP 通过 |

实测中，旧配置最新通过的是 **26.6.27**；开启选项后最新通过的是 **26.11.9**。26.7 的两个版本不是成功样本，不要据此推断所有未来版本都兼容。26.4 部分版本的 freedom 出站拒绝回环地址，不能把这一现象算作认证失败。自签靶站可能使失败的客户端报证书不受信任或超时；拒绝认证以服务端日志为准。

## 原因与处理

- [mihomo v1.19.33 的握手逻辑](https://github.com/MetaCubeX/mihomo/blob/v1.19.33/component/tls/reality.go#L58) 在该选项默认关闭时移除混合密钥份额。[URI 导入器](https://github.com/MetaCubeX/mihomo/blob/v1.19.33/common/convert/v.go#L51) 同样支持 `support-x25519mlkem768=1`。
- [Xray 26.11.9 的 REALITY 依赖](https://github.com/XTLS/REALITY/blob/4bb46b2afd8b/tls.go#L215-L239) 在客户端版本、时间和短 ID 校验前已要求该份额。保持旧客户端配置，分别设置 `maxTimeDiff=60000`、`minClientVer=0.0.0`、`xver=0` 与空 `mldsa65Seed`，以及另试 Firefox 指纹，都没有通过。未发现服务端配置开关能替代客户端选项。
- [3x-ui v3.12.0 路由](https://github.com/MHSanaei/3x-ui/blob/v3.12.0/internal/web/controller/server.go#L74) 为 `POST /panel/api/server/installXray/:version`。[GetXrayVersions](https://github.com/MHSanaei/3x-ui/blob/v3.12.0/internal/web/service/server.go#L1008-L1028) 过滤掉低于 26.6.27 的版本；[UpdateXray](https://github.com/MHSanaei/3x-ui/blob/v3.12.0/internal/web/service/server.go#L1190-L1197) 还要求目标 tag 位于当次取到的列表，不能保证旧版始终可选。本修复不调用切版接口。
- 仅更新本地 Reality 节点及分享链接，保留用户自选分组及 Hy2。体检先备份原文件；修复、回滚后都要**重新导入 Clash**。备份包含旧配置，须与配置文件同等保密。修复后若又导出或修改文件，回滚会拒绝覆盖。

## 复现实验

1. 在仓库外临时目录下载 `Xray-windows-64.zip` 与 `mihomo-windows-amd64-v1.19.33.zip`，核验摘要。用 `xray x25519` 生成一次性密钥对，随机生成 UUID 和 8 字节短 ID，实验结束后销毁。
2. 在回环随机端口分别启动 TLS 1.3 自签靶站（`lab.test`，ALPN `h2,http/1.1`，X25519，并发处理握手）和返回固定正文 `loop-ok` 的 HTTP 服务。不要让单线程靶站被握手探测阻塞。
3. `xray run -c test.json`：回环 VLESS 入站，`decryption: none`，流控同上，`security: reality`，靶地址为本地 TLS 端口，`serverNames: [lab.test]`。freedom 出站的 `finalRules` 仅为本地验证端口和地址设置 `allow`，不要把实验规则用于线上。
4. `mihomo -d . -f mi.yaml`：仅回环 mixed-port，关闭 LAN、DNS 和 TUN。唯一 VLESS 节点指向本地入站，使用对应公钥、短 ID、UUID、SNI 和流控，`MATCH` 指向它。通过该 mixed-port 显式发送 HTTP 代理请求到本地验证端口。分别省略、启用混合密钥交换选项，每次重启实验进程。
5. 同时记录 mihomo 的 `REALITY Authentication: true`、Xray 的 VLESS 接收或认证拒绝日志、HTTP 正文。不要只以端口连通、TLS 成功或单个超时判断兼容性。此实验没有验证公网链路、Linux 内核转发或其他客户端版本。
