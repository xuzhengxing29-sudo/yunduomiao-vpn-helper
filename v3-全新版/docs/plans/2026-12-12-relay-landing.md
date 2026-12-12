> 说明：本计划在开发时位于 `v2-新版/` 目录下进行，验收通过后作为 **v3 全新版** 发布到 `v3-全新版/`，文中的 `v2-新版/src/vpstool` 即现在的 `v3-全新版/src/vpstool`。

# v2：中转 + 落地 & 界面打磨（2026-12-12）

代码目录：`v2-新版/src/vpstool`（Go，界面是单文件 `web/index.html`）。
编译：`go build -trimpath -ldflags "-s -w -H windowsgui"`；测试：`go vet ./... && go test ./...`

## 铁律
- 只改 `v2-新版/src/vpstool`。不动 `v1-原版/`、`授权码生成器/`、`license.go`、`machine_windows.go`。
- 不改现有用户数据文件格式：`最近的服务器.json`、`授权码.txt`、`known_hosts.txt`（只能按原格式追加新主机）、`AI设置.json`、`设置.json`、`输出/`。
- 测试绝不连接真实 VPS，全部用模拟 SSH / 模拟 3x-ui（参考 `panel_test.go` 的 fakeXUI、`remote_test.go`、`tune_test.go`）。
- 代码、测试、日志、提交、截图里不出现真实 IP、密码、私钥、令牌、本机路径、个人邮箱。示例 IP 只用 `203.0.113.x` / `198.51.100.x`。
- 提交：`git -c user.name=xzx -c user.email=xuzhengxing29-sudo@users.noreply.github.com commit ...`
- 不提供「落地机只允许中转机连接」开关（用户已决定不要）。

## 设计
```
设备 ──(Reality / Hysteria2 端到端加密)──> 中转机:入口端口 ──nftables DNAT──> 落地机:443/8443 ──> 互联网
```
- 落地机 = 当前登录的会话（`a.session()`），必须已搭好 3x-ui（`landing.ready`）。
- 中转机：不装 3x-ui。临时再开一个独立 SSH 连接（`Dial(...)` 得到新的 `*Remote`），任务结束就 `Close()`。
  不替换 `a.sess`，不影响主会话的自动重连。
- 凭据：`saved=true` 时用登录记录（`最近的服务器.json`）里记住的密码/私钥；否则用请求里的 password / keyPEM / keyPass。
  `remember=true` 时按现有机制把中转机写进登录记录（格式不变）。
- 指纹：主机不在 `known_hosts.txt` 里且请求没带 `fingerprint` → 不连接，返回 `needFingerprint:"SHA256:..."`；
  界面让用户确认后带上 `fingerprint` 重发，校验一致才连接并按原格式追加到 `known_hosts.txt`。
- 规则：独立表 `table ip ydm_relay`（prerouting DNAT + postrouting masquerade 到落地机 + forward 放行），
  不碰中转机已有的表（例如本软件的 `inet vpsfw`）。规则文件 `/etc/ydm-relay.nft`，
  开机服务 `ydm-relay.service`（oneshot，`nft -f /etc/ydm-relay.nft`）。同一台中转机服务多个落地机时，所有条目都写在同一个文件里，增删时整体重写。
  `net.ipv4.ip_forward=1` 写入 `/etc/sysctl.d/99-ydm-relay.conf` 并立即生效。
- 国内机器：只用系统自带的 `nft ss sysctl systemctl bash`，脚本里不出现任何境外地址。
  缺 `nft` 时 `apt-get install -y nftables`（走系统默认源）；失败返回中文错误
  「中转机上没有 nftables，且无法从系统软件源安装，请先在中转机上执行 apt-get install nftables」。
  国家/国旗在本机（Windows 端）识别，识别失败时允许界面手动指定 `country`。
- 防火墙：中转机若有 ufw / firewalld / 本软件的 `vpsfw`，自动放行入口端口（TCP/UDP）和转发。云安全组改不了 → `job.openPorts` 交给界面提醒。
- 端口：默认 `tcp443=443`（→落地 TCP 443 Reality）、`udp8443=8443`（→落地 UDP 8443 Hy2）、`udp443=443`（→落地 UDP 443 Hy2）。
  校验 1–65535；两个 UDP 端口不能相同；不能等于中转机 SSH 端口；不能和中转机上已在监听的端口冲突（本软件自己的旧规则除外）；
  同一台中转机上不同落地机的入口端口不能重复。
- 配置文件：每个线路文件里加入中转线路（服务器地址 = 中转机 IP，端口 = 入口端口），名字如「🇭🇰 中转·香港 Reality」；
  原直连线路保留并标「直连」作为备用。Clash 自动选择组里中转在前、直连在后。
- 记录：新文件 `中转.json`（exe 旁边），不存任何密码/私钥：
  `[{id, name, relayIP, relaySSHPort, relayUser, country, flag, ports:{tcp443,udp8443,udp443}, landingIP, created}]`

## 接口契约（字段写死，前后端都按这个来）
全部需要已登录落地机（`a.session()`），失败统一 `{ok:false, error:"中文原因"}`。长任务沿用 `/api/job` 轮询。

- `RelayLogin` = `{ip, port, user, password?, keyPEM?, keyPass?, saved, fingerprint?}`
- `Relay` = `{id, name, relayIP, relaySSHPort, relayUser, country, flag, ports:{tcp443, udp8443, udp443}, landingIP, created, saved}`
  （`saved` = 登录记录里是否记住了这台中转机的凭据，读时计算，不写进 中转.json）

| 接口 | 请求 | 响应 |
|---|---|---|
| `GET /api/relay/list` | – | `{ok, landing:{ip, ready}, relays:[Relay]}`（只列当前落地机的） |
| `POST /api/relay/probe` | `RelayLogin` | `{ok, needFingerprint?, os, hasNft, firewall:"ufw"\|"firewalld"\|"vpsfw"\|"none", busyTCP:[int], busyUDP:[int], sshPort, country, flag, saved}` |
| `POST /api/relay/add` | `RelayLogin` + `{name, country, ports:{tcp443,udp8443,udp443}, remember}` | `{ok}`，启动 job `relay_add`（或 `{ok:false, needFingerprint}`） |
| `POST /api/relay/delete` | `{id}` | `{ok}`，启动 job `relay_delete` |
| `POST /api/relay/check` | `{id?}`（空 = 全部） | `{ok}`，启动 job `relay_check`，结果在 `job.report`（Finding 格式） |

- `relay_add` 的 steps：`["连接中转机","检查环境与端口","写入转发规则","开机自动加载","测试中转链路","生成配置文件"]`。
  完成后 `job.files` = 重新生成的配置文件，`job.openPorts = [{proto:"tcp"|"udp", port:int}]`。
- `relay_delete` 的 steps：`["连接中转机","删除转发规则","生成配置文件"]`；中转机连不上时仍允许删除本地记录，并在日志里提示中转机上的规则需要手动清理（给出命令）。
- Job 结构新增字段 `OpenPorts []RelayPort \`json:"openPorts"\``（其他 job 为空数组）。
- 体检（`/api/doctor`）自动附加分组「中转线路」：规则在不在、ip_forward、中转→落地 TCP（必测）、UDP（尽力测，测不准标 info）、
  本机→中转入口 TCP；凭据没记住时 info「记住中转机的登录后才能检查」。可修复项 `fix: "relay_rules:<id>"`（重写规则 + 开启转发），`/api/doctor/fix` 支持它。

## 分工
### 成员 A —— 后端（Codex gpt-6.3-astra）
文件：新建 `relay.go`、`relay_test.go`；改 `gui.go`（注册路由、Job.OpenPorts）、`clash.go`（中转线路）、`doctor.go`（中转检查与修复）。不改 `web/index.html`。
验收：
1. 接口完全符合契约。
2. `go vet ./...`、`go test ./...` 全过，原有测试不坏。
3. 模拟 SSH 测试覆盖：生成的 nft 规则内容正确（TCP+UDP DNAT、masquerade、forward）；重复添加幂等；删除后规则与开机服务清理干净（最后一条删除时移除服务和文件）；端口冲突（监听占用 / SSH 端口 / 同机其他落地机）被拒绝；
   「国内中转机」场景：执行的脚本里没有任何境外域名/URL；缺 nft 时会调用 apt 安装，安装失败返回规定的中文错误；指纹未确认时不连接。
4. 配置文件测试：有中转时线路含中转地址/端口与「中转」「直连」标注，中转在前。

### 成员 B —— 界面（Antigravity gemini-4-neon）
文件：只改 `web/index.html`。
验收：
1. 左侧导航新增「中转线路」页：中转列表；添加向导（从登录记录选或新输入凭据 → probe → 指纹确认 → 端口/名称/国家 → 提交）；进度沿用现有任务页（`startRun`）；完成后显示安全组放行提醒（来自 `job.openPorts`）及国内 UDP 可能被 QoS 的提示；删除用页面内二次确认（不用 `confirm()`）；单条/全部体检。
2. 整体视觉打磨，浅色/深色都好看，窗口宽 400px 时不乱。
3. 原有页面功能全部正常（不改现有 API 调用的字段）。
4. 用 mock 数据在浏览器实测并截图（截图文件真实存在，mock 脚本不提交）。

## 审核与验证（老板）
逐个审 diff → 合并两个分支 → 编译 exe → 调试模式启动 → 用模拟服务器跑通 添加 → 列表 → 体检 → 删除，核对前后端字段。
有 bug 打回原成员，最多 2 轮；不合并 main、不推送，等用户确认。
