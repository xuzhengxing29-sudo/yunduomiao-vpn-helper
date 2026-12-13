# v3.2：按机子生成配置（中转多选一键生成 + 克隆指定机子 + 按机子看流量）

基线：main a04aec3（v3.1）。只改 `v3-全新版/src/vpstool`。

## 需求
1. 中转线路页：勾选一台或多台中转机 → 「一键生成配置」→ 生成只含所选中转线路、写死防泄露规则的新配置。
2. 中转线路页：每台中转机下列出经它生成的配置及各自流量用量、合计。
3. 克隆与流量页：新建克隆时可指定走哪些机子（某台/某几台中转，或直连落地机）；列表按机子分组显示流量。

## 设计
- 一份配置 = 落地机 3x-ui 上一个独立客户端（与克隆同一套后端），流量按客户端统计，准确。
- 克隆记录新增字段 `routes`：`["direct"]` 或若干中转 ID（可加 "direct" 作兜底）。旧记录无此字段 = 旧行为（中转在前 + 直连兜底）。
- 中转页「一键生成」= 调用克隆新增，routes 为所选中转；默认不带直连兜底（可勾选）。
- 多台中转合在一份配置里时，只能看到该配置总流量，无法按中转拆分。
- 防泄露模板（`hardened` 选项，中转页生成默认开）：TUN（stack mixed、auto-route、strict-route、auto-detect-interface）、dns-hijack any:53、DNS 仅 DoH 经代理、fake-ip、ipv6: false、禁 IPv6 规则、局域网直连；分流模式 `global`（默认，全部走代理）或 `cn-direct`。
- 生成后用 yaml 结构校验；可选用本机 mihomo `-t` 校验（找不到 mihomo 时跳过，不报错）。

## 接口
- `/api/clone/add` 新增 `routes:[...]`、`fallbackDirect:bool`、`hardened:bool`、`mode:"global"|"cn-direct"`。
- `/api/clone/list` 每项新增 `routes`、`routeLabels`。
- 新增 `/api/relay/usage` → `{ok,machines:[{key:"direct"|relayID,label,flag,clones:[{id,name,up,down,totalGB,expiryTime,enable,missing,shared}],sumUp,sumDown}]}`（`shared:true` 表示该配置还包含其他机子，流量未拆分）。

## 分工
| 子任务 | 负责 | 备选（额度用完时） |
|---|---|---|
| A 后端（clone.go、clash.go 新增函数、relay.go 只读、gui.go 只加路由、测试） | Claude Opus 5.5 | Gemini Carbon |
| B 界面（web/index.html） | Gemini Neon | GPT-6.3 Astra |
| C 审核 | Gemini 审查实测 → Claude 终审 | — |

## 验收
- go vet / go test 全过；旧 `克隆.json` 兼容；不改现有客户端与配置；测试全虚拟。
- 生成的 yaml 可被 yaml 解析，防泄露字段齐全，只含所选中转线路。
- 浅色/深色/400px。无真实 IP、密钥、本机路径、邮箱；示例 IP 203.0.113.x。
