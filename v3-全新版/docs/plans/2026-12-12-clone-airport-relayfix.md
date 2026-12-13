# v3 增强：克隆与流量限额 / 机场前置跳板 / 中转 VLESS 修复

基线：main 91401bd。只改 `v3-全新版/src/vpstool`。不动 v1-原版/、v2-新版/、授权码生成器/、license.go、machine_windows.go。
用户数据文件（中转.json、最近的服务器.json 等）只能新增字段，必须兼容旧文件。

## 分工
| 成员 | 任务 | 文件 |
|---|---|---|
| GPT-1（Codex gpt-6.3-astra） | A 克隆+限额；C 中转 TCP 诊断与修复 | 新 clone.go / clone_test.go；doctor.go；relay.go（仅 TCP 规则/MSS）；relay_test.go；gui.go 只加路由 |
| GPT-2（Codex gpt-6.3-astra） | B 机场前置跳板 | 新 airport.go / airport_test.go；clash.go 只新增函数；gui.go 只加路由；.gitignore 加 `机场.json` |
| Gemini（Antigravity gemini-4-neon） | D 界面；审查 GPT 交付 | 只改 web/index.html；审查报告与截图放 docs/review/ |
| Claude | C 真机只读诊断；派发；终审 | 只写计划和审核意见 |

## 接口
### A 克隆
- `POST /api/clone/list` → `{clones:[{id,name,baseLine,email,totalGB,expiryTime,up,down,enable,files:[]}]}`
- `POST /api/clone/add` `{baseLine,name,totalGB,days}`（totalGB=0 不限，days=0 不限期）
- `POST /api/clone/update` `{id,totalGB,days,enable}`；`/api/clone/reset` `{id}`；`/api/clone/delete` `{id}`
- 在落地机按原线路的同一组入站、同一出口分流新建 3x-ui 客户端；配置输出到 `输出/<IP>/<克隆名>_*.yaml`，中转线路在前、直连兜底在后。
- `克隆.json` 只存 id/名称/额度/到期/所属线路/客户端 email，不存 UUID、密码。
- 只新增客户端，不修改/删除其它客户端，不重启 Xray。删除克隆只删对应客户端。

### B 机场跳板
- `POST /api/airport/import` `{name,url}` 或 `{name,fileText}` → `{airport:{id,name,source(打码),nodes:[{name,type,region,udp}]}}`
- `/api/airport/list`、`/api/airport/delete` `{id}`
- `/api/airport/build` `{airportId,mode:"nodes"|"region"|"auto",nodes:[],region:""}` → `{files:[]}`，输出 `<线路名>_经机场.yaml`
- yaml：订阅用 `proxy-providers`（文件导入则内联节点）；组 `机场跳板`（select 或 url-test）；自己落地线路加 `dialer-proxy: 机场跳板`；保留直连落地兜底。
- 订阅链接只存本机 `机场.json`（加入 .gitignore），日志与接口返回一律打码。

### C 中转 VLESS
- checkRelay 新增诊断：①入口 TCP 端口被占用 ②防火墙未放行 TCP ③TCP DNAT 规则缺失/端口不符 ④中转→落地 TCP 不通 ⑤yaml 中 Reality 参数与落地不一致 ⑥MSS（tcp mss clamp）。
- 每项对应可回滚的一键修复；修复只重写 ydm_relay 中 TCP 相关部分，不中断 UDP（Hy2）。

### D 界面
- “克隆与流量”页：卡片（用量进度条、到期、复制/下载/改额度/重置/删除，删除二次确认）。
- “机场跳板”页：粘贴链接/选文件导入、打码来源、节点勾选、按地区、自动最快；提示 Hy2 需要机场支持 UDP。
- 中转体检结果逐项显示，问题旁有修复按钮。浅色/深色、400px 窄屏。

## 验收
- `go vet ./...`、`go test ./...` 全过；原有中转测试不回退。
- 所有测试虚拟：假面板、httptest 订阅源、mock 中转，不连真实 VPS/机场。
- 代码/日志/提交/截图不含真实 IP、密码、私钥、令牌、订阅链接、本机路径、个人邮箱；示例 IP 用 203.0.113.x。

## 流程
GPT-1、GPT-2、Gemini(界面先用假数据) 并行 → Gemini 对接真接口并审查 GPT diff、浏览器实测出报告 → Claude 终审（diff、测试、界面）→ 打回最多 2 轮 → 汇报，不合并不推送。
