# v3.2 后端审查报告（Gemini）

- 审查基准提交：`82c6724`（分支 `feat/v3.2-relay-configs` 合并点，对比 v3.1 基线 `a04aec3`）
- 审查范围：`v3-全新版/src/vpstool/clone.go`、`usage.go`、`usage_test.go`、`clash.go`（`BuildClashHardened` / `hardenedRules`）、`gui.go` 及关联调用点 `main.go`
- 变更文件边界核查：相对 v3.1 基线，后端仅修改 `clash.go`（纯新增防泄露函数，未改动原有 `BuildClash`/`BuildClashMulti`）、`clone.go`、`gui.go`（仅新增 `/api/relay/usage` 路由）、`usage.go`、`usage_test.go`，未改动 `relay.go` 及其他无关 `.go` 文件。

---

## 一、专项审查结论总览

| 审查项 | 结论 | 说明 |
|---|---|---|
| 生成配置是否只含所选中转线路 | **通过** | `routeLines`（`clone.go:713-750`）仅遍历 `record.Routes`（及可选 `fallbackDirect` 末尾直连），`checkCloneClash`（`clone.go:854-871`）逐节点校验 `Name/Type/Server/Port` 与数量，未混入未选中转。 |
| 防泄露模板（DNS / WebRTC / 规则顺序） | **存在问题** | 见下述问题 #1、#3、#4、#8：`global` 模式翻墙线路总体可靠（TUN + `strict-route` + `dns-hijack` + DoH + `respect-rules` + `PROXY` 无 `DIRECT`），但回国线路（`[CN]`）及 `cn-direct` 分流、IPv6 双栈旁路处理存在缺陷。 |
| `usage` 统计口径与重复计数 | **通过（含建议）** | 单机配置计入 `sumUp/sumDown`，多机配置标 `shared: true` 且仅计入 `sharedUp/sharedDown`，旧克隆归入 `all`，`sumUp/sumDown` 跨机合计不重复计数；但 `fallbackDirect: true` 的流量归属见问题 #6。 |
| 旧 `克隆.json` 兼容性 | **通过** | 无 `routes`/`fallbackDirect`/`hardened`/`mode` 的旧记录通过 `record.valid()`，`custom()` 为 `false`，文件路径与 `renderConfigs` 输出保持 v3.1 一致；`/api/clone/list` 返回空数组 `[]` 而非 `null`。 |
| 住宅出口 `needConfirm` 流程 | **通过（含建议）** | 创建与删除均在 `planCloneRouting` 后拦截未传 `confirmRestart` 的请求，返回 `{ok:false,needConfirm:true,restartsXray:true}`，未落盘、未改面板、未重启 Xray；细节优化见问题 #7。 |
| 是否改动或删除其他客户端 | **通过** | `clone.go` 所有新增、更新、重置、删除均限定于 `克隆.json` 管理的 `clone-` 前缀客户端；路由增删克隆原规则并保留基础线路与其他用户，不会误删/改其他客户端。 |
| 是否修改无关文件 | **通过** | `git diff --stat a04aec3..HEAD` 确认仅涉及计划指定文件。 |

---

## 二、问题清单（按严重程度排序）

### 1. [严重] `BuildClashHardened` 对回国线路（`china == true`）未适配规则，`cn-direct` 模式下分流完全反向

- **位置**：`v3-全新版/src/vpstool/clash.go:411-501`（尤其是 `clash.go:416-422`、`clash.go:498-500`）及 `v3-全新版/src/vpstool/clone.go:793-800`
- **问题描述**：
  `BuildClashHardened(label, lines, mode, china)` 接收 `china` 参数并在第 416-418 行据此把测速地址改为 `https://www.baidu.com`，说明函数明确支持 `[CN]` 回国基础线路。然而第 498 行调用 `hardenedRules(mode)` 时完全没有传入 `china`，仍生成 `GEOIP,CN,DIRECT` + `MATCH,PROXY`（与翻墙相同）。当用户以 `[CN]` 回国线路为基础、选择 `hardened: true` 且 `mode: "cn-direct"` 时，结果变成**国内流量直连、国外流量反而走中国住宅出口**，与回国线路的意图完全相反。
- **复现方式**：
  向 `/api/clone/add` 提交 `{"baseLine":"home","name":"回国分流","routes":["r-us"],"hardened":true,"mode":"cn-direct"}`（其中 `home` 的 Comment 以 `[CN]` 结尾），读取生成的 `.yaml` 文件，可见 `url: https://www.baidu.com`，但 `rules` 末尾仍为 `- GEOIP,CN,DIRECT` 与 `- MATCH,PROXY`。
- **修改建议**：
  对 `china == true` 的基础线路明确二选一处理：
  1. 在 `hardenedRules(mode, china)` 中为回国线路生成专用规则（例如 `global` 仍全走代理，分流模式改为 `GEOIP,CN,PROXY` + `MATCH,DIRECT`，并更新头部说明）；或
  2. 在 `applyRoutes` / `addClone` 中禁止 `[CN]` 基础线路搭配 `cn-direct` 模式并返回明确中文错误提示。

---

### 2. [严重] `hardened: false` 时 `mode` 参数被静默忽略，却仍把 `"mode": "global"` 写入 `克隆.json`

- **位置**：`v3-全新版/src/vpstool/clone.go:677-683`、`clone.go:707-708`、`clone.go:799-803`
- **问题描述**：
  1. 在 `applyRoutes` 中，无论 `req.Hardened` 是否为 `true`，都会把空 `mode` 默认为 `"global"` 并写入 `record.Mode = mode`。
  2. 在 `renderCloneConfig`（`clone.go:799-803`）中，当 `record.Hardened == false` 时，直接调用普通 `BuildClash(label, lines, china)`，**完全忽略 `record.Mode`**（普通 `BuildClash` 固定写入 `GEOSITE,cn,DIRECT` / `GEOIP,CN,DIRECT,no-resolve`）。
  3. 这导致两个后果：
     - 调用方传入 `{"routes":["r-us"],"hardened":false,"mode":"global"}` 时，后端返回 `ok: true` 且记录 `"mode":"global"`，但生成的配置实际上是国内直连而非全局代理；
     - 即使是新建普通旧风格克隆（未传 `mode`、`hardened: false`），落盘后的 `克隆.json` 也会被写入 `"mode": "global"`，与实际生成的普通配置语义矛盾。
- **复现方式**：
  向 `/api/clone/add` 发送 `{"baseLine":"VPS","name":"普通全局","routes":["r-us"],"hardened":false,"mode":"global"}`，查看返回 JSON 中 `clone.mode` 为 `"global"`，再通过 `/api/file/read` 读取生成的 `.yaml`，其中 `rules` 含 `GEOSITE,cn,DIRECT` 和 `GEOIP,CN,DIRECT,no-resolve`。
- **修改建议**：
  - 当 `!req.Hardened` 时：`record.Mode` 保持空字符串 `""`（触发 `omitempty` 不写入无效字段）；若调用方在 `hardened: false` 时显式传入了非空 `mode`（尤其是 `"global"`），应明确报错提示“分流模式仅在开启防泄露模板时生效”，或在普通模板中也支持 `global` 规则。

---

### 3. [一般] `hardenedRules("cn-direct")` 使用不带 `no-resolve` 的 `GEOIP,CN,DIRECT` 且未拦截发往国内 IP 的 DoH/DoT

- **位置**：`v3-全新版/src/vpstool/clash.go:391-407`（尤其是 `clash.go:403-405`）
- **问题描述**：
  `cn-direct` 模式下仅追加了一条 `GEOIP,CN,DIRECT`（既无 `GEOSITE,cn,DIRECT`，也未加 `no-resolve`）：
  1. 在 `enhanced-mode: fake-ip` 下，任何外网域名（如 `google.com`、`dnsleaktest.com`）命中 `MATCH,PROXY` 之前，都必须先由 mihomo 在本地通过 `nameserver`（经代理访问 `1.1.1.1`/`8.8.8.8`）解析出真实 IP 才能判断 `GEOIP,CN`，削弱了 fake-ip 的远端解析优势并增加首次建连延迟；
  2. 国内大型站点的域名经海外代理向 `1.1.1.1`/`8.8.8.8` 解析时，经常返回海外 CDN 节点 IP（不在 `GEOIP,CN` 内），导致本应直连的国内站点误走代理；
  3. `tun.dns-hijack` 仅劫持 `53` 端口；若系统或浏览器启用了指向国内 DoH/DoT 服务器（如 `223.5.5.5:443`、`119.29.29.29:443`）的安全 DNS，在 `cn-direct` 模式下会命中 `GEOIP,CN,DIRECT` 直接发出，绕过 Clash DNS 防泄露链路。
- **复现方式**：
  调用 `BuildClashHardened("测试", lines, "cn-direct", false)` 查看 `rules` 段落：倒数第二条为 `GEOIP,CN,DIRECT`，无 `GEOSITE,cn,DIRECT`，也无针对国内公共 DoH/DoT IP 或 853 端口的拦截规则。
- **修改建议**：
  - 若 `cn-direct` 目标是平衡国内直连与防泄露，建议：在 `GEOIP,CN` 前增加 `DST-PORT,853,REJECT`（阻断明文规则外的 DoT 绕行），并在 `GEOIP,CN,DIRECT` 前补充 `GEOSITE,cn,DIRECT`（同时对 `GEOIP,CN` 评估 `no-resolve` 与 `fake-ip` 的取舍），或至少在注释/前端文案中提示 `cn-direct` 需关闭浏览器自带国内 DoH。

---

### 4. [一般] 防泄露模板顶层 `ipv6: false` 与 `clashHeader` 既有设计不一致，双栈环境下 `IP-CIDR6,::/0,REJECT,no-resolve` 无法捕获绕过 TUN 的原生 IPv6

- **位置**：`v3-全新版/src/vpstool/clash.go:448`、`clash.go:393`（对比现有 `clash.go:23-24`）
- **问题描述**：
  项目原有 `clashHeader`（`clash.go:23-24`）采用 `ipv6: true` + `dns.ipv6: false` + 首条规则 `IP-CIDR6,::/0,REJECT,no-resolve`，并在注释中写明原因：“IPv6 交给虚拟网卡接住，再由规则第一条全部拒绝：既不用 IPv6，也不会从旁路漏出去”。
  而 `BuildClashHardened`（`clash.go:448`）按计划将顶层改为 `ipv6: false`。在 mihomo 中，顶层 `ipv6: false` 会让 TUN 不分配 `inet6-address` 和 IPv6 路由；虽然 `dns.ipv6: false` 屏蔽了 AAAA 记录解析且 `strict-route: true` 在 Windows 上会加强路由拦截，但一旦应用直接访问字面 IPv6 地址、使用本地缓存的 AAAA 记录，或 WebRTC 收集宿主机原生 IPv6 候选地址走物理网卡时，流量不会进入 TUN，导致首条规则 `IP-CIDR6,::/0,REJECT,no-resolve` 对 TUN 流量实际不可达。
- **复现方式**：
  在原生 IPv4/IPv6 双栈 Windows 环境中导入 `BuildClashHardened` 生成的配置并开启 TUN，直接向公网 IPv6 字面地址或 IPv6 STUN 服务器发包，观察其不经过 Clash 规则拒绝而尝试直连物理网卡（对比 `ipv6: true` + `IP-CIDR6,::/0,REJECT,no-resolve` 会被 TUN 接管并明确 REJECT）。
- **修改建议**：
  在计划允许调整的前提下，参考 `clashHeader` 的成熟方案（或评估 mihomo 版本下 `tun.strict-route` 对 IPv6 的阻断表现），通过实机双栈 `mihomo` 验证后统一策略；若保留顶层 `ipv6: false`，建议在配置注释中提醒双栈用户在系统网卡禁用 IPv6 以防原生 IPv6 STUN 泄露。

---

### 5. [一般] `exportAll` 会为指定线路克隆在 `输出/<IP>/` 根目录写出未加固的全线路副本，且 `clone/delete` 不会清理

- **位置**：`v3-全新版/src/vpstool/clone.go:196-202`、`clone.go:612-616` 及 `v3-全新版/src/vpstool/main.go:217-251, 309-351`
- **问题描述**：
  v3.2 将指定线路 / 防泄露克隆的配置写入子目录 `输出/<IP>/指定线路/`，避免了被 `exportAll` 覆盖。但每当用户触发“重新生成配置文件”（`/api/export`）、添加/删除中转机（`relay.go:854`）或诊断修复导出（`doctor.go:1798`）时，`exportAll` 会遍历 3x-ui 面板上的**全部启用客户端**（包括 `clone-` 克隆客户端），在 `输出/<IP>/` 根目录额外写出同名的**非防泄露、全线路** `.yaml` / `_分享链接.txt`，并把克隆混入 `全部出口_翻墙_合并.yaml`。后续执行 `/api/clone/delete` 时仅删除 `record.paths(sess.outDir)`（即 `指定线路/` 下文件），导致根目录遗留含真实凭证的未加固配置文件。
- **复现方式**：
  1. 通过 `/api/clone/add` 创建一条 `routes: ["r-us"], hardened: true` 的克隆，配置生成于 `输出/<IP>/指定线路/<名称>_<email>.yaml`。
  2. 调用一次 `/api/export`（或增删任意中转机触发 `exportAll`），可见 `输出/<IP>/<名称>_<email>.yaml` 被额外写出且包含全部中转+直连且未开启防泄露。
  3. 调用 `/api/clone/delete` 删除该克隆，根目录下的副本仍残留磁盘。
- **修改建议**：
  在 `exportAll` / `renderConfigs` / `mergedConfigs` 中跳过 `克隆.json` 中已托管的自定义克隆客户端（或按 `克隆.json` 规则重新导出到 `指定线路/`），避免产生未加固副本与残留凭证文件。

---

### 6. [建议] `fallbackDirect: true` 的流量统计口径与 UI 提示不透明

- **位置**：`v3-全新版/src/vpstool/usage.go:5-15, 69-78` 及 `v3-全新版/src/vpstool/clone.go:702-706`
- **问题描述**：
  当克隆启用 `routes: ["r-us"], fallbackDirect: true` 时，生成的配置包含中转 `r-us` 和落地机直连两组节点；由于 `"direct"` 不写入 `record.Routes`，`buildRelayUsage` 将该配置的全部流量计入 `r-us` 的独享合计 `sumUp/sumDown`，不标 `shared`，也不在 `usageClone` 中返回 `fallbackDirect` 字段。一旦中转机故障触发回退直连，直连产生的流量仍全部算在 `r-us` 名下，用户在中转页流量面板看不到该配置带有直连备用。
- **复现方式**：
  创建 `{"baseLine":"VPS","name":"带备用","routes":["r-us"],"fallbackDirect":true,"hardened":true}` 并查询 `/api/relay/usage`，返回项为 `{"id":...,"shared":false}`，不含 `fallbackDirect` 字段。
- **修改建议**：
  在 `usageClone` 结构体增加 `FallbackDirect bool \`json:"fallbackDirect,omitempty"\`` 字段，保持当前不重复计数的统计口径不变，同时允许前端在中转卡片流量列表里展示「含直连备用」小标签，提示用户统计包含备用直连回退流量。

---

### 7. [建议] 住宅出口克隆在弹出 Xray 重启确认之后才预检 `cloneLines` 可用性

- **位置**：`v3-全新版/src/vpstool/clone.go:361-365, 528-538`
- **问题描述**：
  `runClone` 在 `action == "add"` 时先执行 `planCloneRouting` 并返回 `needConfirm: true`（`clone.go:528-534`），等用户确认重启 Xray 并二次提交后，才在 `addClone` 内部检查 `cloneLines` 是否能匹配到可用入站（`clone.go:361-365`）。虽然失败发生在 `change.apply` 之前、不会真的重启 Xray，但用户体验上会多出一次无意义的重启确认弹窗。
- **复现方式**：
  对带住宅出口的基础线路（仅有自定义非 443/8443 入站）调用 `/api/clone/add` 指定某个中转，首次返回 `needConfirm: true`，用户确认后再报错“原线路没有与所选中转匹配的入站”。
- **修改建议**：
  将 `inbounds` 读取与 `cloneLines` 预检前移到 `planCloneRouting` / `needConfirm` 之前，使配置不可导出时立即失败返回。

---

### 8. [建议] `clashHardenedDNS` 的 `fake-ip-filter` 中 `*.lan`/`+.local` 发往公网 DoH，且 `default-nameserver` 为明文 UDP

- **位置**：`v3-全新版/src/vpstool/clash.go:371-380`
- **问题描述**：
  1. `clashHardenedDNS` 将 `*.lan`、`+.local` 放入 `fake-ip-filter`，但未配置局域网 `nameserver-policy`，导致这类内网域名被跳过 fake-ip 后直接发往公网 `https://1.1.1.1/dns-query` / `https://8.8.8.8/dns-query`，不仅必然解析失败（NXDOMAIN），还会把内网主机名外发到公网 DoH；
  2. `default-nameserver: [1.1.1.1, 8.8.8.8]` 为明文 UDP 53；虽然当前所有代理节点均强制 IPv4 且 `nameserver`/`proxy-server-nameserver` 均为 IP 字面量 DoH（运行时不会触发 `default-nameserver`），但若未来引入域名节点或域名 DoH，则会触发明文直连 UDP DNS。
- **复现方式**：
  查看 `clash.go:376-380` 生成的 `dns` 段落，在局域网环境解析 `nas.lan` 或 `router.local`。
- **修改建议**：
  如果防泄露模板不打算解析局域网私有域名，可从 `fake-ip-filter` 移除 `*.lan`/`+.local` 或在注释中说明；同时为 `default-nameserver` 添加注释说明其仅作兜底、当前全 IP DoH 不会触发明文查询（或改用 IP-DoT/DoH 引导）。
