# 云朵喵 VPN 搭建助手 v3 后端审查报告（Gemini）

- **审查基线**：`91401bd..653ad27`（集成分支 `feat/v3-clone-airport`，包含 GPT-1 `t3/a77e5048` 与 GPT-2 `t3/440b5564`）
- **审查范围**：`v3-全新版/src/vpstool/{clone.go,clone_test.go,airport.go,airport_test.go,doctor.go,relay.go,relay_test.go,clash.go,gui.go,go.mod}` 及 `.gitignore`

---

## 一、总体结论与通过项

先确认以下重点要求已满足，未发现回退或越界修改：

1. **变更范围合规**：未修改 `v1-原版/`、`v2-新版/`、`授权码生成器/`、`license.go`、`machine_windows.go`；`gui.go` 仅新增路由注册；`clash.go` 仅追加 `support-x25519mlkem768` 与 `airportLandingLines`；`go.mod` 仅新增 `go.yaml.in/yaml/v3`。
2. **克隆隔离与开关安全（`clone.go`）**：
   - `runClone` 仅允许操作 `克隆.json` 中登记且通过 `record.valid()` 校验（`clone-<slug>-<20hex>`）的记录，无法修改或删除原线路或其他客户端。
   - `clone/update` 只传 `{id, enable}` 时，`fields()` 仅构造 `{"enable": ...}`，不覆盖 `totalGB` 与 `expiryTime`。
   - `cloneClients` 兼容新版 3x-ui 的嵌套 `traffic.{up,down}` 与旧版平铺 `up/down`，`addClone` 在 `base.InboundIDs` 为空时可回退扫描入站配置。
   - 额度换算统一使用 `1 << 30`（GiB），与既有 `lines.go` 一致，并拦截负数与溢出。
3. **中转 TCP 修复不碰 UDP（`relay.go`）**：
   - `relayTCPRepairScript` 仅对单条 TCP 规则使用 `delete rule ... handle` 与 `insert rule ...`，不执行 `delete table` / `flush`，且 `parse()` 显式校验规则必须包含 ` tcp (dport|sport) ` 且无 `;`/`{`/`}`，不会误删或中断 Hysteria2（UDP）转发。
   - 回滚备份在首次修复时保存 `live` 与 `boot` 两份快照，二次修复不会覆盖原始快照。
4. **机场订阅脱敏与基本结构（`airport.go`）**：
   - `maskAirportSource` 仅返回 `https://***/***`、`http://***/***`、`本地文件` 或 `***`；`fetchAirport` 错误消息全部静态化，不泄露原始订阅 URL 或响应体。
   - `机场.json` 使用 Windows DPAPI（`protectSecret`）加密存储并已加入 `.gitignore`。
   - 生成的 YAML 包含 `dialer-proxy: 机场跳板` 与直连落地兜底，且在线订阅与本地文件导入均能正确构建 `proxy-providers` 或内联 `proxies`。

---

## 二、问题清单（按严重程度排列）

### [严重] 1. `compatibleReality` 硬编码 2 空格缩进，修复 `yaml/v3` 导出的 4 空格 YAML 会直接破坏语法

- **位置**：`v3-全新版/src/vpstool/doctor.go:754-771`
- **问题说明**：
  `compatibleReality` 在扫描 `reality-opts:` 时硬编码子级缩进为 `indent := strings.TrimSuffix(line, "reality-opts:") + "  "`（固定 +2 空格）。
  但 `airport.go` 使用 `go.yaml.in/yaml/v3` 的 `yaml.Marshal` 导出 `<线路名>_经机场.yaml`（存放在同一 `输出/<IP>/` 目录下），而 `yaml/v3` 默认输出 **4 空格缩进**（`reality-opts:` 在第 8 列，子项 `public-key:` 在第 12 列）。
  当 `reality_compat` 修复这类 4 空格缩进 YAML（或任何用户手工编辑过的 4 空格 YAML）时：
  - `strings.HasPrefix(lines[next], indent)`（10 空格）会匹配 12 空格的子行；
  - 新增的 `support-x25519mlkem768: true` 会按 **10 空格** 插入到 12 空格子项之后，或者将已有的 12 空格 `support-x25519mlkem768: false` 改写为 **10 空格**；
  - 这会直接生成**无法解析的非法 YAML**（缩进层级错位，`mapping values are not allowed in this context`）。
  - 此外，对于行内写法 `reality-opts: {public-key: ..., short-id: ...}`，因 `TrimSpace(line) != "reality-opts:"` 会被完全漏检。
- **复现方式**：
  1. 在输出目录写入一份 4 空格缩进（如 `yaml.Marshal` 输出风格）且缺少 `support-x25519mlkem768` 的 Clash YAML（含 `reality-opts:` 块）。
  2. 执行体检并调用 `/api/doctor/fix` `{"fixes":["reality_compat"]}`。
  3. 用 `yaml.Unmarshal` 重新解析修复后的文件，立即报缩进语法错误。
- **修改建议**：
  提取 `reality-opts:` 下第一条实际子行的前导空白作为 `childIndent`（若不存在子行再回退为父缩进 +2 空格），并在替换/追加时统一使用 `childIndent`；或对 YAML 文件使用 `yaml.Node` AST 节点原地修改并保留注释与缩进格式，同时支持行内 mapping（`reality-opts: {...}`）。

---

### [严重] 2. 克隆住宅 IP 出口修改了 Xray 路由但未重启 Xray，可能导致新克隆静默走 VPS 直连出口

- **位置**：`v3-全新版/src/vpstool/clone.go:217-247`、`v3-全新版/src/vpstool/clone.go:277-283`、`v3-全新版/src/vpstool/clone.go:455-457`
- **问题说明**：
  当克隆的基础线路绑定了住宅 IP 出站（`routing.rules` 中有 `user: ["ISP-1"] -> outboundTag: "ISP-1-O"`）时，`addClone` 会调用 `cloneRouting(panel, record, true)` -> `panel.SaveXray(config, testURL)`（即 `POST /panel/api/xray/update`）把克隆的 `email` 追加到对应规则中，但随后不重启 Xray。
  在 3x-ui 实际行为中：
  - `POST /panel/api/xray/update` 仅更新面板数据库中的 Xray 模板配置，不会热加载正在运行的 Xray 路由表（这也是 `gui.go:1050`、`doctor.go:71`、`main.go:616` 在 `SaveXray` 后都显式调用 `RestartXray` 的原因）。
  - 若随后的 `/panel/api/clients/add` 仅通过 Xray gRPC API 热添加用户而未重启 Xray，则新克隆账号的流量无法命中新写入的 `routing.rules`，会**静默回退到 VPS 本机直连 IP**（用户以为走的是住宅 IP，实际出口已泄露为机房 IP），直到下次 Xray 重启。
  - 反之，若某些 3x-ui 版本因检测到配置变更而在 `/panel/api/clients/add` 时触发重启，又与“克隆不重启 Xray”的承诺冲突。
- **复现方式**：
  1. 在真实 3x-ui（带住宅出口 `ISP-1 -> ISP-1-O`）上克隆 `ISP-1`。
  2. 不手动重启 Xray，使用新克隆配置连接并访问 IP 检测站点，检查出口是否为住宅 IP 而非 VPS IP。
- **修改建议**：
  在 3x-ui 实测确认 `/panel/api/xray/update` + `/panel/api/clients/add` 对路由生效的实际机制：
  - 若确需重启 Xray 才能让住宅出站路由生效，应在 `clone/add` 返回标记（如 `needsRestart: true`）或明确区分“直连克隆无需重启 / 住宅出口克隆需重启生效（经用户确认）”，避免静默出口泄露；
  - 若计划长期做到住宅克隆也不重启 Xray，需要评估是否改为在用户确认后触发一次重启，或在体检中检测“已保存路由与运行态不一致”。

---

### [一般] 3. `/api/file/read` 对 `.txt` 文件放行过宽，可读取输出目录内的日志且在 Windows 存在 8.3 短文件名绕过风险

- **位置**：`v3-全新版/src/vpstool/clone.go:87`、`v3-全新版/src/vpstool/clone.go:129`
- **问题说明**：
  `readOutputFile` 正确拦截了 `..`、绝对路径逃逸、符号链接和 `> 4 MiB` 文件，但扩展名白名单允许**任意** `.txt` 文件，仅用 `strings.EqualFold(filepath.Base(rel), "面板信息.txt")` 排除了一个文件名：
  1. 输出目录内还存在 `输出/调试日志.txt`（`debuglog.go:17`）、`输出/崩溃日志.txt`（`crashlog.go:13`）以及 `输出/<IP>/运行日志.txt`（`gui.go:431`），调用 `/api/file/read` 传入 `{"path":"输出/调试日志.txt"}` 或 `{"path":"输出/203.0.113.10/运行日志.txt"}` 均可直接读出，超出“仅读取配置文件”的最小权限原则。
  2. 在开启 NTFS 8.3 短文件名的 Windows 分区上，`面板信息.txt` 可能存在类似 `面板信~1.TXT` 的短名称别名，其扩展名为 `.TXT` 且 `filepath.Base(rel)` 不等于 `面板信息.txt`，可绕过黑名单检查。
  3. 接口未限制读取范围在当前会话 `sess.outDir` 内，未登录或切换服务器后仍可读取其他历史服务器目录的文件。
- **复现方式**：
  1. 在 `输出/` 目录下创建 `调试日志.txt` 或在 `输出/203.0.113.10/` 下创建 `运行日志.txt`。
  2. 发送 `POST /api/file/read` 请求 `{"path":"输出/调试日志.txt"}`，接口返回 `{ok:true, content:...}`。
- **修改建议**：
  参照 `doctor.go:794` 的做法，将允许读取的 `.txt` 文件从黑名单改为严格白名单：仅允许 `.yaml` 与 `_分享链接.txt` 结尾的文件（可一并彻底消除日志文件泄露与 Windows 8.3 短文件名绕过风险）；同时在 `apiFileRead` 中对请求体加 `http.MaxBytesReader`，并使用 `filepath.Base(rel)` 作为返回的 `name`。

---

### [一般] 4. `doctor.go` 在尚未执行修复（无备份）时即填充 `Rollback` 字段，导致前端无法区分“当前可回滚”与“修复后可回滚”

- **位置**：`v3-全新版/src/vpstool/doctor.go:873-878`、`v3-全新版/src/vpstool/doctor.go:1090-1092`、`v3-全新版/src/vpstool/doctor.go:1220-1224`
- **问题说明**：
  三处新增诊断（`reality_compat`、`relay_tcp_dnat`/`relay_tcp_mss`、`relay_tcp_yaml`）均写了类似 `if backupExists || finding.Fix != "" { finding.Rollback = "..." }` 的逻辑。
  结果是：在用户从未执行过修复、磁盘和中转机上**完全没有备份文件**时，首次体检响应里依然带有非空 `rollback` 字段。若前端按 `finding.rollback` 渲染回滚按钮，用户点击必然报错（`没有可用的回滚备份` / `TCP 规则操作失败`）。
  （本轮界面联调已在前端做了兼容判断，仅在 `status === "ok"` 或无 `fix` 或 `advice` 含“已备份”时展示回滚按钮，但后端语义仍应修正。）
- **复现方式**：
  1. 在未执行过任何修复的新环境中运行 `/api/doctor` 或 `/api/relay/check`。
  2. 观察 `reality_compat` / `relay_tcp_dnat` / `relay_tcp_yaml` 的 JSON 输出，均有非空 `rollback`。
  3. 直接将该 `rollback` 传给 `/api/doctor/fix`，返回失败。
- **修改建议**：
  仅在对应备份文件（本地 `.ydm-*.bak` 或远端 `TCPBACKUP=yes`）真实存在时填充 `Finding.Rollback`；如需在修复前向前端声明“该项支持回滚”，可单独增加布尔字段 `Reversible bool`。

---

### [一般] 5. `airport.go` 对短值敏感查询参数未设最小长度，导致含数字或常见字符的正常节点被全部误删

- **位置**：`v3-全新版/src/vpstool/airport.go:416-422`、`v3-全新版/src/vpstool/airport.go:429-447`
- **问题说明**：
  `populate()` 提取订阅 URL 敏感片段时：
  ```go
  if len(value) >= 8 || airportSensitiveLabel.MatchString(key+"=") {
      secrets = append(secrets, value)
  }
  ```
  当订阅链接中敏感键名的值较短时（例如 `?token=1`、`?secret=hk`、`?password=a`），长度仅 1～2 字符的值会被加入 `secrets`。
  随后的 `safe(node.Name)` 通过 `redactText(label, secrets) == label`（底层为 `strings.ReplaceAll`）过滤节点，导致所有名称包含 `"1"`、`"a"` 或 `"hk"` 的正常节点（如 `香港 01`、`日本 1`）被静默丢弃，严重时直接报错 `"没有可用节点，请检查节点名称是否包含敏感信息"`。
- **复现方式**：
  1. 使用本地 `httptest` 订阅 URL `http://127.0.0.1:<port>/sub?token=1` 返回包含 `香港 01`、`日本 01` 的正常 Clash YAML。
  2. 调用 `/api/airport/import`，节点全部被过滤掉并导入失败。
- **修改建议**：
  加入最小长度阈值（例如 `len(value) >= 4` 或 `>= 6`，同时对 `source.Fragment` 与 `source.Hostname()` 也做合理长度或完整 token 边界判断），避免 1～3 字符的短串触发全局子串误杀。

---

### [一般] 6. `relayYAMLEdits` 依赖含端口号的节点全名匹配，无法发现中转 TCP 端口变更，且忽略重名客户端与分享链接

- **位置**：`v3-全新版/src/vpstool/doctor.go:1153-1208`
- **问题说明**：
  1. `clash.go:246` 生成的节点名包含端口号（`<label>-Reality-<port>`）。`relayYAMLEdits` 以节点名第一行作为 `expected` 的键做精确匹配；若本地旧 YAML 里的中转端口是旧端口（例如 443），而中转配置已改为 1443，则键名完全不匹配，`matched` 恒为 `false`，体检仅返回 `info: 没有可与落地机核对的已导出中转节点`，无法识别端口不一致并修复。
  2. 若面板上有两条客户端使用相同备注名（例如两份同名克隆），`expected[name]` 会被第 1162-1163 行置空，两条线路的 Reality 参数都被静默跳过。
  3. `relayYAMLEdits` 仅处理 `.yaml`（第 1174 行），不同步更新 `*_分享链接.txt` 中过期的中转 Reality 参数。
- **复现方式**：
  1. 导出一份中转 TCP 入口为 443 的 YAML，将 `中转.json` 中该中转的 `tcp443` 改为 1443。
  2. 运行 `/api/relay/check`，`relay_tcp_yaml` 显示 `info` 而非 `warn`，未检出端口/参数不一致。
- **修改建议**：
  结合文件名（含客户端 `email`）与节点 `server == entry.RelayIP && type == vless` 进行归属匹配，而非仅依赖带端口号的节点显示名；同时考虑同步更新对应的 `*_分享链接.txt`。

---

### [一般] 7. 机场节点均不支持 UDP 时，`buildAirportClash` 仍把 Hy2 链式节点排在 `PROXY` 首位

- **位置**：`v3-全新版/src/vpstool/airport.go:745-764`、`v3-全新版/src/vpstool/clash.go:281-284`
- **问题说明**：
  `buildEndpointLines` 默认顺序为 `Hy2-8443 → Hy2-443 → Reality-443`，`buildAirportClash` 原样将其写入 `PROXY` 分组。当用户所选机场节点全部 `udp: false` 时，虽然返回了 `warnings`，但导入 Clash 后 `PROXY` 默认选中的仍然是必定不通的 `Hy2-8443 · 经机场`，用户首次打开即无法联网，必须手动切到 Reality。
  此外，在 `record.URL != ""`（在线订阅）模式下，`airportJump` 返回 `proxies == nil`，`buildAirportClash` 第 738-744 行未将订阅节点名 `names` 加入 `used` 重名校验集合；若机场节点恰与落地线路或内置组（如 `PROXY`/`机场跳板`）重名，生成阶段无法拦截。
- **复现方式**：
  1. 导入一个所有节点 `udp: false` 的机场，调用 `/api/airport/build`。
  2. 检查生成的 `*_经机场.yaml` 中 `PROXY` 分组首项，仍为 `Hy2-8443 · 经机场`。
- **修改建议**：
  在所选机场节点无一支持 UDP 时，将 Reality（TCP）链式节点排在 `PROXY` 首位（Hy2 置于其后）；并在 `buildAirportClash` 中把 `names` 也纳入 `used` 重名检查。

---

### [一般] 8. `applyConfigEdits` 二次修复产生新变更时会覆盖首次备份，导致前序文件无法回滚

- **位置**：`v3-全新版/src/vpstool/doctor.go:813-832`
- **问题说明**：
  与 `relayTCPRepairScript`（`relay.go:495`，仅在 `$backup` 不存在时保存首次快照）不同，`applyConfigEdits` 在 `len(changes) > 0` 时直接调用 `writePrivateFile(backup, data)` 覆盖已有备份文件。若用户先修复了 A 文件，后续又放入旧的 B 文件并再次执行 `reality_compat`，原有 A 文件的备份会被覆盖丢失。
- **复现方式**：
  1. 对旧文件 `a.yaml` 执行 `reality_compat` 修复。
  2. 向输出目录放入旧文件 `b.yaml`，再次执行 `reality_compat` 修复。
  3. 执行 `reality_compat_rollback`，仅 `b.yaml` 被回滚，`a.yaml` 失去回滚备份。
- **修改建议**：
  若备份文件已存在，读取既有 `[]configEdit` 并按文件名合并（保留首次记录的 `Before`，更新新加入的文件），或提示用户先处理/清理已有备份。

---

### [建议] 9. 其余细节改进建议

1. **`.gitignore` 补充 `克隆.json`**（`.gitignore:5`）：`克隆.json` 以用户真实落地机 IP 为 JSON 顶层键，建议与 `机场.json`、`最近的服务器.json` 一同加入 `.gitignore`，防止开发者误提交。
2. **`airportTransport` 处理空 `h2` `host`**（`v3-全新版/src/vpstool/airport.go:308-309`）：当 `h2` 传输的 `host` 参数为空时，`strings.Split("", ",")` 会生成 `host: [""]`，建议仅在 `host != ""` 时设置 `host` 字段。
3. **`airportRegion` 跨字符串偏移比较存在非确定性**（`v3-全新版/src/vpstool/airport.go:187-195`）：循环随机遍历 `airportRegions` 时，`words`（仅含英文词）的字节偏移与 `name`（原始字符串）的字节偏移直接用 `index < first` 比较，若节点名同时包含中英文地区词可能受 map 遍历顺序影响；建议拆分中文/英文匹配或按有序切片匹配。
4. **`clone.go` 边界健壮性**：
   - `clone.go:299`：写入克隆配置前建议像 `airport.go:867` 一样先执行 `os.MkdirAll(sess.outDir, 0700)`，避免输出目录被手工删除后创建失败。
   - `clone.go:150`：`record.valid()` 建议拒绝 `"."` 与 `".."` 作为克隆名称。
   - `clone.go:370-372`：若用户在 3x-ui 面板中手动删除了某个克隆客户端，`clone/list` 会直接隐藏该记录，导致 `克隆.json` 中的陈旧记录及本地配置文件成为孤儿无法清理，建议在列表里标为“面板已缺失”允许用户清理，或在 `list` 中显式返回状态。
5. **`doctor.go:1085-1089` 缺少不可自动修复时的提示**：当 `relay_tcp_dnat` 或 `relay_tcp_mss` 异常但因 `BOOT != yes` 或 `BUSY != no` 未提供 `Fix` 时，`Advice` 为空，建议补充原因说明（如“请先排查入口端口占用或修复基础转发规则”）。
6. **`airport.go:587-595` 登记脱敏秘密**：建议将订阅 URL 登记到 `registerSecrets`（或保持不在任何 panic 路径暴露），进一步防止极端 panic 时崩溃日志出现敏感片段。
