# 云朵喵 v2：稳定登录 + BBR/Swap 开关 + 设置中心 + 界面改版

集成分支：`feat/v2-settings`（基于 GitHub `main`）。源码在 `src/vpstool/`（Go 1.24+，Windows，WebView2 界面 `web/index.html` 用 embed 打包）。
Go 已安装：`C:\Program Files\Go\bin\go.exe`。构建：`cd src/vpstool && go build -ldflags "-H windowsgui" -o 云朵喵VPN搭建助手.exe .`

## 铁律（所有成员）
- 不得修改用户数据文件格式：`最近的服务器.json`（字段 ip/port/user/os/time/count/times/secret，secret 为 DPAPI 加密）、`授权码.txt`、`known_hosts.txt`、`AI设置.json`、`输出/`。旧文件必须照常读取，记住的密码必须照常解密。
- 授权校验逻辑（license.go、machine_windows.go）不得改动。
- 任何测试都不得连接真实 VPS；用进程内模拟 SSH 服务器（golang.org/x/crypto/ssh 起 127.0.0.1 服务）或模拟 Remote。
- 只改自己任务列出的文件。

## 已知线索（掉登录）
- A：`remote.go` 的 `keepAlive()` 每 25s 发保活，失败后协程直接 return，没有重连；之后所有操作失败。
- B：`gui.go` 主循环中界面 15s 没有 ping 且无任务运行就 `os.Exit(0)`；WebView 最小化/电脑睡眠会让前端定时器降频或暂停 → 程序退出、会话丢失。

## T1 · 修掉线（Claude）
文件：`src/vpstool/remote.go`、`src/vpstool/gui.go`（仅 session / ping / 空闲退出相关逻辑），新增 `src/vpstool/remote_test.go`
- 查实根因（A、B 都验证）。
- 断线自动重连：使用会话内已有凭据，指数退避最多 5 次；重连中的 API 调用等待重连而非直接报错。暴露一个可被设置关闭的开关变量 `autoReconnect`（默认 true，T2 的设置会写它）。
- 空闲退出：改为窗口真正关闭才退出（或阈值默认 10 分钟），最小化/睡眠不触发。
- 新增 `GET /api/conn/status` → `{ok:true, state:"connected"|"reconnecting"|"disconnected", server:"user@ip"}`。
验收：模拟 SSH 服务器上强制断开后自动重连且后续命令成功；模拟 ping 停 60s 不退出；旧 `最近的服务器.json` 可读；`go vet ./... && go test ./...` 通过；`go build` 通过。

## T2 · 设置中心后端 + BBR/Swap（Codex）
文件：新增 `settings.go`、`tune.go`、`settings_test.go`、`tune_test.go`；改 `deploy.go`、`doctor.go`（仅抽取复用脚本）；`gui.go` 的 `routes()` 里只加一行 `a.registerSettingsRoutes(reg)`。
- 设置存 exe 旁 `设置.json`，不存在用默认值。字段（布尔）：`bbr`(true)、`swap`(true)、`autoReconnect`(true)、`rememberPasswordDefault`(false)、`disconnectNotice`(true)、`debugLog`(false)、`aiAssistant`(true)、`autoDoctorAfterDeploy`(false)。
- API（都走 guard）：`GET /api/settings`、`POST /api/settings`（部分更新）；`GET /api/tune/status` → `{ok, bbr:{on,cc,supported}, swap:{on,sizeMB}}`；`POST /api/tune/bbr` `{on:bool}`；`POST /api/tune/swap` `{on:bool}`。需已登录，否则返回 `{ok:false, err:"请先登录服务器"}`。
- BBR 开：写 sysctl（fq + bbr）并 sysctl -p；关：恢复 cubic 并移除那两行。Swap 开：1GB /swapfile + fstab；关：swapoff、删文件、清 fstab 行。全部幂等；OpenVZ 不支持时清楚报错。复用 doctor.go 现有脚本（抽成共享常量/函数），doctor 修复项行为不变。
- deploy.go：按 `bbr`/`swap` 设置决定搭建时是否执行对应步骤（日志写“按设置跳过”）。
验收：设置读写/默认值/损坏文件回退的单测；用记录命令的模拟 Remote 断言开关脚本、幂等、不支持报错；doctor 原有测试/行为不变；`go vet`、`go test`、`go build` 通过。

## T3 · 界面改版 + 设置页（Antigravity，T1/T2 合入后）
文件：仅 `src/vpstool/web/index.html`
- 去卡通化：专业桌面软件风格，左侧导航，中性配色，深/浅色。
- 新“设置”页：所有 T2 开关，调用 `/api/settings`。
- 服务器页“网络优化”卡片：BBR / Swap 状态 + 开关（`/api/tune/*`）。
- 顶部连接状态（`/api/conn/status`），重连中提示。
- 保留全部原功能：激活、登录与登录记录、搭建、检测修复、管理线路、控制台、安全设置、AI。
验收：调试模式（exe 旁放 `调试模式.txt`，程序把地址写到 `界面地址.txt`）下浏览器实测每页并截图；设置切换刷新后保持；窄窗口不乱。

## T4 · 模拟复核（负责人）
合入后构建 exe，放在复制出来的测试目录，配合模拟 SSH 服务器复核：断线重连、BBR/Swap 开关、搭建按设置跳过。不碰用户真实 VPS 与原文件夹。

## 顺序 / 冲突
T1 ∥ T2 → 审核合入 → T3 → T4。`gui.go` 冲突仅 routes() 一行，负责人合并时处理。
