package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

type Finding struct {
	ID           string `json:"id"`
	Group        string `json:"group"`
	Title        string `json:"title"`
	Status       string `json:"status"`
	Detail       string `json:"detail"`
	Advice       string `json:"advice"`
	Fix          string `json:"fix"`
	Rollback     string `json:"rollback,omitempty"`
	RestartsXray bool   `json:"restartsXray,omitempty"`
}

type doctor struct {
	remote    *Remote
	info      *ServerInfo
	outDir    string
	log       func(string)
	env       map[string]string
	clockSkew int64
	panel     *Panel
	xray      map[string]any
	inbounds  []Inbound
	clients   []PClient
	findings  []Finding
}

var (
	fixPriority = map[string]int{
		"xui":            1,
		"hy2cert":        2,
		"inbounds":       3,
		"inbound_enable": 4,
		"attach":         5,
		"client_enable":  6,
		"routing":        7,
		"dangling":       8,
		"restart":        9,
		"ntp":            10,
		"bbr":            11,
		"swap":           12,
		"disk":           13,
		"harden":         14,
		"firewall":       15,
		"cert":           16,
		"configs":        17,
	}

	fixNeedsRestart = map[string]bool{
		"hy2cert":        true,
		"inbounds":       true,
		"inbound_enable": true,
		"attach":         true,
		"client_enable":  true,
		"routing":        true,
		"dangling":       true,
	}
)

func deepCopy(m map[string]any) map[string]any {
	b, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

func routingBroken(xray map[string]any) (blockCN bool, broken bool) {
	routing, _ := xray["routing"].(map[string]any)
	rules, _ := routing["rules"].([]any)
	for _, item := range rules {
		if rm, ok := item.(map[string]any); ok && isCNBlockRule(rm) {
			blockCN = true
			break
		}
	}
	cp := deepCopy(xray)
	EnsureBaseRules(cp, blockCN)
	b1, _ := json.Marshal(xray["routing"])
	b2, _ := json.Marshal(cp["routing"])
	return blockCN, string(b1) != string(b2)
}

func (d *doctor) gather() error {
	script := `
echo "XUI=$(systemctl is-active x-ui 2>/dev/null)"
echo "NTP=$(timedatectl show -p NTPSynchronized --value 2>/dev/null)"
echo "EPOCH=$(date +%s)"
echo "CC=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)"
echo "F2B=$(systemctl is-active fail2ban 2>/dev/null)"
if nft list table inet vpsfw >/dev/null 2>&1; then
  echo FW=yes
  echo "FWT=$(nft list chain inet vpsfw input 2>/dev/null | grep 'tcp dport' | grep -v acme-tmp | head -n1 | tr -dc '0-9, ')"
else echo FW=no; fi
echo "UU=$(grep -qs 'Unattended-Upgrade "1"' /etc/apt/apt.conf.d/20auto-upgrades && echo yes || echo no)"
echo "DISK=$(df -P / | awk 'NR==2{gsub("%","",$5);print $5}')"
awk '/^MemTotal/{print "MEMT="int($2/1024)} /^MemAvailable/{print "MEMA="int($2/1024)} /^SwapTotal/{print "SWAP="int($2/1024)}' /proc/meminfo
echo "HY2CERT=$([ -s /root/cert/hy2/server.crt ] && [ -s /root/cert/hy2/server.key ] && echo yes || echo no)"
for x in "T443 -tln 443" "U443 -uln 443" "U8443 -uln 8443"; do
  set -- $x; ss $2 2>/dev/null | grep -q ":$3 " && echo "$1=yes" || echo "$1=no"
done
CERT=$(/usr/local/x-ui/x-ui setting -getCert true 2>/dev/null | awk -F': *' '/^cert:/{print $2}')
if [ -n "$CERT" ] && [ -f "$CERT" ]; then
  END=$(openssl x509 -enddate -noout -in "$CERT" 2>/dev/null | cut -d= -f2)
  echo PCERT=yes; echo "PCERTSEC=$(( $(date -d "$END" +%s) - $(date +%s) ))"
else echo PCERT=no; fi
CONF=$(ls /root/.acme.sh/*_ecc/*.conf 2>/dev/null | head -n1)
if [ -n "$CONF" ]; then echo ACME=yes; grep -q open80 "$CONF" && echo HOOK=yes || echo HOOK=no; else echo ACME=no; fi
echo "REBOOT=$([ -f /var/run/reboot-required ] && echo yes || echo no)"
echo "SSHFAIL=$(journalctl -u ssh -u sshd --since '24 hours ago' --no-pager 2>/dev/null | grep -cE 'Failed password|Invalid user')"
echo "BANNED=$(fail2ban-client status sshd 2>/dev/null | awk -F: '/Currently banned/{gsub(/[ \t]/,"",$2);print $2}')"
echo "PWAUTH=$(sshd -T 2>/dev/null | awk '/^passwordauthentication/{print $2}')"
echo "XLOG=$(journalctl -u x-ui --since '6 hours ago' --no-pager 2>/dev/null | grep -ciE 'address already in use|panic|failed to start')"
true`
	out, err := d.remote.RunStdin("", script)
	if err != nil {
		return fmt.Errorf("读取服务器状态失败：%v", err)
	}
	d.env = parseEnvFile(out)
	if ep, err := strconv.ParseInt(d.env["EPOCH"], 10, 64); err == nil && ep > 0 {
		diff := time.Now().Unix() - ep
		if diff < 0 {
			diff = -diff
		}
		d.clockSkew = diff
	}
	if p, err := LoadPanel(d.remote, d.info.IP); err == nil {
		d.panel = p
		d.xray, _, _ = p.GetXray()
		d.inbounds, _ = p.Inbounds()
		d.clients, _ = p.Clients()
	}
	return nil
}

func num(s string) int {
	v, _ := strconv.Atoi(strings.TrimSpace(s))
	return v
}

func (d *doctor) checkSystem() {
	ntp := d.env["NTP"] == "yes"
	switch {
	case d.clockSkew > 90 && !ntp:
		d.findings = append(d.findings, Finding{
			ID:     "clock",
			Group:  "网络连通",
			Title:  "服务器时间不准",
			Status: "bad",
			Detail: fmt.Sprintf("服务器和你的电脑相差 %d 秒，而且服务器没有开启自动对时。", d.clockSkew),
			Advice: "时间差太大时，客户端会握手失败、整条线路连不上。",
			Fix:    "ntp",
		})
	case d.clockSkew > 90 && ntp:
		d.findings = append(d.findings, Finding{
			ID:     "clock",
			Group:  "网络连通",
			Title:  "你电脑的时间不准",
			Status: "bad",
			Detail: fmt.Sprintf("服务器已自动对时，但你的电脑和它相差 %d 秒。", d.clockSkew),
			Advice: "打开 Windows「设置 → 时间和语言 → 日期和时间」，点「立即同步」。手机同理，打开「自动设置时间」。",
		})
	case !ntp:
		d.findings = append(d.findings, Finding{
			ID:     "clock",
			Group:  "网络连通",
			Title:  "服务器没有开启自动对时",
			Status: "warn",
			Detail: "现在时间还准，但时间久了可能会漂移，导致连不上。",
			Fix:    "ntp",
		})
	default:
		d.findings = append(d.findings, Finding{
			ID:     "clock",
			Group:  "网络连通",
			Title:  "时间同步正常",
			Status: "ok",
			Detail: fmt.Sprintf("服务器和你的电脑相差 %d 秒。", d.clockSkew),
		})
	}

	cc := strings.TrimSpace(d.env["CC"])
	if cc == "" {
		cc = "未知"
	}
	if cc == "bbr" {
		d.findings = append(d.findings, Finding{
			ID:     "bbr",
			Group:  "服务器状态",
			Title:  "BBR 网络加速已开启",
			Status: "ok",
			Detail: "当前拥塞控制算法：bbr",
		})
	} else {
		d.findings = append(d.findings, Finding{
			ID:     "bbr",
			Group:  "服务器状态",
			Title:  "没有开启 BBR 网络加速",
			Status: "warn",
			Detail: "当前拥塞控制算法：" + cc,
			Advice: "BBR 能明显改善高延迟线路的速度，开启后无需重启。",
			Fix:    "bbr",
		})
	}

	disk := num(d.env["DISK"])
	switch {
	case disk >= 90:
		d.findings = append(d.findings, Finding{
			ID:     "disk",
			Group:  "服务器状态",
			Title:  "硬盘快满了",
			Status: "bad",
			Detail: fmt.Sprintf("系统盘已用 %d%%。硬盘满了面板和 Xray 都会出错。", disk),
			Fix:    "disk",
		})
	case disk >= 80:
		d.findings = append(d.findings, Finding{
			ID:     "disk",
			Group:  "服务器状态",
			Title:  "硬盘空间偏紧",
			Status: "warn",
			Detail: fmt.Sprintf("系统盘已用 %d%%。", disk),
			Fix:    "disk",
		})
	default:
		d.findings = append(d.findings, Finding{
			ID:     "disk",
			Group:  "服务器状态",
			Title:  "硬盘空间充足",
			Status: "ok",
			Detail: fmt.Sprintf("已用 %d%%。", disk),
		})
	}

	memT := num(d.env["MEMT"])
	memA := num(d.env["MEMA"])
	swap := num(d.env["SWAP"])
	switch {
	case memT > 0 && memA < 100 && swap == 0:
		d.findings = append(d.findings, Finding{
			ID:     "mem",
			Group:  "服务器状态",
			Title:  "可用内存太少",
			Status: "bad",
			Detail: fmt.Sprintf("总内存 %d MB，只剩 %d MB 可用，Xray 可能被系统杀掉导致断线。", memT, memA),
			Advice: "一键修复会加 1GB 虚拟内存（swap）。",
			Fix:    "swap",
		})
	case memT > 0 && memT < 1200 && swap == 0:
		d.findings = append(d.findings, Finding{
			ID:     "mem",
			Group:  "服务器状态",
			Title:  "小内存服务器没有虚拟内存",
			Status: "warn",
			Detail: fmt.Sprintf("总内存 %d MB，没有 swap。系统自动更新时可能内存不够。", memT),
			Fix:    "swap",
		})
	default:
		d.findings = append(d.findings, Finding{
			ID:     "mem",
			Group:  "服务器状态",
			Title:  "内存正常",
			Status: "ok",
			Detail: fmt.Sprintf("总内存 %d MB，可用 %d MB，虚拟内存 %d MB。", memT, memA, swap),
		})
	}

	if d.env["REBOOT"] == "yes" {
		d.findings = append(d.findings, Finding{
			ID:     "reboot",
			Group:  "服务器状态",
			Title:  "系统更新后需要重启",
			Status: "info",
			Detail: "自动安全更新装了新内核，重启后才生效。",
			Advice: "找个不用 VPN 的时间，在 VPS 商家后台点一次重启，VPN 会自动恢复。",
		})
	}
}

func (d *doctor) checkVPN() {
	if d.env["XUI"] != "active" {
		d.findings = append(d.findings, Finding{
			ID:     "xui",
			Group:  "VPN 服务",
			Title:  "3x-ui 面板服务没有运行",
			Status: "bad",
			Detail: "状态：" + d.env["XUI"] + "。面板停了，Xray 也会跟着停，所有线路都连不上。",
			Fix:    "xui",
		})
		return
	}
	if d.panel == nil {
		d.findings = append(d.findings, Finding{
			ID:     "panel",
			Group:  "VPN 服务",
			Title:  "面板接口连不上",
			Status: "bad",
			Advice: "重启面板通常能解决。如果一直不行，可能是 3x-ui 版本太旧，在服务器上运行 x-ui update。",
			Fix:    "xui",
		})
		return
	}
	d.findings = append(d.findings, Finding{
		ID:     "xui",
		Group:  "VPN 服务",
		Title:  "3x-ui 面板服务运行中",
		Status: "ok",
	})

	st, errMsg := d.panel.XrayState()
	if st == "running" {
		d.findings = append(d.findings, Finding{
			ID:     "xray",
			Group:  "VPN 服务",
			Title:  "Xray 内核运行中",
			Status: "ok",
		})
	} else {
		if st == "" {
			st = "未知"
		}
		detail := "状态：" + st
		if errMsg != "" {
			detail += "，错误：" + errMsg
		} else if num(d.env["XLOG"]) > 0 {
			detail += "。日志里有端口被占用或崩溃记录。"
		}
		d.findings = append(d.findings, Finding{
			ID:     "xray",
			Group:  "VPN 服务",
			Title:  "Xray 内核没有运行",
			Status: "bad",
			Detail: detail,
			Fix:    "restart",
		})
	}

	var missingIn, disabledIn, notListening []string
	hasReal := false
	hasHy := map[int]bool{}
	for _, in := range d.inbounds {
		if in.Protocol == "vless" && in.Port == 443 {
			hasReal = true
			if !in.Enable {
				disabledIn = append(disabledIn, "Reality(TCP 443)")
			} else if d.env["T443"] != "yes" {
				notListening = append(notListening, "Reality(TCP 443)")
			}
		}
		if in.Protocol == "hysteria" && (in.Port == 443 || in.Port == 8443) {
			hasHy[in.Port] = true
			name := fmt.Sprintf("Hysteria2(UDP %d)", in.Port)
			envKey := fmt.Sprintf("U%d", in.Port)
			if !in.Enable {
				disabledIn = append(disabledIn, name)
			} else if d.env[envKey] != "yes" {
				notListening = append(notListening, name)
			}
		}
	}
	if !hasReal {
		missingIn = append(missingIn, "Reality(TCP 443)")
	}
	if !hasHy[8443] {
		missingIn = append(missingIn, "Hysteria2(UDP 8443)")
	}
	if !hasHy[443] {
		missingIn = append(missingIn, "Hysteria2(UDP 443)")
	}

	if len(missingIn) > 0 {
		d.findings = append(d.findings, Finding{
			ID:     "inbounds",
			Group:  "VPN 服务",
			Title:  "缺少入口线路",
			Status: "bad",
			Detail: "没有找到：" + strings.Join(missingIn, "、") + "。",
			Advice: "Hysteria2 走 UDP，在 TCP 被墙时仍然能用，三条入口最好都有。修复后会自动把现有线路挂上去。",
			Fix:    "inbounds",
		})
	}
	if len(disabledIn) > 0 {
		d.findings = append(d.findings, Finding{
			ID:     "inbound_off",
			Group:  "VPN 服务",
			Title:  "有入口被关掉了",
			Status: "bad",
			Detail: "面板里这些入口的开关是关着的：" + strings.Join(disabledIn, "、") + "。",
			Fix:    "inbound_enable",
		})
	}
	if len(notListening) > 0 {
		d.findings = append(d.findings, Finding{
			ID:     "listen",
			Group:  "VPN 服务",
			Title:  "入口端口没有在监听",
			Status: "bad",
			Detail: strings.Join(notListening, "、") + " 在面板里是开的，但服务器上没有在监听。",
			Advice: "通常重启 Xray 就好。如果修复后还不行，可能端口被别的程序占用了。",
			Fix:    "restart",
		})
	}
	if len(missingIn) == 0 && len(disabledIn) == 0 && len(notListening) == 0 {
		d.findings = append(d.findings, Finding{
			ID:     "inbounds",
			Group:  "VPN 服务",
			Title:  "三条入口都在正常工作",
			Status: "ok",
			Detail: "Reality（TCP 443）、Hysteria2（UDP 443 和 8443）。",
		})
	}

	if d.env["HY2CERT"] != "yes" {
		d.findings = append(d.findings, Finding{
			ID:     "hy2cert",
			Group:  "VPN 服务",
			Title:  "Hysteria2 证书文件丢失",
			Status: "bad",
			Detail: "/root/cert/hy2 里的证书不见了，Hysteria2 线路无法启动。",
			Fix:    "hy2cert",
		})
	}

	if d.xray != nil {
		blockCN, broken := routingBroken(d.xray)
		modeDesc := "不屏蔽国内（回国模式）"
		if blockCN {
			modeDesc = "翻墙模式（服务器不访问国内网站）"
		}
		if broken {
			d.findings = append(d.findings, Finding{
				ID:     "routing",
				Group:  "VPN 服务",
				Title:  "路由规则不完整或顺序不对",
				Status: "bad",
				Detail: "当前：" + modeDesc + "。规则顺序乱了会让住宅出口失效（显示成 VPS 的 IP）；缺少谷歌例外会让 Google Play 下载一直转圈。",
				Advice: "修复会按标准顺序重新排好：住宅出口规则 → 谷歌例外 → 屏蔽国内。",
				Fix:    "routing",
			})
		} else {
			d.findings = append(d.findings, Finding{
				ID:     "routing",
				Group:  "VPN 服务",
				Title:  "路由规则正常",
				Status: "ok",
				Detail: "当前：" + modeDesc + "。",
			})
		}
	}
}

func (d *doctor) checkExits() {
	if d.panel == nil {
		return
	}
	if len(d.clients) == 0 {
		d.findings = append(d.findings, Finding{
			ID:     "noclient",
			Group:  "线路与住宅出口",
			Title:  "还没有任何线路",
			Status: "bad",
			Detail: "面板里没有客户端，没有人能连上。",
			Advice: "回到首页选「搭建新服务器」重新跑一次，会自动补上。",
		})
		return
	}

	var disabledClients, partialClients []string
	for _, c := range d.clients {
		label := strings.TrimSpace(strings.TrimSuffix(c.Comment, "[CN]"))
		if label == "" {
			label = c.Email
		}
		if !c.Enable {
			disabledClients = append(disabledClients, label)
		}
		if len(c.InboundIDs) < 3 {
			partialClients = append(partialClients, label)
		}
	}
	if len(disabledClients) > 0 {
		d.findings = append(d.findings, Finding{
			ID:     "client_off",
			Group:  "线路与住宅出口",
			Title:  "有线路被停用了",
			Status: "bad",
			Detail: "被停用：" + strings.Join(disabledClients, "、") + "。用这些配置文件的人会连不上。",
			Advice: "停用通常是因为在面板里设置了到期时间或流量上限。修复会重新启用；如果设置了限制，记得在面板里改掉，否则还会再被停用。",
			Fix:    "client_enable",
		})
	}
	if len(partialClients) > 0 {
		d.findings = append(d.findings, Finding{
			ID:     "attach",
			Group:  "线路与住宅出口",
			Title:  "有线路没挂到全部入口上",
			Status: "warn",
			Detail: strings.Join(partialClients, "、") + " 只能用部分入口，配置文件里会少几条备用线路。",
			Fix:    "attach",
		})
	}

	proxyCount := 0
	for _, c := range d.clients {
		if d.xray == nil {
			continue
		}
		outTag := OutboundForUser(d.xray, c.Email)
		if outTag == "" || outTag == "direct" {
			continue
		}
		proxyCount++
		label := strings.TrimSpace(strings.TrimSuffix(c.Comment, "[CN]"))
		if label == "" {
			label = c.Email
		}
		ob := findOutbound(d.xray, outTag)
		if ob == nil {
			d.findings = append(d.findings, Finding{
				ID:     "exit:" + c.Email,
				Group:  "线路与住宅出口",
				Title:  label + "：出口配置丢失",
				Status: "bad",
				Detail: "路由规则指向的出口「" + outTag + "」不存在，Xray 可能因此启动失败。",
				Advice: "修复会删掉这条坏掉的规则，这条线路暂时改为走 VPS 自身的 IP；之后可以在「管理」里重新添加住宅 IP。",
				Fix:    "dangling",
			})
			continue
		}
		rp := proxyOf(ob)
		if rp == nil {
			continue
		}
		if d.log != nil {
			d.log("检测住宅出口：" + label)
		}
		pr := ProbeExit(d.remote, rp)
		if pr.Reachable {
			if pr.Hosting {
				d.findings = append(d.findings, Finding{
					ID:     "exit:" + c.Email,
					Group:  "线路与住宅出口",
					Title:  label + "：能用，但像机房 IP",
					Status: "warn",
					Detail: pr.String(),
					Advice: "一些网站会把机房 IP 当成代理。如果买的是住宅 IP，可以找代理商换一个。",
				})
			} else {
				d.findings = append(d.findings, Finding{
					ID:     "exit:" + c.Email,
					Group:  "线路与住宅出口",
					Title:  label + "：住宅出口正常",
					Status: "ok",
					Detail: pr.String(),
				})
			}
		} else {
			d.findings = append(d.findings, Finding{
				ID:     "exit:" + c.Email,
				Group:  "线路与住宅出口",
				Title:  label + "：住宅出口连不上",
				Status: "bad",
				Detail: fmt.Sprintf("这条线路现在打不开任何网站。常见原因：住宅 IP 到期或流量用完；账号密码被代理商改了；代理商要求把 VPS 的 IP（%s）加进白名单。到代理商后台确认后，在「管理」里删掉这条再重新添加。", d.info.IP),
				Advice: "住宅代理由第三方代理商提供，软件无法自动恢复；请在代理商后台核实状态或更换代理后重新添加。",
			})
		}
	}
	if proxyCount == 0 {
		d.findings = append(d.findings, Finding{
			ID:     "exits",
			Group:  "线路与住宅出口",
			Title:  "所有线路都走 VPS 自身的 IP",
			Status: "info",
			Detail: "没有配置住宅出口。需要的话可以在「管理」里添加。",
		})
	}
}

func (d *doctor) checkSecurity() {
	if d.env["FW"] != "yes" {
		d.findings = append(d.findings, Finding{
			ID:     "firewall",
			Group:  "安全防护",
			Title:  "防火墙没有开启",
			Status: "bad",
			Detail: "所有端口都暴露在公网上，容易被扫描和攻击。",
			Advice: "修复会只放行 SSH、面板和 VPN 端口。开启前会先设置 3 分钟自动撤销，确认能重新登录后才保留，不会把你锁在外面。",
			Fix:    "firewall",
		})
	} else {
		fwt := d.env["FWT"]
		allowed := map[string]bool{}
		for _, p := range strings.FieldsFunc(fwt, func(r rune) bool { return r == ',' || r == ' ' }) {
			allowed[p] = true
		}
		var missPorts []string
		for _, need := range []string{d.info.SSHPort, "443"} {
			if need != "" && !allowed[need] {
				missPorts = append(missPorts, need)
			}
		}
		if d.panel != nil && d.panel.Port != "" && !allowed[d.panel.Port] {
			missPorts = append(missPorts, d.panel.Port)
		}
		if len(missPorts) > 0 {
			d.findings = append(d.findings, Finding{
				ID:     "firewall",
				Group:  "安全防护",
				Title:  "防火墙挡住了需要的端口",
				Status: "bad",
				Detail: "这些 TCP 端口没有放行：" + strings.Join(missPorts, "、") + "。可能是改过 SSH 或面板端口。",
				Fix:    "firewall",
			})
		} else {
			d.findings = append(d.findings, Finding{
				ID:     "firewall",
				Group:  "安全防护",
				Title:  "防火墙已开启",
				Status: "ok",
				Detail: "放行 TCP " + fwt + "，UDP 443、8443。",
			})
		}
	}

	f2b := d.env["F2B"] == "active"
	uu := d.env["UU"] == "yes"
	if !f2b || !uu {
		var miss []string
		if !f2b {
			miss = append(miss, "防暴力破解（fail2ban）")
		}
		if !uu {
			miss = append(miss, "自动安全更新")
		}
		d.findings = append(d.findings, Finding{
			ID:     "harden",
			Group:  "安全防护",
			Title:  "安全防护没开全",
			Status: "warn",
			Detail: "没有开启：" + strings.Join(miss, "、") + "。",
			Fix:    "harden",
		})
	} else {
		detail := "已开启防暴力破解和自动安全更新。"
		if banned := d.env["BANNED"]; banned != "" && banned != "0" {
			detail += "目前封禁了 " + banned + " 个尝试破解的 IP。"
		}
		d.findings = append(d.findings, Finding{
			ID:     "harden",
			Group:  "安全防护",
			Title:  "防暴力破解和自动更新正常",
			Status: "ok",
			Detail: detail,
		})
	}

	sshFail := num(d.env["SSHFAIL"])
	if d.env["PWAUTH"] == "yes" {
		d.findings = append(d.findings, Finding{
			ID:     "sshfail",
			Group:  "安全防护",
			Title:  fmt.Sprintf("过去 24 小时有 %d 次 SSH 破解尝试", sshFail),
			Status: "info",
			Detail: "这些都是失败的尝试，不代表被入侵。",
			Advice: "你的服务器允许密码登录。只要 root 密码够长够乱就没事；更安全的做法是改用密钥登录（在商家后台或请懂的朋友帮忙设置）。",
		})
	}

	if d.env["PCERT"] == "yes" {
		sec, _ := strconv.ParseInt(d.env["PCERTSEC"], 10, 64)
		days := float64(sec) / 86400.0
		switch {
		case sec <= 0:
			d.findings = append(d.findings, Finding{
				ID:     "cert",
				Group:  "安全防护",
				Title:  "面板证书已过期",
				Status: "bad",
				Detail: "浏览器打开面板会提示不安全或打不开。VPN 本身不受影响。",
				Fix:    "cert",
			})
		case d.env["ACME"] == "yes" && d.env["FW"] == "yes" && d.env["HOOK"] != "yes":
			d.findings = append(d.findings, Finding{
				ID:     "cert",
				Group:  "安全防护",
				Title:  "面板证书到期后无法自动续期",
				Status: "warn",
				Detail: fmt.Sprintf("证书还剩 %.1f 天。续期需要 80 端口，但防火墙挡住了它，到期后面板会打不开。", days),
				Advice: "修复会设置成续期时临时打开 80 端口，续完马上关上。",
				Fix:    "cert",
			})
		case days <= 3:
			d.findings = append(d.findings, Finding{
				ID:     "cert",
				Group:  "安全防护",
				Title:  "面板证书快到期了",
				Status: "warn",
				Detail: fmt.Sprintf("还剩 %.0f 小时。", float64(sec)/3600.0),
				Fix:    "cert",
			})
		default:
			d.findings = append(d.findings, Finding{
				ID:     "cert",
				Group:  "安全防护",
				Title:  "面板证书正常",
				Status: "ok",
				Detail: fmt.Sprintf("还剩 %.1f 天，会自动续期。", days),
			})
		}
	}
}

const keyShareOption = "support-x25519mlkem768"

func yamlField(mapping *yaml.Node, key string) *yaml.Node {
	if mapping != nil && mapping.Kind == yaml.MappingNode {
		for index := 0; index < len(mapping.Content); index += 2 {
			if mapping.Content[index].Value == key {
				return mapping.Content[index+1]
			}
		}
	}
	return nil
}

func yamlValue(mapping *yaml.Node, key string) string {
	if field := yamlField(mapping, key); field != nil {
		return field.Value
	}
	return ""
}

func cloneYAMLNode(node *yaml.Node) *yaml.Node {
	if node == nil {
		return nil
	}
	copied := *node
	if len(node.Content) > 0 {
		copied.Content = make([]*yaml.Node, len(node.Content))
		for index, child := range node.Content {
			copied.Content[index] = cloneYAMLNode(child)
		}
	}
	return &copied
}

func setYAMLField(mapping *yaml.Node, key string, want *yaml.Node) bool {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return false
	}
	current := yamlField(mapping, key)
	if current == nil {
		if want == nil {
			return false
		}
		mapping.Content = append(mapping.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, cloneYAMLNode(want))
	} else if want == nil {
		for index := 1; index < len(mapping.Content); index += 2 {
			if mapping.Content[index] == current {
				mapping.Content = append(mapping.Content[:index-1], mapping.Content[index+1:]...)
				break
			}
		}
	} else {
		if current.Kind == want.Kind && current.Tag == want.Tag && current.Value == want.Value && current.Kind == yaml.ScalarNode {
			return false
		}
		copied := cloneYAMLNode(want)
		current.Kind, current.Tag, current.Value, current.Style, current.Content = copied.Kind, copied.Tag, copied.Value, copied.Style, copied.Content
	}
	return true
}

func editProxyYAML(text string, edit func(*yaml.Node) bool) string {
	var document yaml.Node
	decoder := yaml.NewDecoder(strings.NewReader(text))
	if decoder.Decode(&document) != nil || len(document.Content) != 1 || decoder.Decode(&yaml.Node{}) != io.EOF {
		return text
	}
	proxies := yamlField(document.Content[0], "proxies")
	if proxies == nil || proxies.Kind != yaml.SequenceNode {
		return text
	}
	changed := false
	for _, proxy := range proxies.Content {
		if edit(proxy) {
			changed = true
		}
	}
	if !changed {
		return text
	}
	var output strings.Builder
	encoder := yaml.NewEncoder(&output)
	encoder.SetIndent(2)
	if encoder.Encode(&document) != nil || encoder.Close() != nil {
		return text
	}
	if strings.Contains(text, "\r\n") {
		return strings.ReplaceAll(output.String(), "\n", "\r\n")
	}
	return output.String()
}

func editRealityLinks(text string, edit func(*url.URL, url.Values) bool) string {
	newline := "\n"
	if strings.Contains(text, "\r\n") {
		newline = "\r\n"
	}
	lines := strings.Split(text, newline)
	for index, line := range lines {
		if !strings.HasPrefix(line, "vless://") {
			continue
		}
		link, err := url.Parse(line)
		if err != nil {
			continue
		}
		query := link.Query()
		if query.Get("security") == "reality" && edit(link, query) {
			link.RawQuery = query.Encode()
			lines[index] = link.String()
		}
	}
	return strings.Join(lines, newline)
}

func compatibleReality(name, text string) string {
	if strings.HasSuffix(name, ".txt") {
		return editRealityLinks(text, func(_ *url.URL, query url.Values) bool {
			if query.Get(keyShareOption) == "1" || query.Get(keyShareOption) == "true" {
				return false
			}
			query.Set(keyShareOption, "1")
			return true
		})
	}
	return editProxyYAML(text, func(proxy *yaml.Node) bool {
		return setYAMLField(yamlField(proxy, "reality-opts"), keyShareOption, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"})
	})
}

func sameClashConfig(current, expected string) bool {
	if configBody(current) == configBody(expected) {
		return true
	}
	var actual, want map[string]any
	return yaml.Unmarshal([]byte(current), &actual) == nil && yaml.Unmarshal([]byte(expected), &want) == nil && reflect.DeepEqual(actual, want)
}

type configEdit struct {
	Name   string
	Before string
	After  string `json:"-"`
	Digest [32]byte
}

func localConfigEdits(dir string, transform func(string, string) string) ([]configEdit, error) {
	if dir == "" {
		return nil, errors.New("未指定输出目录")
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, errors.New("无法读取输出目录")
	}
	var changes []configEdit
	for _, file := range files {
		name := file.Name()
		if !file.Type().IsRegular() || (!strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, "_分享链接.txt")) {
			continue
		}
		data, err := readOutputFile(dir, name)
		if err != nil {
			return nil, err
		}
		before := string(data)
		if after := transform(name, before); after != before {
			changes = append(changes, configEdit{name, before, after, sha256.Sum256([]byte(after))})
		}
	}
	return changes, nil
}

func configBackup(dir, key string) string {
	return filepath.Join(dir, fmt.Sprintf(".ydm-%x.bak", sha256.Sum256([]byte(key))))
}

func readConfigBackup(dir, key string) ([]configEdit, error) {
	backup := configBackup(dir, key)
	info, err := os.Lstat(backup)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if dir == "" || err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("无法访问回滚备份")
	}
	data, err := os.ReadFile(backup)
	var changes []configEdit
	if err != nil || json.Unmarshal(data, &changes) != nil || len(changes) == 0 {
		return nil, errors.New("无法读取回滚备份")
	}
	for _, change := range changes {
		if filepath.Base(change.Name) != change.Name || (!strings.HasSuffix(change.Name, ".yaml") && !strings.HasSuffix(change.Name, "_分享链接.txt")) {
			return nil, errors.New("备份文件名无效")
		}
	}
	return changes, nil
}

func applyConfigEdits(dir, key string, changes []configEdit) error {
	if len(changes) == 0 {
		return nil
	}
	saved, err := readConfigBackup(dir, key)
	if err != nil {
		return err
	}
	index := make(map[string]int, len(saved))
	for position, change := range saved {
		index[change.Name] = position
	}
	for _, change := range changes {
		if position, exists := index[change.Name]; exists {
			if change.Before != saved[position].Before && sha256.Sum256([]byte(change.Before)) != saved[position].Digest {
				return errors.New("上次修复后配置又被修改，请先处理已有备份")
			}
			saved[position].Digest = change.Digest
		} else {
			saved = append(saved, change)
		}
	}
	data, err := json.Marshal(saved)
	if err != nil {
		return err
	}
	if err := writePrivateFile(configBackup(dir, key), data); err != nil {
		return errors.New("无法备份配置，未执行修复")
	}
	for _, change := range changes {
		current, err := readOutputFile(dir, change.Name)
		if err != nil || string(current) != change.Before || writePrivateFile(filepath.Join(dir, change.Name), []byte(change.After)) != nil {
			return errors.New("配置已变更或写入失败，已保留修复前备份，请检查后回滚")
		}
	}
	return nil
}

func undoConfigEdits(dir, key string) error {
	changes, err := readConfigBackup(dir, key)
	if err != nil {
		return err
	}
	if len(changes) == 0 {
		return errors.New("没有可用的回滚备份")
	}
	for _, change := range changes {
		current, err := readOutputFile(dir, change.Name)
		if err != nil || (string(current) != change.Before && sha256.Sum256(current) != change.Digest) {
			return errors.New("修复后配置又被修改或移除，已停止回滚以免覆盖新配置")
		}
	}
	for _, change := range changes {
		if err := writePrivateFile(filepath.Join(dir, change.Name), []byte(change.Before)); err != nil {
			return errors.New("恢复文件失败，请检查目录写入权限后重试")
		}
	}
	return os.Remove(configBackup(dir, key))
}

func realityCompatibility(dir string) Finding {
	finding := Finding{ID: "reality_compat", Group: "配置文件", Title: "Clash / mihomo 的 Reality 兼容性", Status: "ok", Detail: "未发现缺少混合密钥交换参数的旧配置。"}
	changes, err := localConfigEdits(dir, compatibleReality)
	if err != nil {
		finding.Status, finding.Detail, finding.Advice = "warn", err.Error(), "无法读取输出目录中的配置文件，暂不能自动修复，请检查目录是否存在及读取权限。"
	} else if len(changes) > 0 {
		finding.Status = "warn"
		finding.Detail = fmt.Sprintf("%d 个配置或分享链接缺少混合密钥交换参数，Clash/mihomo 客户端可能连不上新版 Reality，Hy2 不受影响。", len(changes))
		finding.Fix = "reality_compat"
		finding.Advice = "先备份，再更新本机配置及分享链接；不重启 Xray。修复后请将新配置重新导入 Clash，并更新已分享的链接。"
	}
	if saved, err := readConfigBackup(dir, "reality_compat"); err != nil {
		finding.Status, finding.Fix, finding.Advice = "warn", "", err.Error()+"，请先检查原备份，避免覆盖。"
	} else if len(saved) != 0 {
		if finding.Fix == "" {
			finding.Advice = "已备份旧配置，可回滚。请把更新后的配置重新导入 Clash。"
		}
		finding.Rollback = "reality_compat_rollback"
	}
	return finding
}

func configBody(text string) string {
	if strings.HasPrefix(text, "# 生成时间：") {
		_, text, _ = strings.Cut(text, "\n")
	}
	return text
}

func (d *doctor) checkLocal() {
	if d.outDir != "" {
		d.findings = append(d.findings, realityCompatibility(d.outDir))
	}
	if d.env["T443"] == "yes" {
		addr := d.info.IP + ":443"
		if strings.Contains(d.info.IP, ":") {
			addr = "[" + d.info.IP + "]:443"
		}
		conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err == nil {
			_ = conn.Close()
			d.findings = append(d.findings, Finding{
				ID:     "tcp443",
				Group:  "网络连通",
				Title:  "从你的电脑能连上 Reality（TCP 443）",
				Status: "ok",
				Detail: "如果你开着 TUN 模式，这个结果是通过代理测的，仅供参考。",
			})
		} else {
			d.findings = append(d.findings, Finding{
				ID:     "tcp443",
				Group:  "网络连通",
				Title:  "从你的电脑连不上 Reality（TCP 443）",
				Status: "bad",
				Detail: "服务器上 443 端口正常，但你这边连不过去。如果你在国内，多半是这台 VPS 的 IP 被墙了（TCP 被封）。",
				Advice: fmt.Sprintf("在 Clash 里选「Hysteria2」开头的线路，它走 UDP，通常不受影响。可以到 https://www.itdog.cn/tcping/%s:443 看看全国各地能不能连通。如果 UDP 也不行，只能在 VPS 商家后台更换 IP。", d.info.IP),
			})
		}
	}

	if d.panel != nil && len(d.clients) > 0 && d.outDir != "" {
		cfgs := renderConfigs(d.clients, d.inbounds, d.info.IP, d.outDir)
		var outdated []string
		for _, cf := range cfgs {
			if cf.err != nil {
				continue
			}
			b, err := os.ReadFile(cf.basePath + ".yaml")
			if err != nil || (!sameClashConfig(string(b), cf.clashYAML) && compatibleReality(".yaml", string(b)) == string(b)) {
				outdated = append(outdated, filepath.Base(cf.basePath+".yaml"))
			}
		}
		if len(outdated) > 0 {
			d.findings = append(d.findings, Finding{
				ID:     "configs",
				Group:  "配置文件",
				Title:  "电脑上的配置文件缺失或过期",
				Status: "warn",
				Detail: "需要更新：" + strings.Join(outdated, "、") + "。",
				Advice: "旧配置文件可能有 DNS 泄露、少了新线路或规则写错。修复后重新导入 Clash Verge，发给朋友的也要换成新的。",
				Fix:    "configs",
			})
		} else {
			d.findings = append(d.findings, Finding{
				ID:     "configs",
				Group:  "配置文件",
				Title:  "配置文件是最新的",
				Status: "ok",
				Detail: "位置：" + d.outDir,
			})
		}
	}
}

var relayLocalTCP = func(host string, port int) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 5*time.Second)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func relayFinding(entry Relay, key, title, status, detail string) Finding {
	return Finding{ID: "relay_" + key + ":" + entry.ID, Group: "中转线路", Title: entry.Name + " · " + title, Status: status, Detail: detail}
}

func relayRulesPresent(entry Relay, output string) bool {
	return relayPortsPresent(entry, output, entry.Ports.entries())
}

func relayPortsPresent(entry Relay, output string, ports []RelayPort) bool {
	lines := strings.Split(output, "\n")
	for _, port := range ports {
		target := port.destination(entry.Ports)
		dnat := fmt.Sprintf("%s dport %d dnat to %s:%d", port.Proto, port.Port, entry.LandingIP, target)
		match := fmt.Sprintf("ip daddr %s %s dport %d ", entry.LandingIP, port.Proto, target)
		var translated, masked, allowed bool
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if strings.HasSuffix(line, dnat) {
				translated = true
			}
			if strings.Contains(line, match) && strings.Contains(line, "ct status dnat") && strings.Contains(line, fmt.Sprintf("ct original proto-dst %d ", port.Port)) {
				masked = masked || strings.HasSuffix(line, " masquerade")
				allowed = allowed || strings.HasSuffix(line, " accept")
			}
		}
		if !translated || !masked || !allowed {
			return false
		}
	}
	return true
}

// relayIPTPresent 检查 FORWARD 默认拒绝（如 Docker）时，这条线路的 iptables 放行规则是否齐全。
func relayIPTPresent(entry Relay, output string) bool {
	return relayIPTPortsPresent(entry, output, entry.Ports.entries())
}

func relayIPTPortsPresent(entry Relay, output string, ports []RelayPort) bool {
	has := func(tokens ...string) bool {
		for _, line := range strings.Split(output, "\n") {
			line = strings.TrimSpace(line) + " "
			found := strings.Contains(line, " --comment "+relayIPTTag+" ") && strings.Contains(line, " -j ACCEPT ")
			for _, token := range tokens {
				found = found && strings.Contains(line, " "+token+" ")
			}
			if found {
				return true
			}
		}
		return false
	}
	for _, port := range ports {
		target := port.destination(entry.Ports)
		landing := entry.LandingIP + "/32"
		if !has("-d "+landing, "-p "+port.Proto, fmt.Sprintf("--dport %d", target), fmt.Sprintf("--ctorigdstport %d", port.Port)) ||
			!has("-s "+landing, "-p "+port.Proto, fmt.Sprintf("--sport %d", target), "RELATED,ESTABLISHED") {
			return false
		}
	}
	return true
}

func relayTCPProbe(entry Relay) string {
	return fmt.Sprintf(`export LC_ALL=C
port=%d
dest=%s
if listeners=$(ss -H -lnt "sport = :$port" 2>/dev/null); then
  if test -n "$listeners"; then echo BUSY=yes; else echo BUSY=no; fi
fi
backup=%s
if test -f "$backup/live" && test -f "$backup/boot"; then echo TCPBACKUP=yes; fi
if ufw status 2>/dev/null | grep -q '^Status: active'; then
  if ! ufw show added | grep -F 'ufw route allow ' | grep -F "to $dest port 443" | grep -q 'proto tcp'; then echo UFW=missing; fi
fi
if systemctl is-active --quiet firewalld; then
  rule="rule family=ipv4 priority=-15041 forward-port port=$port protocol=tcp to-port=443 to-addr=$dest"
  if ! firewall-cmd --query-rich-rule="$rule" >/dev/null 2>&1; then echo FIREWALLD=missing; fi
fi
nft -nn list table inet vpsfw 2>/dev/null | awk -v dest="$dest" '
  $1=="chain" {forward=0; blocked=0; allow=0}
  /hook forward / {forward=1}
  forward && /policy drop|[[:space:]](drop|reject)$/ {blocked=1}
  forward && /tcp dport 443 .*accept/ && index($0,"ip daddr " dest " ") {allow=1}
  forward && $1=="}" && blocked && !allow {print "VPSFW=blocked"}
' || true
`, entry.Ports.TCP443, entry.LandingIP, relayTCPBackup(entry))
}

func relayTCPFindings(entry Relay, env map[string]string, out string) []Finding {
	busy := relayFinding(entry, "tcp_port", "TCP 入口端口", "ok", fmt.Sprintf("端口 %d 没有本机监听冲突", entry.Ports.TCP443))
	if env["BUSY"] == "yes" {
		busy.Status, busy.Detail, busy.Advice = "warn", "中转机有进程监听该 TCP 入口，DNAT 可能截走其流量。", fmt.Sprintf("为避免误停中转机上的未知服务，不能自动处理。请在中转机执行 ss -lntp 'sport = :%d' 确认进程；在中转设置中改用空闲的 TCP 入口并在云安全组放行新端口。", entry.Ports.TCP443)
	} else if env["BUSY"] != "no" {
		busy.Status, busy.Detail, busy.Advice = "info", "无法读取 ss 监听状态", fmt.Sprintf("未确认端口监听情况，不能自动处理。请在中转机执行 ss -lntp 'sport = :%d' 检查监听；确认 iproute2 可用后重新体检。", entry.Ports.TCP443)
	}
	firewall := relayFinding(entry, "tcp_firewall", "TCP 转发防火墙", "ok", "未发现已知的 FORWARD 放行缺口；DNAT 后不走 INPUT。")
	var missing []string
	if env["IPT"] == "need" && !relayIPTPortsPresent(entry, out, entry.Ports.entries()[:1]) {
		missing = append(missing, "iptables / Docker")
	}
	for _, name := range []string{"UFW", "FIREWALLD", "VPSFW"} {
		if env[name] != "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		firewall.Status, firewall.Detail, firewall.Advice = "warn", strings.Join(missing, "、")+" 未找到匹配的转发放行规则，可能存在其他策略。", fmt.Sprintf("为避免改动中转机上的其他防火墙规则，不能自动修改外部防火墙。请在中转机按所用防火墙检查 ufw show added、firewall-cmd --list-all、nft list table inet vpsfw 或 iptables -S FORWARD。按需在对应 FORWARD 策略放行 DNAT 到 %s 的 TCP 443 和已建立连接回程；只改 INPUT 无效。", entry.LandingIP)
	}
	rules := relayFinding(entry, "tcp_dnat", "TCP 端口映射", "ok", fmt.Sprintf("TCP %d → 落地 TCP 443，转发及地址转换规则齐全", entry.Ports.TCP443))
	if !relayPortsPresent(entry, out, entry.Ports.entries()[:1]) {
		rules.Status, rules.Detail = "bad", "TCP DNAT 目标或端口不符，或缺少对应的 masquerade / forward 规则。"
	}
	mss := relayFinding(entry, "tcp_mss", "TCP MSS 钳制", "ok", "已按路径 MTU 限制双向握手 MSS。")
	outbound, inbound := false, false
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, fmt.Sprintf("ct original proto-dst %d ", entry.Ports.TCP443)) && strings.Contains(line, "tcp option maxseg size set rt mtu") {
			outbound = outbound || strings.Contains(line, "ip daddr "+entry.LandingIP+" tcp dport 443 ")
			inbound = inbound || strings.Contains(line, "ip saddr "+entry.LandingIP+" tcp sport 443 ")
		}
	}
	if !outbound || !inbound {
		mss.Status, mss.Detail = "warn", "缺少双向 TCP MSS 钳制；路径 MTU 较小时可能卡顿，不是 Reality 认证错误的原因。"
	}
	for _, finding := range []*Finding{&rules, &mss} {
		if finding.Status != "ok" && env["BOOT"] == "yes" && env["BUSY"] == "no" {
			finding.Fix = "relay_tcp_rules:" + entry.ID
			finding.Advice = "只备份并重写 ydm_relay 中本入口 TCP 规则，不重启服务，不修改 UDP。"
		} else if finding.Status != "ok" {
			if env["BOOT"] != "yes" {
				finding.Advice = "缺少开机加载配置，无法安全定向修复。请先检查 ydm-relay.service 和 /etc/ydm-relay.nft。"
			} else {
				finding.Advice = "未确认 TCP 入口空闲，已禁用自动修复。" + busy.Advice
			}
		}
		if env["TCPBACKUP"] == "yes" {
			finding.Rollback = "relay_tcp_rollback:" + entry.ID
		}
	}
	return []Finding{busy, firewall, rules, mss}
}

func checkRelay(entry Relay, conn panelRunner) []Finding {
	if entry.validate() != nil {
		invalid := relayFinding(entry, "tcp_port", "TCP 入口端口", "bad", "中转记录无效")
		invalid.Advice = "中转记录中的地址或端口无效，不能自动修复，请删除该中转记录后重新添加。"
		return []Finding{invalid}
	}
	script := fmt.Sprintf(`nft -nn list table ip ydm_relay 2>/dev/null || true
echo "FORWARD=$(sysctl -n net.ipv4.ip_forward)"
if systemctl is-enabled --quiet ydm-relay.service && test -s /etc/ydm-relay.nft; then echo BOOT=yes; fi
if command -v iptables >/dev/null 2>&1 && { iptables -w -S DOCKER-USER >/dev/null 2>&1 || iptables -w -S FORWARD 2>/dev/null | grep -qx -e '-P FORWARD DROP'; }; then
  echo IPT=need
  iptables -w -S 2>/dev/null | grep -F -e "--comment %[2]s " || true
fi
if timeout 5 bash -c 'exec 3<>/dev/tcp/%[1]s/443' 2>/dev/null; then echo TCP=yes; else echo TCP=no; fi
for port in 443 8443; do
  if timeout 2 bash -c 'printf "\0" > /dev/udp/%[1]s/'"$port" 2>/dev/null; then echo "UDP$port=sent"; fi
done
true`, entry.LandingIP, relayIPTTag) + "\n" + relayTCPProbe(entry)
	out, err := conn.RunStdin("", script)
	var findings []Finding
	if err != nil {
		sshFinding := relayFinding(entry, "ssh", "远程检查", "warn", "无法读取中转机状态，请检查 SSH 连接和权限")
		sshFinding.Advice = "无法通过 SSH 读取中转机状态，不能自动修复；请确认中转机在线、凭据有效且具备 root 或免密 sudo 权限。"
		findings = append(findings, sshFinding)
	} else {
		env := parseEnvFile(out)
		rulesOK := env["BOOT"] == "yes" && relayPortsPresent(entry, out, entry.Ports.entries()[1:])
		rules := relayFinding(entry, "rules", "UDP 和开机加载", "ok", "两条 UDP 入口规则和开机加载均已配置")
		if !rulesOK {
			rules.Status, rules.Detail, rules.Fix = "bad", "转发规则或开机加载缺失", "relay_rules:"+entry.ID
		} else if env["IPT"] == "need" && !relayIPTPortsPresent(entry, out, entry.Ports.entries()[1:]) {
			rules.Status, rules.Detail, rules.Fix = "bad", "中转机 iptables 的 FORWARD 默认拒绝转发（常见于装了 Docker），中转放行规则缺失", "relay_rules:"+entry.ID
		}
		forward := relayFinding(entry, "forward", "IPv4 转发", "ok", "已开启")
		if env["FORWARD"] != "1" {
			forward.Status, forward.Detail, forward.Fix = "bad", "未开启 IPv4 转发", "relay_rules:"+entry.ID
		}
		tcp := relayFinding(entry, "tcp_landing", "中转到落地 TCP 443", "ok", "连接成功")
		if env["TCP"] != "yes" {
			tcp.Status, tcp.Detail = "bad", "连接失败，请检查落地机监听端口和安全组"
			tcp.Advice = fmt.Sprintf("通常由落地机未监听或云安全组阻断导致，无法在中转机侧自动修复。请在落地机执行 ss -lntp 'sport = :443' 检查监听，在落地机防火墙和云控制台安全组入站规则中允许中转机源地址访问 TCP 443；在中转机用 nc -vz -w 5 %s 443 复测。", entry.LandingIP)
		}
		udp := relayFinding(entry, "udp", "中转到落地 UDP 443 / 8443", "info", "探测包已发送，无法据此确认 UDP 可达，请用客户端实测")
		if env["UDP443"] != "sent" || env["UDP8443"] != "sent" {
			udp.Detail = "未完成 UDP 探测，请用客户端实测"
		}
		findings = append(findings, rules, forward, tcp, udp)
		findings = append(findings, relayTCPFindings(entry, env, out)...)
	}
	local := relayFinding(entry, "tcp_local", fmt.Sprintf("本机到中转 TCP %d", entry.Ports.TCP443), "ok", "连接成功")
	if !relayLocalTCP(entry.RelayIP, entry.Ports.TCP443) {
		local.Status, local.Detail = "warn", "连接失败，请检查中转机安全组是否已放行入口端口"
		local.Advice = fmt.Sprintf("可能由中转机云安全组未放行或本地网络阻断导致，软件无法自动修改云安全组。请在中转机云控制台放行 TCP %d 后重试。", entry.Ports.TCP443)
	}
	return append(findings, local)
}

type relayRealityTarget struct {
	proxy *yaml.Node
	link  *url.URL
}

func (target relayRealityTarget) repairProxy(proxy *yaml.Node) bool {
	changed := false
	for _, key := range []string{"port", "uuid", "network", "tls", "flow", "servername", "client-fingerprint"} {
		if setYAMLField(proxy, key, yamlField(target.proxy, key)) {
			changed = true
		}
	}
	options, wanted := yamlField(proxy, "reality-opts"), yamlField(target.proxy, "reality-opts")
	if options == nil || options.Kind != yaml.MappingNode {
		if setYAMLField(proxy, "reality-opts", wanted) {
			changed = true
		}
		return changed
	}
	for _, key := range []string{"public-key", "short-id"} {
		if setYAMLField(options, key, yamlField(wanted, key)) {
			changed = true
		}
	}
	if changed {
		setYAMLField(options, keyShareOption, yamlField(wanted, keyShareOption))
	}
	return changed
}

func (target relayRealityTarget) repairLink(link *url.URL, query url.Values) bool {
	changed := link.Host != target.link.Host || link.User.String() != target.link.User.String()
	link.Host, link.User = target.link.Host, target.link.User
	wanted := target.link.Query()
	for _, key := range []string{"encryption", "type", "sni", "fp", "pbk", "sid", "flow"} {
		if !reflect.DeepEqual(query[key], wanted[key]) {
			changed = true
			if wanted.Has(key) {
				query.Set(key, wanted.Get(key))
			} else {
				query.Del(key)
			}
		}
	}
	if changed {
		query.Set(keyShareOption, "1")
	}
	return changed
}

func relayYAMLEdits(entry Relay, local *doctor) ([]configEdit, error) {
	if local == nil || len(local.clients) == 0 || len(local.inbounds) == 0 {
		return nil, errors.New("未读取到落地机入站或客户端")
	}
	relays, err := loadRelays()
	if err != nil {
		return nil, err
	}
	sharedHost := false
	for _, other := range landingRelays(relays, entry.LandingIP, "") {
		if other.ID != entry.ID && other.RelayIP == entry.RelayIP {
			sharedHost = true
		}
	}
	byFile := map[string]relayRealityTarget{}
	byUUID := map[string]relayRealityTarget{}
	for _, client := range local.clients {
		if !client.Enable || client.VlessUUID() == "" {
			continue
		}
		label := strings.TrimSpace(strings.TrimSuffix(client.Comment, "[CN]"))
		if label == "" {
			label = client.Email
		}
		base := sanitize(stripFlag(withFlag(label))) + "_" + sanitize(client.Email)
		for _, line := range buildEndpointLines(client, local.inbounds, entry.RelayIP, label, &entry.Ports) {
			if !strings.HasPrefix(line.URI, "vless://") {
				continue
			}
			var document yaml.Node
			link, err := url.Parse(line.URI)
			if err != nil || yaml.Unmarshal([]byte(line.Clash), &document) != nil || len(document.Content) != 1 || len(document.Content[0].Content) != 1 {
				return nil, errors.New("无法生成用于核对的 Reality 参数")
			}
			target := relayRealityTarget{document.Content[0].Content[0], link}
			byFile[base+".yaml"], byFile[base+"_分享链接.txt"] = target, target
			byUUID[client.VlessUUID()] = target
		}
	}
	if len(byUUID) == 0 {
		return nil, errors.New("未找到启用的 Reality 对应线路")
	}
	matched := false
	lookup := func(name, server, port, uuid string) (relayRealityTarget, bool) {
		if server != entry.RelayIP || (sharedHost && port != strconv.Itoa(entry.Ports.TCP443)) {
			return relayRealityTarget{}, false
		}
		target, ok := byFile[name]
		if !ok {
			target, ok = byUUID[uuid]
		}
		matched = matched || ok
		return target, ok
	}
	changes, err := localConfigEdits(local.outDir, func(name, text string) string {
		if strings.HasSuffix(name, ".txt") {
			return editRealityLinks(text, func(link *url.URL, query url.Values) bool {
				target, ok := lookup(name, link.Hostname(), link.Port(), link.User.Username())
				return ok && target.repairLink(link, query)
			})
		}
		return editProxyYAML(text, func(proxy *yaml.Node) bool {
			if yamlValue(proxy, "type") != "vless" {
				return false
			}
			target, ok := lookup(name, yamlValue(proxy, "server"), yamlValue(proxy, "port"), yamlValue(proxy, "uuid"))
			return ok && target.repairProxy(proxy)
		})
	})
	if err == nil && !matched {
		return nil, errors.New("没有可与落地机核对的已导出中转节点，请先导出配置")
	}
	return changes, err
}

func relayYAMLFinding(entry Relay, local *doctor) Finding {
	finding := relayFinding(entry, "tcp_yaml", "Reality 参数", "ok", "已匹配的中转 Reality 节点与落地机一致。")
	changes, err := relayYAMLEdits(entry, local)
	if err != nil {
		finding.Status, finding.Detail = "info", err.Error()
		finding.Advice = "缺少可供核对的落地机配置或本地导出文件，暂不能自动修复，请先连接落地机并重新导出配置。"
	} else if len(changes) > 0 {
		finding.Status, finding.Detail = "warn", "本机中转节点与面板生成的 Reality 参数不一致。"
		finding.Fix = "relay_tcp_yaml:" + entry.ID
		finding.Advice = "备份并更新对应的中转节点和分享链接；不重启 Xray。请重新导入 Clash，并更新已分享的链接。"
	}
	if local != nil {
		if saved, err := readConfigBackup(local.outDir, "relay_tcp_yaml:"+entry.ID); err != nil {
			finding.Status, finding.Fix, finding.Advice = "warn", "", err.Error()+"，请先检查原备份，避免覆盖。"
		} else if len(saved) != 0 {
			finding.Rollback = "relay_tcp_yaml_rollback:" + entry.ID
		}
	}
	return finding
}

func diagnoseRelays(landing, id string, log func(string), local *doctor) ([]Finding, error) {
	records, err := loadRelays()
	if err != nil {
		return nil, err
	}
	selected := landingRelays(records, landing, id)
	if id != "" && len(selected) != 1 {
		return nil, fmt.Errorf("当前落地机没有这条中转线路")
	}
	findings := []Finding{}
	for _, entry := range selected {
		if log != nil {
			log("检查中转线路：" + entry.Name)
		}
		conn, err := entry.connectSaved()
		if err != nil {
			status, detail := "warn", err.Error()
			if errors.Is(err, errRelayMissingLogin) {
				status, detail = "info", "记住中转机的登录后才能检查"
			}
			loginFinding := relayFinding(entry, "login", "中转机登录", status, detail)
			loginFinding.Advice = "未连接到中转机，不能自动检查和修复中转规则；请在中转设置中重新输入凭据并勾选记住登录。"
			findings = append(findings, loginFinding)
			continue
		}
		func() {
			defer conn.Close()
			findings = append(findings, checkRelay(entry, conn)...)
		}()
		findings = append(findings, relayYAMLFinding(entry, local))
	}
	return findings, nil
}

func fixRelayTCP(remote *Remote, landing, dir, kind, id string) error {
	records, err := loadRelays()
	if err != nil {
		return err
	}
	selected := landingRelays(records, landing, id)
	if id == "" || len(selected) != 1 {
		return errors.New("当前落地机没有这条中转线路")
	}
	entry := selected[0]
	switch kind {
	case "relay_tcp_yaml_rollback":
		return undoConfigEdits(dir, "relay_tcp_yaml:"+id)
	case "relay_tcp_yaml":
		panel, err := LoadPanel(remote, landing)
		if err != nil {
			return err
		}
		local := &doctor{outDir: dir}
		if local.clients, err = panel.Clients(); err != nil {
			return err
		}
		if local.inbounds, err = panel.Inbounds(); err != nil {
			return err
		}
		changes, err := relayYAMLEdits(entry, local)
		if err != nil {
			return err
		}
		return applyConfigEdits(dir, kind+":"+id, changes)
	case "relay_tcp_rules", "relay_tcp_rollback":
		conn, err := entry.connectSaved()
		if err != nil {
			return err
		}
		defer conn.Close()
		if _, err := conn.RunStdin("", relayTCPRepairScript(entry, kind == "relay_tcp_rollback")); err != nil {
			return errors.New("TCP 规则操作失败，请检查端口占用、备份、权限及 nftables 状态")
		}
		return nil
	default:
		return errors.New("未知的中转 TCP 修复项")
	}
}

func fixRelayRules(landing, id string) error {
	records, err := loadRelays()
	if err != nil {
		return err
	}
	selected := landingRelays(records, landing, id)
	if id == "" || len(selected) != 1 {
		return fmt.Errorf("当前落地机没有这条中转线路")
	}
	entry := selected[0]
	conn, err := entry.connectSaved()
	if err != nil {
		return err
	}
	defer conn.Close()
	probe, err := inspectRelay(conn, entry.RelaySSHPort)
	if err != nil {
		return err
	}
	if err := entry.checkPorts(probe, records); err != nil {
		return err
	}
	if err := ensureRelayNft(conn, probe); err != nil {
		return err
	}
	return writeRelayRules(conn, records, nil, &entry, nil)
}

func Diagnose(r *Remote, info *ServerInfo, outDir string, log func(string)) ([]Finding, string, error) {
	d := &doctor{
		remote: r,
		info:   info,
		outDir: outDir,
		log:    log,
	}
	if log != nil {
		log("读取服务器状态…")
	}
	if err := d.gather(); err != nil {
		return nil, "", err
	}
	d.checkSystem()
	if log != nil {
		log("检查 VPN 服务…")
	}
	d.checkVPN()
	d.checkExits()
	d.checkSecurity()
	if log != nil {
		log("检查你电脑上的连接和配置文件…")
	}
	d.checkLocal()
	if findings, err := diagnoseRelays(info.IP, "", log, d); err != nil {
		d.findings = append(d.findings, Finding{ID: "relay_config", Group: "中转线路", Title: "读取中转记录", Status: "warn", Detail: err.Error(), Advice: "中转配置文件损坏或无法读取，不能自动修复，请检查中转.json 的权限与格式。"})
	} else {
		d.findings = append(d.findings, findings...)
	}

	groupOrder := map[string]int{
		"网络连通":    1,
		"VPN 服务":  2,
		"线路与住宅出口": 3,
		"安全防护":    4,
		"服务器状态":   5,
		"配置文件":    6,
		"中转线路":    7,
	}
	statusOrder := map[string]int{
		"bad":  0,
		"warn": 1,
		"info": 2,
		"ok":   3,
	}
	sort.SliceStable(d.findings, func(i, j int) bool {
		s1, s2 := statusOrder[d.findings[i].Status], statusOrder[d.findings[j].Status]
		if s1 != s2 {
			return s1 < s2
		}
		return groupOrder[d.findings[i].Group] < groupOrder[d.findings[j].Group]
	})

	badCount, warnCount := 0, 0
	for _, f := range d.findings {
		if f.Status == "bad" {
			badCount++
		} else if f.Status == "warn" {
			warnCount++
		}
	}
	for index := range d.findings {
		finding := &d.findings[index]
		finding.RestartsXray = fixNeedsRestart[finding.Fix] || finding.Fix == "restart" || finding.Fix == "xui"
		if finding.RestartsXray {
			finding.Advice += " 修复会重启 Xray，Hy2 会断开几秒后自动重连。"
		}
	}
	summary := fmt.Sprintf("检测完成：%d 个问题，%d 个建议。", badCount, warnCount)
	return d.findings, summary, nil
}

func RunFix(r *Remote, info *ServerInfo, outDir string, fix string, log func(string)) error {
	if kind, id, ok := strings.Cut(fix, ":"); ok && strings.HasPrefix(kind, "relay_tcp_") {
		return fixRelayTCP(r, info.IP, outDir, kind, id)
	}
	if id, ok := strings.CutPrefix(fix, "relay_rules:"); ok {
		return fixRelayRules(info.IP, id)
	}
	switch fix {
	case "reality_compat":
		changes, err := localConfigEdits(outDir, compatibleReality)
		if err != nil {
			return err
		}
		return applyConfigEdits(outDir, fix, changes)
	case "reality_compat_rollback":
		return undoConfigEdits(outDir, "reality_compat")
	case "bbr":
		_, err := runTuneScript(r, doctorEnableBBRScript)
		return err

	case "ntp":
		script := `apt-get install -y -qq systemd-timesyncd >/dev/null 2>&1 || true
timedatectl set-ntp true
systemctl restart systemd-timesyncd 2>/dev/null || true
sleep 3; timedatectl show -p NTPSynchronized --value`
		_, err := r.RunStdin("", script)
		return err

	case "xui":
		script := `systemctl restart x-ui; for i in $(seq 1 20); do sleep 2; systemctl is-active x-ui >/dev/null && break; done; systemctl is-active x-ui`
		if _, err := r.RunStdin("", script); err != nil {
			return fmt.Errorf("面板重启失败：%v", err)
		}
		return nil

	case "swap":
		_, err := runTuneScript(r, doctorEnableSwapScript)
		return err

	case "disk":
		script := `apt-get clean
journalctl --vacuum-size=100M >/dev/null 2>&1 || true
find /var/log -type f \( -name '*.gz' -o -name '*.[0-9]' \) -delete 2>/dev/null
rm -f /root/3x-ui-install.sh
df -P / | awk 'NR==2{print "已用 "$5}'`
		_, err := r.RunStdin("", script)
		return err

	case "harden":
		_, _ = r.RunStdin("", "apt-get install -y -qq fail2ban unattended-upgrades >/dev/null")
		return HardenBasics(r, info.SSHPort)

	case "firewall":
		p, err := LoadPanel(r, info.IP)
		if err != nil {
			return err
		}
		_, _ = r.RunStdin("", "command -v nft >/dev/null || apt-get install -y -qq nftables >/dev/null")
		if err := ApplyFirewall(r, info.SSHPort, p.Port); err != nil {
			return err
		}
		_, _ = SetupACMEHooks(r)
		return nil

	case "cert":
		_, _ = SetupACMEHooks(r)
		script := `"/root/.acme.sh"/acme.sh --cron --home "/root/.acme.sh" --force >/dev/null 2>&1 || true
systemctl restart x-ui; sleep 5; systemctl is-active x-ui`
		_, err := r.RunStdin("", script)
		return err

	case "hy2cert":
		return MakeHy2Cert(r)

	case "inbounds":
		p, err := LoadPanel(r, info.IP)
		if err != nil {
			return err
		}
		if err := MakeHy2Cert(r); err != nil {
			return err
		}
		if _, err := EnsureInbounds(p, "www.icloud.com", log); err != nil {
			return err
		}
		return attachAll(p)

	case "inbound_enable":
		p, err := LoadPanel(r, info.IP)
		if err != nil {
			return err
		}
		inbounds, err := p.Inbounds()
		if err != nil {
			return err
		}
		for _, in := range inbounds {
			if !in.Enable {
				if err := p.EnableInbound(in.ID); err != nil {
					return err
				}
				if log != nil {
					log("✓ 已打开 " + in.Remark)
				}
			}
		}
		return nil

	case "attach":
		p, err := LoadPanel(r, info.IP)
		if err != nil {
			return err
		}
		return attachAll(p)

	case "client_enable":
		p, err := LoadPanel(r, info.IP)
		if err != nil {
			return err
		}
		clients, err := p.Clients()
		if err != nil {
			return err
		}
		var emails []string
		for _, c := range clients {
			if !c.Enable {
				emails = append(emails, c.Email)
			}
		}
		if len(emails) > 0 {
			return p.EnableClients(emails)
		}
		return nil

	case "routing":
		p, err := LoadPanel(r, info.IP)
		if err != nil {
			return err
		}
		xray, testURL, err := p.GetXray()
		if err != nil {
			return err
		}
		blockCN, _ := routingBroken(xray)
		EnsureBaseRules(xray, blockCN)
		return p.SaveXray(xray, testURL)

	case "dangling":
		p, err := LoadPanel(r, info.IP)
		if err != nil {
			return err
		}
		xray, testURL, err := p.GetXray()
		if err != nil {
			return err
		}
		clients, _ := p.Clients()
		for _, c := range clients {
			tag := OutboundForUser(xray, c.Email)
			if tag != "" && tag != "direct" && findOutbound(xray, tag) == nil {
				RemoveUserRules(xray, c.Email, "")
				if log != nil {
					log("✓ 已删除 " + strings.TrimSpace(c.Comment) + " 的坏规则")
				}
			}
		}
		return p.SaveXray(xray, testURL)

	case "restart":
		p, err := LoadPanel(r, info.IP)
		if err != nil {
			return err
		}
		return p.RestartXray()

	case "configs":
		p, err := LoadPanel(r, info.IP)
		if err != nil {
			return err
		}
		writePanelInfo(outDir, p, info)
		_, err = exportAll(p, info.IP, outDir, nil, log)
		return err
	}
	return fmt.Errorf("未知的修复项：%s", fix)
}

func attachAll(p *Panel) error {
	inbounds, err := p.Inbounds()
	if err != nil {
		return err
	}
	clients, err := p.Clients()
	if err != nil {
		return err
	}
	var ids []int
	for _, in := range inbounds {
		if (in.Protocol == "vless" && in.Port == 443) || (in.Protocol == "hysteria" && (in.Port == 443 || in.Port == 8443)) {
			ids = append(ids, in.ID)
		}
	}
	for _, c := range clients {
		if len(c.InboundIDs) < len(ids) {
			if err := p.AttachClient(c.Email, ids); err != nil {
				return err
			}
		}
	}
	return nil
}

func QuickCheck(host, sshPort string) (sshOK, tlsOK bool) {
	probe := func(addr string) bool {
		c, err := net.DialTimeout("tcp", addr, 3500*time.Millisecond)
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	}
	joinAddr := func(p string) string {
		if strings.Contains(host, ":") {
			return "[" + host + "]:" + p
		}
		return host + ":" + p
	}
	ch := make(chan bool, 1)
	go func() {
		ch <- probe(joinAddr("443"))
	}()
	sshOK = probe(joinAddr(sshPort))
	tlsOK = <-ch
	return sshOK, tlsOK
}
