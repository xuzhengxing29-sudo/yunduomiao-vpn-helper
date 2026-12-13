package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

type RelayPort struct {
	Proto string `json:"proto"`
	Port  int    `json:"port"`
}

type RelayPorts struct {
	TCP443  int `json:"tcp443"`
	UDP8443 int `json:"udp8443"`
	UDP443  int `json:"udp443"`
}

func (ports RelayPorts) entries() []RelayPort {
	return []RelayPort{{"tcp", ports.TCP443}, {"udp", ports.UDP8443}, {"udp", ports.UDP443}}
}

func (port RelayPort) destination(ports RelayPorts) int {
	if port.Proto == "udp" && port.Port == ports.UDP8443 {
		return 8443
	}
	return 443
}

type Relay struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	RelayIP      string     `json:"relayIP"`
	RelaySSHPort string     `json:"relaySSHPort"`
	RelayUser    string     `json:"relayUser"`
	Country      string     `json:"country"`
	Flag         string     `json:"flag"`
	Ports        RelayPorts `json:"ports"`
	LandingIP    string     `json:"landingIP"`
	Created      int64      `json:"created"`
}

type RelayLogin struct {
	IP          string `json:"ip"`
	Port        flexID `json:"port"`
	User        string `json:"user"`
	Password    string `json:"password"`
	KeyPEM      string `json:"keyPEM"`
	KeyPass     string `json:"keyPass"`
	Saved       bool   `json:"saved"`
	Fingerprint string `json:"fingerprint"`
}

type relayRequest struct {
	RelayLogin
	Name     string     `json:"name"`
	Country  string     `json:"country"`
	Ports    RelayPorts `json:"ports"`
	Remember bool       `json:"remember"`
}

func relayIPv4(host string) bool {
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Is4() && addr.IsGlobalUnicast()
}

func (relay Relay) validate() error {
	if !relayIPv4(relay.RelayIP) || !relayIPv4(relay.LandingIP) || relay.LandingIP == relay.RelayIP {
		return errors.New("中转机和落地机必须使用不同的有效 IPv4 地址")
	}
	sshPort, err := strconv.Atoi(relay.RelaySSHPort)
	if err != nil || sshPort < 1 || sshPort > 65535 {
		return errors.New("SSH 端口应为 1–65535")
	}
	for _, entry := range relay.Ports.entries() {
		if entry.Port < 1 || entry.Port > 65535 {
			return errors.New("入口端口应为 1–65535")
		}
		if entry.Port == sshPort {
			return errors.New("入口端口不能和中转机 SSH 端口相同")
		}
	}
	if relay.Ports.UDP443 == relay.Ports.UDP8443 {
		return errors.New("两个 UDP 入口端口不能相同")
	}
	return nil
}

var relayStorePath string

func relayPath() string {
	if relayStorePath != "" {
		return relayStorePath
	}
	return filepath.Join(exeDir(), "中转.json")
}

func loadRelays() ([]Relay, error) {
	data, err := os.ReadFile(relayPath())
	if errors.Is(err, os.ErrNotExist) {
		return []Relay{}, nil
	}
	var records []Relay
	if err != nil || json.Unmarshal(data, &records) != nil || records == nil {
		return nil, errors.New("无法读取中转.json，请检查文件权限和内容")
	}
	for _, record := range records {
		if record.ID == "" || record.RelayUser == "" || record.validate() != nil {
			return nil, errors.New("中转.json 中有无效记录，已停止操作")
		}
	}
	return records, nil
}

func saveRelays(records []Relay) error {
	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(exeDir(), ".ydm-relay-*")
	if err == nil {
		defer os.Remove(file.Name())
		_, err = file.Write(data)
		closeErr := file.Close()
		if err == nil && closeErr == nil && os.Rename(file.Name(), relayPath()) == nil {
			return nil
		}
	}
	return errors.New("无法保存中转.json，请检查程序目录写入权限")
}

func landingRelays(records []Relay, landing, id string) []Relay {
	result := []Relay{}
	for _, record := range records {
		if record.LandingIP == landing && (id == "" || id == record.ID) {
			result = append(result, record)
		}
	}
	return result
}

// relaySSHPort 把端口规范成数字字符串，空值按 SSH 默认端口 22 处理。
func relaySSHPort(port string) string {
	if strings.TrimSpace(port) == "" {
		return "22"
	}
	return strconv.Itoa(num(port))
}

// relaySecret 按 IP、SSH 端口和用户查找已保存的登录；port 为空时不限端口。
// 同一 IP 不同端口（常见于 NAT 小鸡）是不同的机器，不能互相借用凭据。
func relaySecret(host, port, user string) (recentServer, *savedLogin) {
	for _, record := range loadRecent() {
		if record.IP == host && (user == "" || record.User == user) && (port == "" || relaySSHPort(record.Port) == relaySSHPort(port)) {
			return record, record.secret()
		}
	}
	return recentServer{}, nil
}

var errRelayMissingLogin = errors.New("没有可用的中转机登录记录，请重新输入凭据")

func (login *RelayLogin) prepare() error {
	login.IP = strings.TrimSpace(login.IP)
	login.User = strings.TrimSpace(login.User)
	login.Port = flexID(strings.TrimSpace(string(login.Port)))
	if login.Saved {
		record, secret := relaySecret(login.IP, string(login.Port), login.User)
		if secret == nil {
			return errRelayMissingLogin
		}
		login.User = record.User
		if login.Port == "" {
			login.Port = flexID(record.Port)
		}
		login.Password, login.KeyPEM, login.KeyPass = secret.Password, secret.KeyPEM, secret.KeyPass
	}
	if login.User == "" {
		login.User = "root"
	}
	if login.Port == "" {
		login.Port = "22"
	}
	if login.Password == "" && login.KeyPEM == "" {
		return errors.New("请填写中转机 SSH 密码或选择私钥文件")
	}
	registerSecrets(login.Password, login.KeyPass)
	return nil
}

// relaySecrets 是需要从远端输出和错误信息里隐藏的值。
func relaySecrets(extra ...string) []string {
	return append(allKnownSecrets(), extra...)
}

// relayDialError 保留 SSH 失败的具体原因（密码错误、超时、私钥不可用、sudo 需要密码等），
// 只隐藏凭据，方便用户判断问题出在哪里。
func relayDialError(login RelayLogin, err error) error {
	text := err.Error()
	if strings.HasPrefix(text, "ssh: ") || strings.HasPrefix(text, "dial tcp") {
		text = explainSSHError(err).Error()
	}
	text = strings.TrimSpace(redactText(text, relaySecrets(login.Password, login.KeyPass)))
	if strings.Contains(text, "sudo") {
		text += "\n非 root 用户需要免密 sudo 权限（在中转机执行 visudo 添加 NOPASSWD）"
	}
	if text == "" {
		text = "未知错误"
	}
	return errors.New("连接中转机失败：" + text)
}

// relayRemoteTail 取远端输出的最后几行（已隐藏密码和令牌），用于排查失败原因。
func relayRemoteTail(out string, err error) string {
	text := err.Error()
	if tail := lastLines(out, 3); tail != "" && !strings.Contains(text, tail) {
		text = strings.TrimRight(out, "\r\n") + "\n" + text
	}
	return lastLines(redactText(text, relaySecrets()), 8)
}

// relayRemoteError 把远端输出尾部写进任务日志，并附在错误信息后面。
func relayRemoteError(message, out string, err error, job *Job) error {
	tail := relayRemoteTail(out, err)
	if tail == "" {
		return errors.New(message)
	}
	if job != nil {
		job.log("中转机输出（最后几行）：\n" + tail)
	}
	return errors.New(message + "\n中转机输出：\n" + tail)
}

type relayConn interface {
	panelRunner
	Close() error
}

var relayDial = func(login RelayLogin, confirm func(string) bool) (relayConn, error) {
	var path string
	if login.KeyPEM != "" {
		file, err := os.CreateTemp("", "ydm-key-*")
		if err != nil {
			return nil, errors.New("无法创建临时私钥文件")
		}
		path = file.Name()
		defer os.Remove(path)
		_, err = file.WriteString(login.KeyPEM)
		if file.Close() != nil || err != nil {
			return nil, errors.New("无法写入临时私钥文件")
		}
	}
	return Dial(login.IP, string(login.Port), login.User, login.Password, path, login.KeyPass, confirm, nil)
}

func knownRelayFingerprint(host string) string {
	data, _ := os.ReadFile(knownHostsPath())
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == host {
			return fields[1]
		}
	}
	return ""
}

func connectRelay(login RelayLogin) (relayConn, string, error) {
	known := knownRelayFingerprint(login.IP)
	if known != "" && login.Fingerprint != "" && known != login.Fingerprint {
		return nil, "", errors.New("中转机身份指纹与已保存的指纹不一致，已停止连接")
	}
	var challenge string
	conn, err := relayDial(login, func(actual string) bool {
		if login.Fingerprint == "" {
			challenge = actual
		}
		return login.Fingerprint == actual
	})
	if err != nil {
		if challenge != "" {
			return nil, challenge, errors.New("请确认中转机身份指纹")
		}
		if strings.Contains(err.Error(), "取消了连接") || strings.Contains(err.Error(), "身份指纹") {
			return nil, "", errors.New("中转机身份指纹不一致，已停止连接")
		}
		return nil, "", relayDialError(login, err)
	}
	if known == "" && login.Fingerprint != "" && knownRelayFingerprint(login.IP) != login.Fingerprint {
		_ = conn.Close()
		return nil, "", errors.New("无法保存已确认的中转机指纹，请检查 known_hosts.txt 写入权限")
	}
	return conn, "", nil
}

func (relay Relay) connectSaved() (relayConn, error) {
	login := RelayLogin{IP: relay.RelayIP, Port: flexID(relay.RelaySSHPort), User: relay.RelayUser, Saved: true}
	if err := login.prepare(); err != nil {
		return nil, err
	}
	conn, _, err := connectRelay(login)
	return conn, err
}

var lookupRelayCountry = func(host string) string {
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.IsPrivate() || !addr.IsGlobalUnicast() {
		return ""
	}
	client := http.Client{Timeout: 3 * time.Second}
	response, err := client.Get("https://ipinfo.io/" + host + "/country")
	if err != nil {
		return ""
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 16))
	code := strings.ToUpper(strings.TrimSpace(string(data)))
	if err != nil || flagEmoji(code) == "" {
		return ""
	}
	return code
}

type relayProbe struct {
	OS       string `json:"os"`
	HasNft   bool   `json:"hasNft"`
	Firewall string `json:"firewall"`
	BusyTCP  []int  `json:"busyTCP"`
	BusyUDP  []int  `json:"busyUDP"`
	SSHPort  int    `json:"sshPort"`
}

const relayProbeScript = `set -eo pipefail
. /etc/os-release
echo "OS=$ID $VERSION_ID"
if command -v nft >/dev/null; then echo NFT=yes; else echo NFT=no; fi
if LC_ALL=C ufw status 2>/dev/null | grep '^Status: active' >/dev/null; then echo FW=ufw
elif systemctl is-active --quiet firewalld; then echo FW=firewalld
elif nft list table inet vpsfw >/dev/null 2>&1; then echo FW=vpsfw
else echo FW=none; fi
echo "SSH=${SSH_CONNECTION##* }"
ss -H -lnt | awk '{sub(/^.*:/,"",$4);print "tcp " $4}'
ss -H -lnu | awk '{sub(/^.*:/,"",$4);print "udp " $4}'`

func inspectRelay(conn panelRunner, port string) (relayProbe, error) {
	out, err := conn.RunStdin("", relayProbeScript)
	env := parseEnvFile(out)
	if err != nil || env["FW"] == "" || env["NFT"] == "" {
		return relayProbe{}, errors.New("无法检查中转机环境，请确认已安装 ss 并具有管理权限")
	}
	probe := relayProbe{OS: env["OS"], HasNft: env["NFT"] == "yes", Firewall: env["FW"], BusyTCP: []int{}, BusyUDP: []int{}, SSHPort: num(env["SSH"])}
	if probe.SSHPort == 0 {
		probe.SSHPort = num(port)
	}
	for _, line := range strings.Split(out, "\n") {
		proto, value, _ := strings.Cut(line, " ")
		busy := num(value)
		if busy < 1 || busy > 65535 {
			continue
		}
		switch proto {
		case "tcp":
			probe.BusyTCP = append(probe.BusyTCP, busy)
		case "udp":
			probe.BusyUDP = append(probe.BusyUDP, busy)
		}
	}
	slices.Sort(probe.BusyTCP)
	slices.Sort(probe.BusyUDP)
	probe.BusyTCP = slices.Compact(probe.BusyTCP)
	probe.BusyUDP = slices.Compact(probe.BusyUDP)
	return probe, nil
}

func (relay Relay) checkPorts(probe relayProbe, records []Relay) error {
	if err := relay.validate(); err != nil {
		return err
	}
	for _, entry := range relay.Ports.entries() {
		if entry.Port == probe.SSHPort {
			return errors.New("入口端口不能和中转机 SSH 端口相同")
		}
		busy := probe.BusyTCP
		if entry.Proto == "udp" {
			busy = probe.BusyUDP
		}
		if slices.Contains(busy, entry.Port) {
			return fmt.Errorf("中转机 %s %d 端口已有程序在监听", entry.Proto, entry.Port)
		}
		for _, old := range records {
			if old.RelayIP == relay.RelayIP && old.LandingIP != relay.LandingIP && slices.Contains(old.Ports.entries(), entry) {
				return fmt.Errorf("中转机 %s %d 入口端口已被其他落地机占用", entry.Proto, entry.Port)
			}
		}
	}
	return nil
}

const relayInstallError = "中转机上没有 nftables，且无法从系统软件源安装，请先在中转机上执行 apt-get install nftables"

func ensureRelayNft(conn panelRunner, probe relayProbe) error {
	if !probe.HasNft {
		if _, err := conn.RunStdin("", `DEBIAN_FRONTEND=noninteractive apt-get install -y nftables </dev/null && command -v nft >/dev/null`); err != nil {
			return errors.New(relayInstallError)
		}
	}
	return nil
}

func relayTCPRules(entry Relay) []string {
	port := entry.Ports.TCP443
	match := fmt.Sprintf("ct status dnat ip daddr %s tcp dport 443 ct original proto-dst %d", entry.LandingIP, port)
	reply := fmt.Sprintf("ct status dnat ip saddr %s tcp sport 443 ct original proto-dst %d", entry.LandingIP, port)
	clamp := " tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu"
	return []string{
		fmt.Sprintf("prerouting fib daddr type local tcp dport %d dnat to %s:443", port, entry.LandingIP),
		"postrouting " + match + " masquerade",
		"forward " + match + clamp,
		"forward " + reply + clamp,
		"forward " + match + " accept",
	}
}

func relayTCPBackup(entry Relay) string {
	return fmt.Sprintf("/etc/ydm-relay-tcp-%s-%d.bak", entry.LandingIP, entry.Ports.TCP443)
}

func relayTCPRepairScript(entry Relay, rollback bool) string {
	return fmt.Sprintf(`set -euo pipefail
umask 077
port=%d
backup=%s
undo=%t
boot=/etc/ydm-relay.nft
test -s "$boot" && test ! -L "$boot" || exit 1
tmp=$(mktemp -d /etc/.ydm-tcp.XXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
exec 9>/etc/.ydm-tcp.lock
flock -n 9
nft -nn -a list table ip ydm_relay > "$tmp/live"
parse() {
  awk -v port="$port" -v mode="$1" -v changes="$2" '
  BEGIN {
    while ((getline line < changes)>0) {
      key=substr(line,1,index(line," ")-1); rule=substr(line,length(key)+2)
      if(key!~/^(pre|post)routing$|^forward$/ || rule!~/ tcp (dport|sport) / || rule~/[;{}]/) exit 1
      rules[key]=rules[key] "    " rule "\n"
    }
  }
  $1=="chain" {chain=$2}
  $1=="}" {chain=""}
  {
    owned=(chain=="prerouting" && index($0,"fib daddr type local tcp dport " port " dnat to ")) || ((chain=="postrouting" || chain=="forward") && /ct status dnat ip [ds]addr .* tcp [ds]port / && $0 ~ ("ct original proto-dst " port " "))
    if(owned){
      if(mode=="delete"){if($(NF-1)!="handle" || $NF!~/^[0-9]+$/)exit 1;print "delete rule ip ydm_relay " chain " handle " $NF}
      if(mode=="save"){sub(/^[[:space:]]+/,"");sub(/[[:space:]]*# handle [0-9]+.*/,"");print chain " " $0}
      next
    }
    if(mode=="boot") {
      print
      if($1=="type" && $3=="hook" && $4==chain){printf "%%s",rules[chain];seen[chain]++}
    }
  }
  END{if(mode=="boot" && (seen["forward"]!=1 || seen["prerouting"]!=1 || seen["postrouting"]!=1))exit 1}
  ' "$3"
}
parse save /dev/null "$tmp/live" > "$tmp/old-live"
parse save /dev/null "$boot" > "$tmp/old-boot"
if $undo; then
  test -f "$backup/live" && test -f "$backup/boot"
  cp "$backup/live" "$tmp/new-live"
  cp "$backup/boot" "$tmp/new-boot"
else
  listeners=$(ss -H -lnt "sport = :$port")
  test -z "$listeners"
  cat > "$tmp/new-live" <<'YDM_TCP'
%s
YDM_TCP
  cp "$tmp/new-live" "$tmp/new-boot"
fi
batch() {
  parse delete /dev/null "$1" > "$tmp/batch"
  awk '{rules[NR]="insert rule ip ydm_relay " $0} END{for(idx=NR;idx>0;idx--)print rules[idx]}' "$2" >> "$tmp/batch"
  nft -c -f "$tmp/batch"
  nft -f "$tmp/batch"
}
parse boot "$tmp/new-boot" "$boot" > "$tmp/next"
nft -c -f "$tmp/next"
if ! $undo; then
  if ! test -d "$backup"; then
    mkdir "$tmp/saved"
    cp "$tmp/old-live" "$tmp/saved/live"
    cp "$tmp/old-boot" "$tmp/saved/boot"
    mv "$tmp/saved" "$backup"
  fi
fi
batch "$tmp/live" "$tmp/new-live"
if ! mv "$tmp/next" "$boot"; then
  nft -nn -a list table ip ydm_relay > "$tmp/current"
  batch "$tmp/current" "$tmp/old-live"
  exit 1
fi
if $undo; then rm -f "$backup/live" "$backup/boot"; rmdir "$backup"; fi
`, entry.Ports.TCP443, relayTCPBackup(entry), rollback, strings.Join(relayTCPRules(entry), "\n"))
}

func relayNFT(host string, records []Relay) string {
	var prerouting, postrouting, forward strings.Builder
	for _, record := range records {
		if record.RelayIP != host {
			continue
		}
		for _, rule := range relayTCPRules(record) {
			chain, expression, _ := strings.Cut(rule, " ")
			target := &forward
			switch chain {
			case "prerouting":
				target = &prerouting
			case "postrouting":
				target = &postrouting
			}
			fmt.Fprintf(target, "    %s\n", expression)
		}
		for _, entry := range record.Ports.entries() {
			if entry.Proto == "tcp" {
				continue
			}
			dest := entry.destination(record.Ports)
			fmt.Fprintf(&prerouting, "    fib daddr type local %s dport %d dnat to %s:%d\n", entry.Proto, entry.Port, record.LandingIP, dest)
			match := fmt.Sprintf("ct status dnat ip daddr %s %s dport %d ct original proto-dst %d", record.LandingIP, entry.Proto, dest, entry.Port)
			fmt.Fprintf(&postrouting, "    %s masquerade\n", match)
			fmt.Fprintf(&forward, "    %s accept\n", match)
		}
	}
	if prerouting.Len() == 0 {
		return ""
	}
	return fmt.Sprintf(`table ip ydm_relay
delete table ip ydm_relay
table ip ydm_relay {
  chain prerouting {
    type nat hook prerouting priority -105; policy accept;
%s  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
%s  }
  chain forward {
    type filter hook forward priority filter; policy accept;
%s    ct status dnat ct state established,related accept
  }
}
`, prerouting.String(), postrouting.String(), forward.String())
}

const (
	relayIPTPath = "/etc/ydm-relay-iptables.sh"
	relayIPTTag  = "ydm-relay-fwd"
)

// relayIPTables 生成放行脚本：很多 VPS 装了 Docker，iptables 的 FORWARD 默认策略是 DROP，
// 只靠 ydm_relay 表里的 accept 不够，转发包会被另一条基础链丢掉。
// 脚本先删掉所有带标记的旧规则，再按需插入（优先 DOCKER-USER，否则 FORWARD），重复执行不会重复添加。
// 只放行发往落地机对应端口的 DNAT 流量和回程；没有 iptables 命令时直接跳过。
func relayIPTables(host string, records []Relay) string {
	var rules strings.Builder
	seen := map[string]bool{}
	allow := func(rule string) {
		if !seen[rule] {
			seen[rule] = true
			fmt.Fprintf(&rules, "allow %s\n", rule)
		}
	}
	for _, record := range records {
		if record.RelayIP != host {
			continue
		}
		for _, entry := range record.Ports.entries() {
			dest := entry.destination(record.Ports)
			allow(fmt.Sprintf("-d %s/32 -p %s -m %[2]s --dport %d -m conntrack --ctstate DNAT --ctorigdstport %d", record.LandingIP, entry.Proto, dest, entry.Port))
			allow(fmt.Sprintf("-s %s/32 -p %s -m %[2]s --sport %d -m conntrack --ctstate RELATED,ESTABLISHED", record.LandingIP, entry.Proto, dest))
		}
	}
	return `#!/bin/bash
# 云朵喵中转：FORWARD 默认策略为 DROP（如 Docker）时放行中转流量。参数 add / remove
command -v iptables >/dev/null 2>&1 || exit 0
tag=` + relayIPTTag + `
for chain in DOCKER-USER FORWARD; do
  old=$(iptables -w -S "$chain" 2>/dev/null | grep -F -e "--comment $tag " | sed 's/^-A /-D /')
  while read -r rule; do
    if [ -n "$rule" ]; then iptables -w $rule; fi
  done <<< "$old"
done
[ "${1:-add}" = add ] || exit 0
if iptables -w -S DOCKER-USER >/dev/null 2>&1; then chain=DOCKER-USER
elif iptables -w -S FORWARD 2>/dev/null | grep -qx -e '-P FORWARD DROP'; then chain=FORWARD
else exit 0; fi
set -e
allow() { iptables -w -I "$chain" 1 "$@" -m comment --comment "$tag" -j ACCEPT; }
` + rules.String()
}

const relayFirewall = `export LC_ALL=C
fw=none
if ufw status 2>/dev/null | grep -q '^Status: active'; then fw=ufw
elif systemctl is-active --quiet firewalld; then fw=firewalld; fi
route_port() {
  local action=$1 proto=$2 port=$3 dest=$4 target=$5
  local tag="ydm-relay-$proto-$port" rule mode
  if [ "$fw" = ufw ]; then
    if ufw show added | grep -Eq "comment '?$tag'?$"; then
      if [ "$action" = remove ]; then ufw route delete allow proto "$proto" to "$dest" port "$target"; fi
    elif [ "$action" = add ]; then
      ufw route allow proto "$proto" to "$dest" port "$target" comment "$tag"
    fi
  elif [ "$fw" = firewalld ]; then
    rule="rule family=ipv4 priority=-15041 forward-port port=$port protocol=$proto to-port=$target to-addr=$dest"
    for mode in '' --permanent; do
      if firewall-cmd $mode --query-rich-rule="$rule" >/dev/null; then
        if [ "$action" = remove ]; then firewall-cmd $mode --remove-rich-rule="$rule"; fi
      elif [ "$action" = add ]; then
        firewall-cmd $mode --add-rich-rule="$rule"
      fi
    done
  fi
}
`

func relayFirewallCommands(old, next *Relay) string {
	var script strings.Builder
	script.WriteString(relayFirewall)
	for _, record := range []*Relay{old, next} {
		if record == nil {
			continue
		}
		for _, entry := range record.Ports.entries() {
			action := "add"
			if record == old {
				if next != nil && slices.Contains(next.Ports.entries(), entry) && entry.destination(old.Ports) == entry.destination(next.Ports) {
					continue
				}
				action = "remove"
			}
			fmt.Fprintf(&script, "route_port %s %s %d %s %d\n", action, entry.Proto, entry.Port, record.LandingIP, entry.destination(record.Ports))
		}
	}
	return script.String()
}

const relayCleanup = `systemctl disable --now ydm-relay.service 2>/dev/null || true
if nft list table ip ydm_relay >/dev/null 2>&1; then nft delete table ip ydm_relay; fi
if [ -f ` + relayIPTPath + ` ]; then bash ` + relayIPTPath + ` remove; fi
rm -f /etc/ydm-relay.nft ` + relayIPTPath + ` /etc/systemd/system/ydm-relay.service /etc/sysctl.d/99-ydm-relay.conf
systemctl daemon-reload`

const relayService = `set -e
cat > /etc/systemd/system/ydm-relay.service <<'YDM_UNIT'
[Unit]
Description=YDM relay forwarding
After=nftables.service ufw.service firewalld.service docker.service systemd-sysctl.service

[Service]
Type=oneshot
ExecStart=/usr/sbin/nft -f /etc/ydm-relay.nft
ExecStartPost=/bin/bash ` + relayIPTPath + ` add
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
YDM_UNIT
systemctl daemon-reload
systemctl enable --now ydm-relay.service`

func writeRelayRules(conn panelRunner, records []Relay, old, next *Relay, job *Job) error {
	current := next
	if current == nil {
		current = old
	}
	rules := relayNFT(current.RelayIP, records)
	script := "set -e\n"
	if rules != "" {
		script += `tmp=$(mktemp /etc/ydm-relay.nft.XXXXXX)
trap 'rm -f "$tmp"' EXIT
cat > "$tmp" <<'YDM_NFT'
` + rules + `YDM_NFT
nft -c -f "$tmp"
sysctl -w net.ipv4.ip_forward=1 >/dev/null
echo 'net.ipv4.ip_forward=1' > /etc/sysctl.d/99-ydm-relay.conf
`
	}
	script += relayFirewallCommands(old, next)
	if rules == "" {
		script += relayCleanup
	} else {
		script += `nft -f "$tmp" && mv -f "$tmp" /etc/ydm-relay.nft
cat > ` + relayIPTPath + ` <<'YDM_IPT'
` + relayIPTables(current.RelayIP, records) + `YDM_IPT
bash ` + relayIPTPath + ` add`
	}
	if out, err := conn.RunStdin("", script); err != nil {
		return relayRemoteError("更新中转机转发规则失败，请检查 nftables 和防火墙权限", out, err, job)
	}
	if rules != "" {
		if job != nil {
			job.setStep(3)
		}
		if out, err := conn.RunStdin("", relayService); err != nil {
			return relayRemoteError("设置中转规则开机自动加载失败，请检查 systemd", out, err, job)
		}
	}
	return nil
}

func relayError(w http.ResponseWriter, err error) {
	writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
}

func (app *App) relaySession(w http.ResponseWriter, request *http.Request, body any) *session {
	sess, err := app.session()
	if err != nil {
		relayError(w, err)
		return nil
	}
	if body == nil {
		if request.Method != http.MethodGet {
			relayError(w, errors.New("请使用 GET 请求"))
			return nil
		}
	} else {
		if request.Method != http.MethodPost {
			relayError(w, errors.New("请使用 POST 请求"))
			return nil
		}
		if err := decode(request, body); err != nil && !(errors.Is(err, io.EOF) && request.URL.Path == "/api/relay/check") {
			relayError(w, errors.New("中转请求参数格式不正确"))
			return nil
		}
		if app.running() {
			relayError(w, errors.New("上一个任务还在进行中"))
			return nil
		}
	}
	return sess
}

func (app *App) apiRelayList(w http.ResponseWriter, request *http.Request) {
	sess := app.relaySession(w, request, nil)
	if sess == nil {
		return
	}
	records, err := loadRelays()
	if err != nil {
		relayError(w, err)
		return
	}
	type publicRelay struct {
		Relay
		Saved bool `json:"saved"`
	}
	result := []publicRelay{}
	for _, record := range landingRelays(records, sess.info.IP, "") {
		_, secret := relaySecret(record.RelayIP, record.RelaySSHPort, record.RelayUser)
		result = append(result, publicRelay{record, secret != nil})
	}
	writeJSON(w, map[string]any{"ok": true, "landing": map[string]any{"ip": sess.info.IP, "ready": sess.info.HasXUI}, "relays": result})
}

func (app *App) relayInput(w http.ResponseWriter, request *http.Request, req *relayRequest) *session {
	sess := app.relaySession(w, request, req)
	if sess == nil {
		return nil
	}
	if !sess.info.HasXUI {
		relayError(w, errors.New("请先在落地机搭建 3x-ui"))
		return nil
	}
	if err := req.prepare(); err != nil {
		relayError(w, err)
		return nil
	}
	if !relayIPv4(req.IP) || !relayIPv4(sess.info.IP) || sess.info.IP == req.IP {
		relayError(w, errors.New("中转机和落地机必须使用不同的有效 IPv4 地址"))
		return nil
	}
	port, err := strconv.Atoi(string(req.Port))
	if err != nil || port < 1 || port > 65535 {
		relayError(w, errors.New("SSH 端口应为 1–65535"))
		return nil
	}
	req.Port = flexID(strconv.Itoa(port))
	return sess
}

func relayHandshake(w http.ResponseWriter, login RelayLogin) relayConn {
	conn, challenge, err := connectRelay(login)
	if challenge != "" {
		writeJSON(w, map[string]any{"ok": false, "needFingerprint": challenge})
	} else if err != nil {
		relayError(w, err)
	}
	return conn
}

func (app *App) apiRelayProbe(w http.ResponseWriter, request *http.Request) {
	var req relayRequest
	if app.relayInput(w, request, &req) == nil {
		return
	}
	conn := relayHandshake(w, req.RelayLogin)
	if conn == nil {
		return
	}
	defer conn.Close()
	probe, err := inspectRelay(conn, string(req.Port))
	if err != nil {
		relayError(w, err)
		return
	}
	country := lookupRelayCountry(req.IP)
	_, secret := relaySecret(req.IP, string(req.Port), req.User)
	writeJSON(w, struct {
		relayProbe
		OK      bool   `json:"ok"`
		Country string `json:"country"`
		Flag    string `json:"flag"`
		Saved   bool   `json:"saved"`
	}{probe, true, country, flagEmoji(country), secret != nil})
}

func (app *App) relayJob(w http.ResponseWriter, sess *session, kind string, steps []string, run func(*Job) error) {
	err := app.startJob(kind, steps, func(job *Job) error {
		if current, _ := app.session(); current != sess {
			return errors.New("落地机会话已切换，请重试")
		}
		return run(job)
	})
	if err != nil {
		relayError(w, err)
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (app *App) relayExport(sess *session, job *Job) error {
	panel, err := app.loadPanel()
	if err != nil {
		return errors.New("中转记录已更新，无法读取落地机面板，请稍后重新导出配置")
	}
	files, err := exportAll(panel, sess.info.IP, sess.outDir, nil, job.log)
	if err != nil {
		return errors.New("中转记录已更新，请检查输出目录和落地机面板后重新导出配置")
	}
	job.mu.Lock()
	job.Files, job.OutDir = files, sess.outDir
	job.mu.Unlock()
	return nil
}

func changeRelay(conn relayConn, records []Relay, old, next *Relay, job *Job) error {
	updated := slices.Clone(records)
	if old == nil {
		updated = append(updated, *next)
	} else {
		index := slices.Index(updated, *old)
		if index < 0 {
			return errors.New("中转记录已变更，请刷新重试")
		}
		if next == nil {
			updated = slices.Delete(updated, index, index+1)
		} else {
			updated[index] = *next
		}
	}
	if conn == nil {
		job.log("无法连接中转机，仅删除本地记录。请在中转机上手动清理规则（管理员执行，把 LANDING_IP 换成落地机 IPv4）：")
		job.log(strings.ReplaceAll(relayFirewallCommands(old, nil), old.LandingIP, "LANDING_IP"))
		if relayNFT(old.RelayIP, updated) == "" {
			job.log(relayCleanup)
		} else {
			job.log(`file=/etc/ydm-relay.nft
tmp=$(mktemp /etc/ydm-relay.nft.XXXXXX) && awk -v ip=LANDING_IP '!index($0," to " ip ":") && !index($0," daddr " ip " ")' "$file" > "$tmp" && nft -f "$tmp" && mv -f "$tmp" "$file"
if [ -f ` + relayIPTPath + ` ]; then sed -i '/ LANDING_IP\/32 /d' ` + relayIPTPath + ` && bash ` + relayIPTPath + ` add; fi`)
		}
		return saveRelays(updated)
	}
	err := writeRelayRules(conn, updated, old, next, job)
	if err == nil {
		err = saveRelays(updated)
	}
	if err != nil {
		if rollback := writeRelayRules(conn, records, next, old, nil); rollback != nil {
			job.log("未能恢复原中转规则，请在中转机核对 ydm-relay.service 和 /etc/ydm-relay.nft：" + rollback.Error())
		}
	}
	return err
}

func (app *App) apiRelayAdd(w http.ResponseWriter, request *http.Request) {
	req := relayRequest{Ports: RelayPorts{443, 8443, 443}}
	sess := app.relayInput(w, request, &req)
	if sess == nil {
		return
	}
	entry := Relay{ID: randHex(12), Name: strings.Join(strings.Fields(req.Name), " "), RelayIP: req.IP, RelaySSHPort: string(req.Port), RelayUser: req.User, Ports: req.Ports, LandingIP: sess.info.IP, Created: time.Now().Unix()}
	if err := entry.validate(); err != nil {
		relayError(w, err)
		return
	}
	if req.Fingerprint == "" && knownRelayFingerprint(req.IP) == "" {
		conn := relayHandshake(w, req.RelayLogin)
		if conn == nil {
			return
		}
		_ = conn.Close()
	}
	steps := []string{"连接中转机", "检查环境与端口", "写入转发规则", "开机自动加载", "测试中转链路", "生成配置文件"}
	app.relayJob(w, sess, "relay_add", steps, func(job *Job) error {
		conn, _, err := connectRelay(req.RelayLogin)
		if err != nil {
			return err
		}
		defer conn.Close()
		job.setStep(1)
		records, err := loadRelays()
		if err != nil {
			return err
		}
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
		var old *Relay
		for index, record := range records {
			if record.LandingIP == entry.LandingIP && record.RelayIP == entry.RelayIP {
				old = &records[index]
				entry.ID, entry.Created = record.ID, record.Created
				break
			}
		}
		entry.Country = strings.ToUpper(strings.Join(strings.Fields(req.Country), " "))
		if entry.Country == "" {
			entry.Country = lookupRelayCountry(req.IP)
		}
		entry.Flag = flagEmoji(labelCountry(entry.Country))
		if entry.Name == "" {
			entry.Name = entry.Country
			for _, item := range cnKeywords {
				if item.code == entry.Country {
					entry.Name = item.kw
					break
				}
			}
		}
		if entry.Name == "" {
			entry.Name = "默认"
		}
		job.setStep(2)
		if err := changeRelay(conn, records, old, &entry, job); err != nil {
			return err
		}
		if req.Remember {
			recent := recentServer{IP: req.IP, Port: string(req.Port), User: req.User, OS: probe.OS, Time: time.Now().Unix()}
			recent.setSecret(&savedLogin{Password: req.Password, KeyPEM: req.KeyPEM, KeyPass: req.KeyPass})
			if recent.Secret != "" {
				saveRecent(recent, true)
			} else {
				job.log("无法加密保存中转机凭据")
			}
		}
		job.setStep(4)
		job.mu.Lock()
		job.OpenPorts = entry.Ports.entries()
		job.mu.Unlock()
		for _, finding := range checkRelay(entry, conn) {
			job.log(finding.Title + "：" + finding.Detail)
		}
		job.setStep(5)
		return app.relayExport(sess, job)
	})
}

func (app *App) apiRelayDelete(w http.ResponseWriter, request *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	sess := app.relaySession(w, request, &req)
	if sess == nil {
		return
	}
	if req.ID == "" {
		relayError(w, errors.New("请选择要删除的中转线路"))
		return
	}
	app.relayJob(w, sess, "relay_delete", []string{"连接中转机", "删除转发规则", "生成配置文件"}, func(job *Job) error {
		records, err := loadRelays()
		if err != nil {
			return err
		}
		selected := landingRelays(records, sess.info.IP, req.ID)
		if len(selected) != 1 {
			return errors.New("当前落地机没有这条中转线路")
		}
		entry := selected[0]
		conn, err := entry.connectSaved()
		if err == nil {
			defer conn.Close()
		} else {
			job.log(err.Error())
		}
		job.setStep(1)
		if err := changeRelay(conn, records, &entry, nil, job); err != nil {
			return err
		}
		job.setStep(2)
		return app.relayExport(sess, job)
	})
}

func (app *App) apiRelayCheck(w http.ResponseWriter, request *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	sess := app.relaySession(w, request, &req)
	if sess == nil {
		return
	}
	app.relayJob(w, sess, "relay_check", nil, func(job *Job) error {
		local := &doctor{outDir: sess.outDir}
		if panel, err := app.loadPanel(); err == nil {
			local.clients, _ = panel.Clients()
			local.inbounds, _ = panel.Inbounds()
		}
		findings, err := diagnoseRelays(sess.info.IP, req.ID, job.log, local)
		if err != nil {
			return err
		}
		job.mu.Lock()
		job.Report = findings
		job.mu.Unlock()
		return nil
	})
}
