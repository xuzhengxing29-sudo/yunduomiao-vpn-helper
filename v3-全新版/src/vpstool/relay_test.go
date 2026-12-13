package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

const (
	testRelayHost   = "203.0.113.23"
	testLanding     = "198.51.100.12"
	testFingerprint = "SHA256:mockHostFingerprint"
)

type fakeRelaySSH struct {
	scripts                                                          []string
	auth, closes, installs, localChecks                              int
	missingNft, failInstall, offline, failService, broken, failRules bool
	listeners, rules, remoteOut                                      string
	// iptMode 模拟中转机 iptables：""=FORWARD 默认放行，"drop"=FORWARD 策略 DROP，"docker"=存在 DOCKER-USER 链
	iptMode string
	ipt     []string
}

// applyIPT 模拟执行 /etc/ydm-relay-iptables.sh：先删除全部带标记的规则，需要时再按 allow 行插入。
func (mock *fakeRelaySSH) applyIPT(script string, add bool) {
	mock.ipt = nil
	chain := map[string]string{"drop": "FORWARD", "docker": "DOCKER-USER"}[mock.iptMode]
	if !add || chain == "" {
		return
	}
	for _, line := range strings.Split(script, "\n") {
		if rule, ok := strings.CutPrefix(line, "allow "); ok {
			mock.ipt = append(mock.ipt, "-A "+chain+" "+rule+" -m comment --comment "+relayIPTTag+" -j ACCEPT")
		}
	}
}

func (mock *fakeRelaySSH) Close() error { mock.closes++; return nil }

func (mock *fakeRelaySSH) RunStdin(_ string, script string) (string, error) {
	mock.scripts = append(mock.scripts, script)
	switch {
	case script == relayProbeScript:
		nft := "yes"
		if mock.missingNft {
			nft = "no"
		}
		return "OS=debian 12\nNFT=" + nft + "\nFW=vpsfw\nSSH=22\n" + mock.listeners, nil
	case strings.Contains(script, "apt-get install -y nftables"):
		mock.installs++
		if mock.failInstall {
			return "", errors.New("apt failed")
		}
		mock.missingNft = false
	case strings.Contains(script, "<<'YDM_NFT'"):
		if mock.failRules {
			return mock.remoteOut, errors.New("Process exited with status 1")
		}
		_, rules, _ := strings.Cut(script, "<<'YDM_NFT'\n")
		mock.rules, _, _ = strings.Cut(rules, "YDM_NFT\n")
		_, ipt, _ := strings.Cut(script, "<<'YDM_IPT'\n")
		ipt, _, _ = strings.Cut(ipt, "YDM_IPT\n")
		mock.applyIPT(ipt, strings.Contains(script, "bash "+relayIPTPath+" add"))
	case strings.Contains(script, "systemctl disable --now"):
		mock.rules = ""
		if strings.Contains(script, "bash "+relayIPTPath+" remove") {
			mock.applyIPT("", false)
		}
	case script == relayService:
		if mock.failService {
			return mock.remoteOut, errors.New("service failed")
		}
	case strings.Contains(script, "nft -nn list table"):
		if mock.broken {
			return "FORWARD=0\nTCP=no\n", nil
		}
		ipt := ""
		if mock.iptMode != "" && strings.Contains(script, "IPT=need") {
			ipt = "IPT=need\n" + strings.Join(mock.ipt, "\n") + "\n"
		}
		return mock.rules + "FORWARD=1\nBOOT=yes\nTCP=yes\nUDP443=sent\nUDP8443=sent\n" + ipt, nil
	default:
		return "", errors.New("unexpected SSH command")
	}
	return "", nil
}

type relayPanel struct{}

func TestRealityYAMLFormats(t *testing.T) {
	for _, options := range []string{
		"\n      public-key: test\n      short-id: '01'",
		"\n        public-key: test\n        short-id: '01'",
		" {public-key: test, short-id: '01'}",
		" {public-key: test, short-id: '01', support-x25519mlkem768: false}",
		" {public-key: test, short-id: '01', support-x25519mlkem768: true}",
	} {
		for _, newline := range []string{"\n", "\r\n"} {
			text := strings.ReplaceAll("proxies:\n  - name: test\n    reality-opts:"+options+"\n    dialer-proxy: group\nrules: [DIRECT]\n", "\n", newline)
			after := compatibleReality("test.yaml", text)
			if strings.Contains(options, ": true") && after != text || compatibleReality("test.yaml", after) != after || strings.Contains(strings.ReplaceAll(after, newline, ""), "\n") {
				t.Fatal("format or idempotence failure", after)
			}
			var expected map[string]any
			if err := yaml.Unmarshal([]byte(text), &expected); err != nil {
				t.Fatal(err)
			}
			expected["proxies"].([]any)[0].(map[string]any)["reality-opts"].(map[string]any)[keyShareOption] = true
			want, err := yaml.Marshal(expected)
			if err != nil || !sameClashConfig(after, string(want)) {
				t.Fatal("invalid or changed YAML", after)
			}
		}
	}
}

func TestRealityCompatRepairRollback(t *testing.T) {
	dir := t.TempDir()
	old := map[string]string{
		"line.yaml":     "proxies:\r\n  - name: test\r\n    type: vless\r\n    reality-opts:\r\n      short-id: \"01\"\r\n  - name: second\r\n    reality-opts:\r\n      support-x25519mlkem768: false\r\n",
		"line_分享链接.txt": "vless://test@203.0.113.4:443/?security=reality&sid=01#label\nhysteria2://example\n",
		"other.txt":     "reality-opts:\n",
	}
	for name, text := range old {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	finding := realityCompatibility(dir)
	if finding.Fix != "reality_compat" || finding.Rollback != "" || finding.RestartsXray || finding.Status != "warn" {
		t.Fatal(finding)
	}
	if err := RunFix(nil, nil, dir, finding.Fix, nil); err != nil {
		t.Fatal(err)
	}
	old["second.yaml"] = "proxies: [{name: second, reality-opts: {short-id: '01'}}]\n"
	if err := os.WriteFile(filepath.Join(dir, "second.yaml"), []byte(old["second.yaml"]), 0600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := RunFix(nil, nil, dir, finding.Fix, nil); err != nil {
			t.Fatal(err)
		}
	}
	after := realityCompatibility(dir)
	if after.Status != "ok" || after.Rollback != "reality_compat_rollback" {
		t.Fatal(after)
	}
	for name, text := range old {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if name == "line.yaml" && strings.Count(string(data), "support-x25519mlkem768: true") != 2 {
			t.Fatal("not all nodes repaired")
		}
		if name == "line_分享链接.txt" && (!strings.Contains(string(data), "support-x25519mlkem768=1#label") || !strings.HasSuffix(string(data), "hysteria2://example\n")) {
			t.Fatal("bad URI repair")
		}
		if name == "other.txt" && string(data) != text {
			t.Fatal("unrelated file modified")
		}
	}
	if err := RunFix(nil, nil, dir, after.Rollback, nil); err != nil {
		t.Fatal(err)
	}
	if restored := realityCompatibility(dir); restored.Rollback != "" || restored.Fix != "reality_compat" {
		t.Fatalf("unexpected finding after rollback: %+v", restored)
	}
	for name, text := range old {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(data) != text {
			t.Fatal("rollback mismatch")
		}
	}
	if err := RunFix(nil, nil, dir, finding.Fix, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "line.yaml"), []byte("proxies:\n  - name: edited\n    reality-opts:\n      short-id: '02'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := RunFix(nil, nil, dir, finding.Fix, nil); err == nil {
		t.Fatal("second repair overwrote original backup after manual edit")
	}
	if err := RunFix(nil, nil, dir, after.Rollback, nil); err == nil {
		t.Fatal("overwrote a later export")
	}
}

func TestRealityKeyShareInConfigAndLink(t *testing.T) {
	inbounds := []Inbound{{Enable: true, Protocol: "vless", Port: 443, Stream: json.RawMessage(`{"security":"reality"}`)}}
	for _, ports := range []*RelayPorts{nil, {TCP443: 1443}} {
		lines := buildEndpointLines(PClient{}, inbounds, testRelayHost, "test", ports)
		if len(lines) != 1 || !strings.Contains(lines[0].Clash, "\n      support-x25519mlkem768: true") {
			t.Fatal("missing Reality key share in YAML")
		}
		link, err := url.Parse(lines[0].URI)
		if err != nil || link.Query().Get("support-x25519mlkem768") != "1" {
			t.Fatal("missing Reality key share in URI")
		}
	}
}

type relayTCPMock string

func (output relayTCPMock) RunStdin(_ string, script string) (string, error) {
	for _, needle := range []string{"ss -H -lnt", "ufw show added", "firewall-cmd --query-rich-rule", "hook forward", "/dev/tcp/"} {
		if !strings.Contains(script, needle) {
			return "", errors.New("missing read-only TCP check")
		}
	}
	return string(output), nil
}

func tcpTestEntry() Relay {
	return Relay{ID: "tcp-test", RelayIP: testRelayHost, RelayUser: "root", RelaySSHPort: "22", LandingIP: "203.0.113.10", Ports: RelayPorts{10443, 18443, 10443}, Name: "虚拟中转"}
}

func TestRelayTCPOnlyFailure(t *testing.T) {
	relayTestApp(t)
	entry := tcpTestEntry()
	rules := relayNFT(entry.RelayIP, []Relay{entry})
	probe := func(rules, env string) map[string]Finding {
		findings := checkRelay(entry, relayTCPMock(rules+"\nFORWARD=1\nBOOT=yes\nUDP443=sent\nUDP8443=sent\n"+env))
		result := map[string]Finding{}
		for _, finding := range findings {
			key, _, _ := strings.Cut(finding.ID, ":")
			result[key] = finding
		}
		return result
	}
	broken := strings.Replace(rules, "tcp dport 10443 dnat to 203.0.113.10:443", "tcp dport 10443 dnat to 203.0.113.10:8443", 1)
	broken = strings.ReplaceAll(broken, "tcp option maxseg size set rt mtu", "")
	got := probe(broken, "TCP=yes\nBUSY=no\n")
	for _, name := range []string{"relay_tcp_dnat", "relay_tcp_mss"} {
		if got[name].Fix != "relay_tcp_rules:"+entry.ID || got[name].Rollback != "" {
			t.Fatal(got)
		}
	}
	if got["relay_rules"].Fix != "" || got["relay_udp"].Status != "info" || got["relay_tcp_landing"].Status != "ok" {
		t.Fatal(got)
	}
	got = probe(broken, "TCP=yes\nTCPBACKUP=yes\n")
	if got["relay_tcp_port"].Status != "info" || got["relay_tcp_dnat"].Fix != "" || got["relay_tcp_mss"].Fix != "" || got["relay_tcp_mss"].Advice == "" ||
		got["relay_tcp_dnat"].Rollback != "relay_tcp_rollback:"+entry.ID || got["relay_tcp_mss"].Rollback != "relay_tcp_rollback:"+entry.ID {
		t.Fatal(got)
	}
	noBoot := map[string]Finding{}
	for _, finding := range checkRelay(entry, relayTCPMock(broken+"\nFORWARD=1\nBOOT=no\nUDP443=sent\nUDP8443=sent\nTCP=yes\nBUSY=no\n")) {
		key, _, _ := strings.Cut(finding.ID, ":")
		noBoot[key] = finding
	}
	for _, name := range []string{"relay_tcp_dnat", "relay_tcp_mss"} {
		if noBoot[name].Fix != "" || noBoot[name].Rollback != "" || !strings.Contains(noBoot[name].Advice, "开机加载") {
			t.Fatalf("expected non-autofixable reason without boot config for %s: %+v", name, noBoot[name])
		}
	}
	got = probe(rules, "TCP=no\nBUSY=yes\nUFW=missing\nVPSFW=blocked\nFIREWALLD=missing\n")
	for _, key := range []string{"relay_tcp_port", "relay_tcp_firewall", "relay_tcp_landing"} {
		finding := got[key]
		if finding.Status == "ok" || finding.Advice == "" || finding.Fix != "" {
			t.Fatal(got)
		}
	}
	if got["relay_tcp_dnat"].Status != "ok" || got["relay_tcp_mss"].Status != "ok" || got["relay_tcp_dnat"].Rollback != "" || got["relay_tcp_mss"].Rollback != "" {
		t.Fatal(got)
	}
}

func TestRelayTCPRepairScript(t *testing.T) {
	bash := relaySimBash(t)
	root := t.TempDir()
	entry := tcpTestEntry()
	other := entry
	other.Ports = RelayPorts{11443, 19443, 11443}
	other.LandingIP = "203.0.113.11"
	expected := relayNFT(entry.RelayIP, []Relay{entry, other})
	initial := strings.Replace(expected, "tcp dport 10443 dnat to 203.0.113.10:443", "tcp dport 10443 dnat to 203.0.113.10:8443", 1)
	initial = strings.Replace(initial, "    "+strings.TrimPrefix(relayTCPRules(entry)[2], "forward ")+"\n", "", 1)
	file := filepath.Join(root, "ydm-relay.nft")
	if err := os.WriteFile(file, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}
	const stub = `flock(){ :; }
ss(){ :; }
nft(){
  case "$1" in
    -nn) awk '/tcp |udp / {print $0 " # handle " NR;next}1' ydm-relay.nft;;
    -c) test -f "$3";;
    -f) cp "$2" applied;;
    *) exit 1;;
  esac
}
`
	for _, listeners := range []string{"ss(){ return 1; }", "ss(){ echo busy; }"} {
		cmd := exec.Command(bash, "--noprofile", "--norc", "-s")
		cmd.Dir = root
		cmd.Stdin = strings.NewReader(stub + listeners + "\n" + strings.ReplaceAll(relayTCPRepairScript(entry, false), "/etc/", "./"))
		if err := cmd.Run(); err == nil {
			t.Fatal("unexpected repair without confirmed free port")
		}
		if _, err := os.Stat(filepath.Join(root, "applied")); !os.IsNotExist(err) {
			t.Fatal("modified rules without confirmed free port")
		}
	}
	for _, rollback := range []bool{false, false, true} {
		cmd := exec.Command(bash, "--noprofile", "--norc", "-s")
		cmd.Dir = root
		cmd.Stdin = strings.NewReader(stub + strings.ReplaceAll(relayTCPRepairScript(entry, rollback), "/etc/", "./"))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("script %v: %v: %s", rollback, err, out)
		}
		batch, err := os.ReadFile(filepath.Join(root, "applied"))
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{"udp ", "11443", "flush ", "delete table", "delete chain"} {
			if strings.Contains(string(batch), forbidden) {
				t.Fatal("unrelated rule touched", string(batch))
			}
		}
		if !strings.Contains(string(batch), "delete rule ip ydm_relay prerouting handle ") || !strings.Contains(string(batch), "insert rule ip ydm_relay prerouting fib daddr type local tcp dport 10443 dnat to ") {
			t.Fatal("unexpected batch", string(batch))
		}
		got, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		want := expected
		if rollback {
			want = initial
		}
		lines := func(text string) []string { parts := strings.Split(text, "\n"); slices.Sort(parts); return parts }
		if !slices.Equal(lines(string(got)), lines(want)) {
			t.Fatalf("unexpected boot rules after rollback=%v: %s", rollback, got)
		}
	}
}

func TestRelayTCPYAMLRepair(t *testing.T) {
	app, _ := relayTestApp(t)
	entry := tcpTestEntry()
	if err := saveRelays([]Relay{entry}); err != nil {
		t.Fatal(err)
	}
	local := &doctor{outDir: app.sess.outDir, clients: []PClient{{Email: "base", Enable: true, UUID: randHex(16)}}, inbounds: []Inbound{{ID: 1, Port: 443, Enable: true, Protocol: "vless", Stream: json.RawMessage(`{"security":"reality","realitySettings":{"serverNames":["lab.test"],"shortIds":["01"]}}`)}}}
	config := renderConfigs(local.clients, local.inbounds, entry.LandingIP, local.outDir)[0]
	path := config.basePath + ".yaml"
	linkPath := config.basePath + "_分享链接.txt"
	brokenYAML := strings.Replace(config.clashYAML, "lab.test", "old.test", 1)
	brokenLink := strings.Replace(config.uriText, "lab.test", "old.test", 1)
	if err := os.WriteFile(path, []byte(brokenYAML), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(linkPath, []byte(brokenLink), 0600); err != nil {
		t.Fatal(err)
	}
	finding := relayYAMLFinding(entry, local)
	if finding.Fix != "relay_tcp_yaml:"+entry.ID || finding.Rollback != "" {
		t.Fatal(finding)
	}
	edits, err := relayYAMLEdits(entry, local)
	if err != nil || len(edits) != 2 {
		t.Fatalf("expected yaml and share-link edits, got %d, %v", len(edits), err)
	}
	if err := applyConfigEdits(local.outDir, finding.Fix, edits); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	linkData, linkErr := os.ReadFile(linkPath)
	after := relayYAMLFinding(entry, local)
	if err != nil || linkErr != nil || !sameClashConfig(string(data), config.clashYAML) || string(linkData) != config.uriText || after.Status != "ok" || after.Rollback != "relay_tcp_yaml_rollback:"+entry.ID {
		t.Fatal("bad params after repair")
	}

	// 同一文件再次修复（例如面板 SNI 再次变化）时不能覆盖首次备份，回滚必须回到最初的 old.test。
	local.inbounds[0].Stream = json.RawMessage(`{"security":"reality","realitySettings":{"serverNames":["lab2.test"],"shortIds":["01"]}}`)
	edits2, err := relayYAMLEdits(entry, local)
	if err != nil || len(edits2) != 2 {
		t.Fatalf("expected second repair edits, got %d, %v", len(edits2), err)
	}
	if err := applyConfigEdits(local.outDir, finding.Fix, edits2); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || !strings.Contains(string(data), "lab2.test") {
		t.Fatal("second repair did not update YAML")
	}
	if err := RunFix(nil, &ServerInfo{IP: entry.LandingIP}, local.outDir, after.Rollback, nil); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(path)
	linkData, linkErr = os.ReadFile(linkPath)
	if err != nil || linkErr != nil || string(data) != brokenYAML || string(linkData) != brokenLink {
		t.Fatal("rollback did not restore original pre-first-repair files")
	}
	if restored := relayYAMLFinding(entry, local); restored.Rollback != "" {
		t.Fatalf("expected empty Rollback after rollback, got %+v", restored)
	}
}

func TestRelayRenumberedClones(t *testing.T) {
	app, _ := relayTestApp(t)
	entry := tcpTestEntry()
	if err := saveRelays([]Relay{entry}); err != nil {
		t.Fatal(err)
	}
	local := &doctor{outDir: app.sess.outDir, clients: []PClient{
		{Email: "a", Comment: "同名", Enable: true, UUID: randHex(16)},
		{Email: "b", Comment: "同名", Enable: true, UUID: randHex(16)},
	}, inbounds: []Inbound{{ID: 1, Port: 443, Enable: true, Protocol: "vless", Stream: json.RawMessage(`{"security":"reality","realitySettings":{"serverNames":["lab.test"],"shortIds":["01"]}}`)}}}
	configs := renderConfigs(local.clients, local.inbounds, entry.LandingIP, local.outDir)
	for index, config := range configs {
		for suffix, text := range map[string]string{".yaml": config.clashYAML, "_分享链接.txt": config.uriText} {
			broken := strings.ReplaceAll(text, "10443", "1443")
			broken = strings.Replace(broken, local.clients[index].UUID, "old-id", 1)
			broken = strings.Replace(broken, "lab.test", "old.test", 1)
			if err := os.WriteFile(config.basePath+suffix, []byte(broken), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	changes, err := relayYAMLEdits(entry, local)
	if err != nil || len(changes) != 4 {
		t.Fatalf("expected two YAML and two link edits, got %d, %v", len(changes), err)
	}
	for _, change := range changes {
		for _, config := range configs {
			if !strings.HasPrefix(change.Name, filepath.Base(config.basePath)+".") && !strings.HasPrefix(change.Name, filepath.Base(config.basePath)+"_") {
				continue
			}
			if strings.HasSuffix(change.Name, ".yaml") {
				if !sameClashConfig(change.After, strings.ReplaceAll(config.clashYAML, "Reality-10443", "Reality-1443")) {
					t.Fatal("wrong clone or changed unrelated YAML")
				}
			} else if change.After != strings.ReplaceAll(config.uriText, "Reality-10443", "Reality-1443") {
				t.Fatal("wrong share link")
			}
		}
	}

	// 同中转 IP 存在两个不同端口记录时，按 server + port 仅匹配并修复对应中转，不改动另一条。
	second := entry
	second.ID = "tcp-test-2"
	second.Name = "虚拟中转2"
	second.Ports = RelayPorts{12443, 19443, 12443}
	if err := saveRelays([]Relay{entry, second}); err != nil {
		t.Fatal(err)
	}
	sharedDir := t.TempDir()
	sharedLocal := &doctor{outDir: sharedDir, clients: local.clients[:1], inbounds: local.inbounds}
	sharedCfg := renderConfigs(sharedLocal.clients, sharedLocal.inbounds, entry.LandingIP, sharedDir)[0]
	brokenShared := strings.ReplaceAll(sharedCfg.clashYAML, "lab.test", "old.test")
	if err := os.WriteFile(filepath.Join(sharedDir, "自定义合并.yaml"), []byte(brokenShared), 0600); err != nil {
		t.Fatal(err)
	}
	sharedEdits, err := relayYAMLEdits(entry, sharedLocal)
	if err != nil || len(sharedEdits) != 1 {
		t.Fatalf("expected 1 edit for shared host relay, got %d, %v", len(sharedEdits), err)
	}
	if !strings.Contains(sharedEdits[0].After, "port: 10443") || strings.Count(sharedEdits[0].After, "lab.test") != 1 || strings.Count(sharedEdits[0].After, "old.test") < 1 {
		t.Fatalf("shared host edit touched wrong relay port:\n%s", sharedEdits[0].After)
	}
}

func (relayPanel) RunStdin(_ string, script string) (string, error) {
	var result string
	switch {
	case strings.Contains(script, "/clients/list"):
		result = `[{"enable":true,"email":"line1","comment":"日本"}]`
	case strings.Contains(script, "/inbounds/list"):
		result = `[{"id":1,"enable":true,"protocol":"hysteria","port":8443},{"id":2,"enable":true,"protocol":"hysteria","port":443},{"id":3,"enable":true,"protocol":"vless","port":443,"streamSettings":{"security":"reality"}}]`
	default:
		return "", errors.New("unexpected panel operation")
	}
	return `{"success":true,"obj":` + result + "}\n__HTTP__200", nil
}

func relayTestApp(t *testing.T) (*App, *fakeRelaySSH) {
	t.Helper()
	testExeDirSafe(t)
	for _, path := range []string{relayPath(), knownHostsPath(), recentPath()} {
		original, err := os.ReadFile(path)
		if err == nil {
			t.Cleanup(func() { _ = os.WriteFile(path, original, 0600) })
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		} else if errors.Is(err, os.ErrNotExist) {
			t.Cleanup(func() { _ = os.Remove(path) })
		} else {
			t.Fatal(err)
		}
	}
	mock := &fakeRelaySSH{}
	oldDial, oldLookup, oldTCP := relayDial, lookupRelayCountry, relayLocalTCP
	t.Cleanup(func() { relayDial, lookupRelayCountry, relayLocalTCP = oldDial, oldLookup, oldTCP })
	lookupRelayCountry = func(string) string { return "CN" }
	relayLocalTCP = func(host string, port int) bool { mock.localChecks++; return host == testRelayHost && port > 0 }
	relayDial = func(login RelayLogin, confirm func(string) bool) (relayConn, error) {
		if mock.offline {
			return nil, errors.New("offline")
		}
		if knownRelayFingerprint(login.IP) == "" {
			if !confirm(testFingerprint) {
				return nil, errors.New("你取消了连接")
			}
			if err := os.WriteFile(knownHostsPath(), []byte(login.IP+" "+testFingerprint+"\n"), 0600); err != nil {
				return nil, err
			}
		}
		if login.Password == "" && login.KeyPEM == "" {
			return nil, errors.New("missing credentials")
		}
		mock.auth++
		return mock, nil
	}
	sess := &session{remote: &Remote{}, info: &ServerInfo{IP: testLanding, HasXUI: true}, outDir: t.TempDir()}
	app := &App{sess: sess, panelSess: sess, panel: &Panel{Remote: relayPanel{}, tok: &panelToken{}}}
	return app, mock
}

func callRelay(t *testing.T, app *App, endpoint string, body any) map[string]any {
	t.Helper()
	handler := map[string]http.HandlerFunc{"list": app.apiRelayList, "probe": app.apiRelayProbe, "add": app.apiRelayAdd, "delete": app.apiRelayDelete, "check": app.apiRelayCheck}[endpoint]
	method := http.MethodPost
	if endpoint == "list" {
		method = http.MethodGet
	}
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	handler(response, httptest.NewRequest(method, "/api/relay/"+endpoint, strings.NewReader(string(data))))
	var result map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func runRelayJob(t *testing.T, app *App, endpoint string, body any, wantErr string) *Job {
	t.Helper()
	if reply := callRelay(t, app, endpoint, body); reply["ok"] != true {
		t.Fatalf("%s: %v", endpoint, reply)
	}
	waitFor(t, 6*time.Second, "relay job", func() bool { return !app.running() })
	job := app.job
	if job.Kind != "relay_"+endpoint || (wantErr == "" && job.Err != "") || !strings.Contains(job.Err, wantErr) {
		t.Fatalf("%s: %s", job.Kind, job.Err)
	}
	return job
}

func relayTestInput() relayRequest {
	return relayRequest{RelayLogin: RelayLogin{IP: testRelayHost, Port: "22", User: "root", Password: randHex(8), Fingerprint: testFingerprint}, Name: "香港", Country: "HK", Ports: RelayPorts{10443, 18443, 10443}, Remember: true}
}

func TestRelayFingerprintAndContract(t *testing.T) {
	app, mock := relayTestApp(t)
	for _, endpoint := range []string{"list", "probe", "add", "check", "delete"} {
		if response := callRelay(t, &App{}, endpoint, nil); response["ok"] != false || response["error"] == nil {
			t.Fatal(endpoint, response)
		}
	}
	app.sess.info.HasXUI = false
	if response := callRelay(t, app, "list", nil); response["landing"].(map[string]any)["ready"] != false || len(response["relays"].([]any)) != 0 {
		t.Fatal(response)
	}
	if response := callRelay(t, app, "add", relayTestInput()); response["ok"] != false {
		t.Fatal(response)
	}
	app.sess.info.HasXUI = true
	req := relayTestInput()
	req.Fingerprint = ""
	for _, endpoint := range []string{"probe", "add"} {
		if response := callRelay(t, app, endpoint, req); response["needFingerprint"] != testFingerprint || response["ok"] != false {
			t.Fatal(response)
		}
	}
	req.Fingerprint = "SHA256:other"
	if response := callRelay(t, app, "probe", req); response["ok"] != false || response["error"] == nil {
		t.Fatal(response)
	}
	if mock.auth != 0 || len(mock.scripts) != 0 || app.job != nil || knownRelayFingerprint(testRelayHost) != "" {
		t.Fatal("unconfirmed host authenticated")
	}
	req.Fingerprint = testFingerprint
	mock.listeners = "tcp 22\ntcp 22\nudp 8080\n"
	response := callRelay(t, app, "probe", req)
	if response["ok"] != true || response["firewall"] != "vpsfw" || response["country"] != "CN" || response["flag"] != "🇨🇳" || response["hasNft"] != true || response["saved"] != false || response["sshPort"] != float64(22) || fmt.Sprint(response["busyTCP"]) != "[22]" || fmt.Sprint(response["busyUDP"]) != "[8080]" || mock.closes != 1 {
		t.Fatal(response)
	}
	req.Fingerprint = "SHA256:changed"
	if response := callRelay(t, app, "probe", req); response["ok"] != false || mock.auth != 1 {
		t.Fatal("known fingerprint mismatch accepted")
	}
	if err := app.startJob("other", nil, func(*Job) error { return nil }); err != nil {
		t.Fatal(err)
	}
	waitFor(t, time.Second, "other job", func() bool { return !app.running() })
	if ports, ok := app.job.snapshot()["openPorts"].([]any); !ok || len(ports) != 0 {
		t.Fatal("openPorts should be []")
	}
}

func TestRelayLifecycleAndConfig(t *testing.T) {
	app, mock := relayTestApp(t)
	mainSession := app.sess
	mock.missingNft = true
	req := relayTestInput()
	job := runRelayJob(t, app, "add", req, "")
	if !slices.Equal(job.OpenPorts, req.Ports.entries()) || len(job.Files) != 1 || len(job.Steps) != 6 || job.Step != 6 {
		t.Fatal("add job incomplete")
	}
	for _, needle := range []string{"tcp dport 10443 dnat to 198.51.100.12:443", "udp dport 18443 dnat to 198.51.100.12:8443", "udp dport 10443 dnat to 198.51.100.12:443", "table ip ydm_relay", "chain forward", "hook forward", "ct status dnat", "masquerade"} {
		if !strings.Contains(mock.rules, needle) {
			t.Errorf("missing %s", needle)
		}
	}
	yaml, err := os.ReadFile(job.Files[0])
	if err != nil {
		t.Fatal(err)
	}
	links, err := os.ReadFile(strings.TrimSuffix(job.Files[0], ".yaml") + "_分享链接.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, port := range []string{"10443", "18443"} {
		if !strings.Contains(string(yaml), "server: "+testRelayHost+"\n    port: "+port) || !strings.Contains(string(links), "@"+testRelayHost+":"+port) {
			t.Fatal("missing mapped port", port)
		}
	}
	_, fallback, _ := strings.Cut(string(yaml), "type: fallback")
	if !strings.Contains(fallback, "🇭🇰 中转·香港") || strings.Index(fallback, "中转") >= strings.Index(fallback, "直连") || strings.Count(string(links), "@"+testLanding+":") != 3 {
		t.Fatal("missing direct fallback or incorrect order")
	}
	data, err := os.ReadFile(relayPath())
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{req.Password, "password", "keyPEM", "keyPass", "saved", "secret"} {
		if strings.Contains(string(data), forbidden) {
			t.Fatal("sensitive or computed field persisted")
		}
	}
	listed := callRelay(t, app, "list", nil)["relays"].([]any)[0].(map[string]any)
	if listed["saved"] != true || listed["landingIP"] != testLanding || listed["relayIP"] != testRelayHost || listed["flag"] != "🇭🇰" {
		t.Fatal(listed)
	}
	id := map[string]any{"id": listed["id"]}
	req.Password, req.Fingerprint, req.Saved = "", "", true
	original := mock.rules
	runRelayJob(t, app, "add", req, "")
	records, err := loadRelays()
	if err != nil || len(records) != 1 || records[0].ID != listed["id"] || mock.rules != original || mock.installs != 1 {
		t.Fatal("not idempotent")
	}
	job = runRelayJob(t, app, "check", id, "")
	if len(job.Report) != 10 || job.Report[3].Status != "info" || mock.localChecks != 3 {
		t.Fatal(job.Report)
	}
	for _, finding := range job.Report {
		if finding.Group != "中转线路" || finding.Fix != "" {
			t.Fatal(finding)
		}
	}
	mock.broken = true
	job = runRelayJob(t, app, "check", struct{}{}, "")
	fix := "relay_rules:" + records[0].ID
	if job.Report[0].Fix != fix || job.Report[1].Fix != fix || job.Report[2].Status != "bad" {
		t.Fatal(job.Report)
	}
	if RunFix(nil, &ServerInfo{IP: "198.51.100.99"}, "", fix, nil) == nil {
		t.Fatal("cross-landing fix accepted")
	}
	mock.rules = ""
	if err := RunFix(nil, app.sess.info, "", fix, nil); err != nil || mock.rules != original {
		t.Fatalf("repair failed: %v", err)
	}
	job = runRelayJob(t, app, "delete", id, "")
	if len(job.Steps) != 3 || len(job.Files) != 1 || mock.rules != "" || mock.auth != mock.closes || app.sess != mainSession || mainSession.remote.closed {
		t.Fatal("bad cleanup or main session modified")
	}
	yaml, err = os.ReadFile(job.Files[0])
	if err != nil || strings.Contains(string(yaml), testRelayHost) || strings.Contains(string(yaml), "中转") {
		t.Fatal("relay still in config")
	}
	scripts := strings.Join(mock.scripts, "\n")
	for _, needle := range []string{"sysctl -w net.ipv4.ip_forward=1", "/etc/sysctl.d/99-ydm-relay.conf", "systemctl enable --now ydm-relay.service", "nft -f /etc/ydm-relay.nft", "systemctl disable --now ydm-relay.service", "nft delete table ip ydm_relay", "rm -f /etc/ydm-relay.nft /etc/ydm-relay-iptables.sh /etc/systemd/system/ydm-relay.service"} {
		if !strings.Contains(scripts, needle) {
			t.Error(needle)
		}
	}
	if regexp.MustCompile(`(?i)://|\b[a-z0-9-]+\.(com|org|net|io|cn|dev|co|me|xyz)\b|curl |wget |flush ruleset|delete table inet|/etc/nftables\.conf`).MatchString(scripts) {
		t.Fatal("external site or unrelated firewall operation in relay commands")
	}
}

func TestRelayRejectsConflicts(t *testing.T) {
	app, mock := relayTestApp(t)
	req := relayTestInput()
	for _, ports := range []RelayPorts{{0, 8443, 443}, {65536, 8443, 443}, {443, 443, 443}, {22, 8443, 443}, {443, 22, 443}} {
		req.Ports = ports
		if response := callRelay(t, app, "add", req); response["ok"] != false || response["error"] == nil {
			t.Fatal("accepted invalid ports", ports)
		}
	}
	if mock.auth != 0 {
		t.Fatal("invalid request reached SSH")
	}
	req = relayTestInput()
	for _, listener := range []string{"tcp 10443", "udp 10443", "udp 18443"} {
		mock.listeners = listener
		runRelayJob(t, app, "add", req, "监听")
	}
	mock.listeners = ""
	req.Port = "2222"
	req.Ports.TCP443 = 22
	runRelayJob(t, app, "add", req, "SSH 端口")
	req = relayTestInput()
	other := Relay{ID: "other", RelayIP: testRelayHost, RelaySSHPort: "22", RelayUser: "root", LandingIP: "198.51.100.34", Ports: RelayPorts{30443, 38443, 30443}}
	if err := saveRelays([]Relay{other}); err != nil {
		t.Fatal(err)
	}
	for _, ports := range []RelayPorts{{30443, 8443, 443}, {443, 30443, 443}, {443, 8443, 38443}} {
		req.Ports = ports
		runRelayJob(t, app, "add", req, "其他落地机")
	}
	if mock.rules != "" || mock.closes != mock.auth {
		t.Fatal("rejected request changed rules or leaked connection")
	}
	if len(callRelay(t, app, "list", nil)["relays"].([]any)) != 0 {
		t.Fatal("cross-landing list")
	}
	runRelayJob(t, app, "delete", map[string]string{"id": other.ID}, "当前落地机没有")
	req = relayTestInput()
	runRelayJob(t, app, "add", req, "")
	if !strings.Contains(mock.rules, other.LandingIP) || !strings.Contains(mock.rules, testLanding) {
		t.Fatal("did not merge rules")
	}
	records, _ := loadRelays()
	runRelayJob(t, app, "delete", map[string]string{"id": records[1].ID}, "")
	if !strings.Contains(mock.rules, other.LandingIP) || strings.Contains(mock.rules, testLanding) || strings.Contains(strings.Join(mock.scripts, "\n"), "disable --now") {
		t.Fatal("deleted another landing's rules")
	}
}

func TestRelayFailuresAndOfflineDelete(t *testing.T) {
	app, mock := relayTestApp(t)
	mock.missingNft, mock.failInstall = true, true
	req := relayTestInput()
	job := runRelayJob(t, app, "add", req, relayInstallError)
	if job.Err != relayInstallError || mock.installs != 1 || mock.rules != "" {
		t.Fatal("incorrect install failure")
	}
	mock.failInstall, mock.failService = false, true
	runRelayJob(t, app, "add", req, "开机自动加载失败")
	if records, _ := loadRelays(); len(records) != 0 || mock.rules != "" {
		t.Fatal("rollback failed")
	}
	mock.failService = false
	req.Remember = false
	runRelayJob(t, app, "add", req, "")
	job = runRelayJob(t, app, "check", struct{}{}, "")
	if len(job.Report) != 1 || job.Report[0].Status != "info" || job.Report[0].Detail != "记住中转机的登录后才能检查" {
		t.Fatal(job.Report)
	}
	records, _ := loadRelays()
	recent := recentServer{IP: req.IP, User: req.User, Port: "22"}
	recent.setSecret(&savedLogin{Password: req.Password})
	saveRecent(recent, true)
	mock.offline = true
	job = runRelayJob(t, app, "delete", map[string]string{"id": records[0].ID}, "")
	log := strings.Join(job.Lines, "\n")
	if records, _ := loadRelays(); len(records) != 0 || !strings.Contains(log, "手动清理") || !strings.Contains(log, "nft delete table ip ydm_relay") || strings.Contains(log, testLanding) {
		t.Fatal("offline deletion did not leave safe cleanup instructions")
	}
}

func TestRelayDefaultPortsAndMergedConfig(t *testing.T) {
	app, mock := relayTestApp(t)
	request := map[string]any{"ip": testRelayHost, "port": 22, "keyPEM": randHex(32), "fingerprint": testFingerprint, "remember": true}
	job := runRelayJob(t, app, "add", request, "")
	if !slices.Equal(job.OpenPorts, []RelayPort{{"tcp", 443}, {"udp", 8443}, {"udp", 443}}) {
		t.Fatal(job.OpenPorts)
	}
	records, err := loadRelays()
	if err != nil || len(records) != 1 || records[0].Name != "中国" {
		t.Fatal("default relay missing")
	}
	if relayRulesPresent(records[0], strings.Replace(mock.rules, " masquerade", "", 1)) || relayRulesPresent(records[0], strings.Replace(mock.rules, "443 accept", "443 drop", 1)) {
		t.Fatal("partial rules reported healthy")
	}
	response := callRelay(t, app, "probe", map[string]any{"ip": testRelayHost, "saved": true})
	if response["ok"] != true || response["saved"] != true {
		t.Fatal(response)
	}
	clients := []PClient{{Enable: true, Email: "first"}, {Enable: true, Email: "second"}}
	inbounds := []Inbound{{ID: 1, Enable: true, Protocol: "hysteria", Port: 8443}, {ID: 2, Enable: true, Protocol: "hysteria", Port: 9443}}
	merged := mergedConfigs(clients, inbounds, testLanding, app.sess.outDir, nil)
	if len(merged) != 1 || strings.Count(merged[0].clashYAML, "server: "+testRelayHost) != 2 || strings.Count(merged[0].clashYAML, "server: "+testLanding) != 4 {
		t.Fatal("unexpected merged endpoints")
	}
	for _, client := range clients {
		lines := BuildLines(client, inbounds, testLanding, client.Email)
		if len(lines) != 3 || !strings.Contains(lines[0].Name, "中转") || !strings.Contains(lines[1].Name, "直连") || !strings.Contains(lines[2].Name, "直连") {
			t.Fatal("unsupported ports should remain direct only")
		}
	}
}

func relaySimBash(t *testing.T) string {
	t.Helper()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("Git Bash unavailable")
	}
	// git.exe 可能在 Git\cmd、Git\bin 或 Git\ucrt64\bin（mingw64\bin）下，逐级向上找 Git\bin\bash.exe。
	for dir := filepath.Dir(git); ; dir = filepath.Dir(dir) {
		bash := filepath.Join(dir, "bin", "bash.exe")
		if _, err := os.Stat(bash); err == nil {
			return bash
		}
		if filepath.Dir(dir) == dir {
			break
		}
	}
	t.Skip("Git Bash unavailable")
	return ""
}

const relaySimStubs = `set -e
function sysctl { echo "$*" >> actions; }
function systemctl { echo "$*" >> actions; }
function nft {
  case "$1" in
    -c) test -s "$3";;
    -f) cp "$2" active;;
    list) test -s active;;
    delete) rm -f active;;
  esac
}
function ufw {
  if [ "$1" = status ]; then echo "Status: $status"; return; fi
  if [ "$1" = show ]; then cat added 2>/dev/null || true; return; fi
  echo "$*" >> actions
  if [ "$2" = allow ]; then echo "comment '${10}'" >> added; fi
}
function firewall-cmd {
  case "$*" in
    *--query-rich-rule*) grep -Fqx -- "${*/*--query-rich-rule=/}" rich 2>/dev/null;;
    *--add-rich-rule*) echo "${*/*--add-rich-rule=/}" >> rich; echo "$*" >> actions;;
    *--remove-rich-rule*) echo "$*" >> actions;;
  esac
}
`

// relaySimIPT 模拟 iptables：ipt_policy 是 FORWARD 默认策略，ipt_<链> 保存该链的规则（iptables -S 格式）。
// 只有 ipt_DOCKER-USER 存在时才有 DOCKER-USER 链。导出给 bash 子进程使用。
const relaySimIPT = `function iptables {
  [ "$1" = -w ] || return 9
  shift
  case "$1" in
    -S)
      if [ "$2" = FORWARD ]; then echo "-P FORWARD $(cat ipt_policy)"; cat ipt_FORWARD 2>/dev/null || true
      elif [ "$2" = DOCKER-USER ] && [ -f ipt_DOCKER-USER ]; then echo "-N DOCKER-USER"; cat ipt_DOCKER-USER
      else return 1; fi;;
    -I)
      local chain=$2; shift 3
      { echo "-A $chain $*"; cat "ipt_$chain" 2>/dev/null || true; } > ipt_tmp; mv ipt_tmp "ipt_$chain";;
    -D)
      local chain=$2; shift 2; local line="-A $chain $*"
      grep -qxF -- "$line" "ipt_$chain" || return 1
      awk -v l="$line" '!d && $0 == l { d = 1; next } 1' "ipt_$chain" > ipt_tmp; mv ipt_tmp "ipt_$chain";;
    *) return 9;;
  esac
}
export -f iptables
`

func TestRelayScriptSimulation(t *testing.T) {
	bash := relaySimBash(t)
	entry := Relay{ID: "test", RelayIP: testRelayHost, RelaySSHPort: "22", RelayUser: "root", LandingIP: testLanding, Ports: RelayPorts{443, 8443, 443}}
	mock := &fakeRelaySSH{}
	for range 2 {
		if err := writeRelayRules(mock, []Relay{entry}, nil, &entry, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeRelayRules(mock, nil, &entry, nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(mock.scripts) != 5 {
		t.Fatal("unexpected script count", len(mock.scripts))
	}
	boot := ""
	for _, line := range strings.Split(relayService, "\n") {
		if command, ok := strings.CutPrefix(line, "ExecStartPost="); ok {
			boot = strings.ReplaceAll(strings.Replace(command, "/bin/bash", "bash", 1), "/etc/", "fixture/")
		}
	}
	if boot == "" || !strings.Contains(relayService, "docker.service") {
		t.Fatal("iptables allowances are not restored at boot after Docker")
	}
	for _, mode := range []string{"none", "accept", "drop", "docker"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			for _, dir := range []string{"sysctl.d", "systemd/system"} {
				if err := os.MkdirAll(filepath.Join(root, "fixture", dir), 0700); err != nil {
					t.Fatal(err)
				}
			}
			write := func(name, content string) {
				if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			baseline := func() {
				if mode == "none" {
					return
				}
				write("ipt_FORWARD", "")
				if mode == "docker" {
					write("ipt_DOCKER-USER", "-A DOCKER-USER -j RETURN\n")
				}
			}
			stubs := relaySimStubs
			if mode != "none" {
				policy := "DROP"
				if mode == "accept" {
					policy = "ACCEPT"
				}
				write("ipt_policy", policy+"\n")
				baseline()
				stubs += relaySimIPT
			}
			run := func(script string) {
				t.Helper()
				cmd := exec.Command(bash, "--noprofile", "--norc", "-s")
				cmd.Dir = root
				cmd.Stdin = strings.NewReader(stubs + script + "\n")
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("%v %s", err, out)
				}
			}
			want := map[string]string{"drop": "FORWARD", "docker": "DOCKER-USER"}[mode]
			check := func(stage string, count int) {
				t.Helper()
				for _, chain := range []string{"FORWARD", "DOCKER-USER"} {
					data, _ := os.ReadFile(filepath.Join(root, "ipt_"+chain))
					expected := 0
					if chain == want {
						expected = count
					}
					if got := strings.Count(string(data), "--comment "+relayIPTTag+" "); got != expected {
						t.Fatalf("%s: %s has %d tagged rules, want %d\n%s", stage, chain, got, expected, data)
					}
					if chain == want && count > 0 {
						for _, rule := range []string{
							"-A " + chain + " -d " + testLanding + "/32 -p tcp -m tcp --dport 443 -m conntrack --ctstate DNAT --ctorigdstport 443 -m comment --comment " + relayIPTTag + " -j ACCEPT",
							"-A " + chain + " -d " + testLanding + "/32 -p udp -m udp --dport 8443 -m conntrack --ctstate DNAT --ctorigdstport 8443 -m comment --comment " + relayIPTTag + " -j ACCEPT",
							"-A " + chain + " -s " + testLanding + "/32 -p udp -m udp --sport 443 -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment " + relayIPTTag + " -j ACCEPT",
						} {
							if !strings.Contains(string(data), rule+"\n") {
								t.Fatalf("%s: missing %s", stage, rule)
							}
						}
					}
				}
			}
			for _, status := range []string{"active", "inactive"} {
				for index, script := range mock.scripts {
					run("status=" + status + "\n" + strings.ReplaceAll(script, "/etc/", "fixture/"))
					switch index {
					case 0, 2:
						check("add", 6)
					case 3:
						rules, err := os.ReadFile(filepath.Join(root, "active"))
						if err != nil || strings.Count(string(rules), "dnat to ") != 3 {
							t.Fatal("rules not installed exactly once")
						}
						baseline() // 重启后 iptables 规则丢失
						check("reboot", 0)
						run(boot)
						check("boot", 6)
					}
				}
				check("delete", 0)
				for _, path := range []string{"active", "fixture/ydm-relay.nft", "fixture/ydm-relay-iptables.sh", "fixture/systemd/system/ydm-relay.service", "fixture/sysctl.d/99-ydm-relay.conf"} {
					if _, err := os.Stat(filepath.Join(root, path)); !errors.Is(err, os.ErrNotExist) {
						t.Errorf("not cleaned up: %s", path)
					}
				}
			}
			if mode == "docker" {
				if data, _ := os.ReadFile(filepath.Join(root, "ipt_DOCKER-USER")); string(data) != "-A DOCKER-USER -j RETURN\n" {
					t.Fatalf("Docker rules changed: %q", data)
				}
			}
			if mode == "none" {
				if _, err := os.Stat(filepath.Join(root, "ipt_FORWARD")); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("iptables touched without iptables command")
				}
			}
			data, err := os.ReadFile(filepath.Join(root, "actions"))
			if err != nil {
				t.Fatal(err)
			}
			for _, action := range []string{"route allow", "route delete allow", "--add-rich-rule", "--remove-rich-rule"} {
				if !strings.Contains(string(data), action) {
					t.Errorf("missing %s", action)
				}
			}
		})
	}
}

func TestRelayDialErrorKeepsReason(t *testing.T) {
	app, _ := relayTestApp(t)
	req := relayTestInput()
	var dialErr error
	relayDial = func(RelayLogin, func(string) bool) (relayConn, error) { return nil, dialErr }
	for _, item := range []struct {
		err          error
		want, forbid string
	}{
		{errors.New("密码错误"), "密码错误", ""},
		{errors.New("ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password]"), "用户名或密码不对", ""},
		{errors.New("dial tcp " + testRelayHost + ":22: i/o timeout"), "超时", ""},
		{errors.New("私钥无法使用：x509: decryption password incorrect"), "私钥无法使用", ""},
		{fmt.Errorf("Process exited with status 1\nsudo: a password is required\n%s", req.Password), "免密 sudo", req.Password},
	} {
		dialErr = item.err
		response := callRelay(t, app, "probe", req)
		message, _ := response["error"].(string)
		if response["ok"] != false || !strings.HasPrefix(message, "连接中转机失败：") || !strings.Contains(message, item.want) || (item.forbid != "" && strings.Contains(message, item.forbid)) {
			t.Fatalf("%v -> %v", item.err, response)
		}
	}
	dialErr = errors.New("服务器 " + testRelayHost + " 的身份指纹和上次不一样！")
	if response := callRelay(t, app, "probe", req); response["error"] != "中转机身份指纹不一致，已停止连接" {
		t.Fatal(response)
	}
	if err := os.WriteFile(knownHostsPath(), []byte(testRelayHost+" "+testFingerprint+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dialErr = errors.New("密码错误")
	runRelayJob(t, app, "add", req, "连接中转机失败：密码错误")
}

func TestRelayRemoteOutputInErrors(t *testing.T) {
	app, mock := relayTestApp(t)
	req := relayTestInput()
	token := "tok" + randHex(8)
	mock.failRules = true
	mock.remoteOut = "first line\nnft: /etc/ydm-relay.nft:3:5-9: Error: syntax error\nXUI_API_TOKEN=" + token + "\npw " + req.Password + "\nError: Could not process rule: No such file or directory\n"
	job := runRelayJob(t, app, "add", req, "更新中转机转发规则失败")
	log := strings.Join(job.Lines, "\n")
	for _, text := range []string{job.Err, log} {
		if !strings.Contains(text, "Could not process rule") || !strings.Contains(text, "syntax error") || strings.Contains(text, token) || strings.Contains(text, req.Password) {
			t.Fatalf("remote output missing or not redacted: %s", text)
		}
	}
	if !strings.Contains(log, "中转机输出") {
		t.Fatal(log)
	}
	mock.failRules, mock.failService = false, true
	mock.remoteOut = "Failed to enable unit: Unit file /etc/systemd/system/ydm-relay.service is masked.\n"
	job = runRelayJob(t, app, "add", req, "开机自动加载失败")
	if !strings.Contains(job.Err, "is masked") || !strings.Contains(strings.Join(job.Lines, "\n"), "is masked") {
		t.Fatal(job.Err)
	}
	if records, _ := loadRelays(); len(records) != 0 || mock.rules != "" {
		t.Fatal("rollback failed")
	}
	if got := relayRemoteTail("a\nb\n", errors.New("Process exited with status 1\na\nb")); got != "Process exited with status 1\na\nb" {
		t.Fatalf("duplicated output: %q", got)
	}
	if got := relayRemoteTail("x\r\n", errors.New("failed")); got != "x\nfailed" {
		t.Fatalf("unexpected tail: %q", got)
	}
}

func TestRelayDockerForwardDrop(t *testing.T) {
	for _, mode := range []string{"docker", "drop"} {
		t.Run(mode, func(t *testing.T) {
			app, mock := relayTestApp(t)
			mock.iptMode = mode
			chain := map[string]string{"drop": "FORWARD", "docker": "DOCKER-USER"}[mode]
			req := relayTestInput()
			runRelayJob(t, app, "add", req, "")
			tag := " -m comment --comment " + relayIPTTag + " -j ACCEPT"
			want := []string{
				"-A " + chain + " -d " + testLanding + "/32 -p tcp -m tcp --dport 443 -m conntrack --ctstate DNAT --ctorigdstport 10443" + tag,
				"-A " + chain + " -d " + testLanding + "/32 -p udp -m udp --dport 8443 -m conntrack --ctstate DNAT --ctorigdstport 18443" + tag,
				"-A " + chain + " -d " + testLanding + "/32 -p udp -m udp --dport 443 -m conntrack --ctstate DNAT --ctorigdstport 10443" + tag,
				"-A " + chain + " -s " + testLanding + "/32 -p tcp -m tcp --sport 443 -m conntrack --ctstate RELATED,ESTABLISHED" + tag,
				"-A " + chain + " -s " + testLanding + "/32 -p udp -m udp --sport 8443 -m conntrack --ctstate RELATED,ESTABLISHED" + tag,
				"-A " + chain + " -s " + testLanding + "/32 -p udp -m udp --sport 443 -m conntrack --ctstate RELATED,ESTABLISHED" + tag,
			}
			if !slices.Equal(slices.Sorted(slices.Values(mock.ipt)), slices.Sorted(slices.Values(want))) {
				t.Fatalf("unexpected iptables rules:\n%s", strings.Join(mock.ipt, "\n"))
			}
			req.Password, req.Fingerprint, req.Saved = "", "", true
			runRelayJob(t, app, "add", req, "")
			if len(mock.ipt) != len(want) {
				t.Fatal("iptables rules duplicated")
			}
			records, _ := loadRelays()
			id := map[string]any{"id": records[0].ID}
			if job := runRelayJob(t, app, "check", id, ""); job.Report[0].Status != "ok" {
				t.Fatal(job.Report)
			}
			mock.ipt = nil
			job := runRelayJob(t, app, "check", id, "")
			fix := "relay_rules:" + records[0].ID
			if job.Report[0].Status != "bad" || job.Report[0].Fix != fix || !strings.Contains(job.Report[0].Detail, "Docker") {
				t.Fatal(job.Report)
			}
			if err := RunFix(nil, app.sess.info, "", fix, nil); err != nil || len(mock.ipt) != len(want) {
				t.Fatalf("repair failed: %v", err)
			}
			runRelayJob(t, app, "delete", id, "")
			if len(mock.ipt) != 0 || mock.rules != "" {
				t.Fatal("iptables allowances not cleaned up")
			}
			scripts := strings.Join(mock.scripts, "\n")
			for _, needle := range []string{"bash " + relayIPTPath + " add", "bash " + relayIPTPath + " remove", "ExecStartPost=/bin/bash " + relayIPTPath + " add", "docker.service"} {
				if !strings.Contains(scripts, needle) {
					t.Error(needle)
				}
			}
			if regexp.MustCompile(`(?i)://|\b[a-z0-9-]+\.(com|org|net|io|cn|dev|co|me|xyz)\b|curl |wget |iptables -w -F|iptables -w -P`).MatchString(scripts) {
				t.Fatal("external site or unrelated firewall operation in relay commands")
			}
		})
	}
}

func TestRelaySecretMatchesPort(t *testing.T) {
	app, _ := relayTestApp(t)
	var used []string
	dial := relayDial
	relayDial = func(login RelayLogin, confirm func(string) bool) (relayConn, error) {
		used = append(used, string(login.Port)+"/"+login.Password)
		return dial(login, confirm)
	}
	passA, passB := "a"+randHex(8), "b"+randHex(8)
	first := recentServer{IP: testRelayHost, Port: "2222", User: "root"}
	first.setSecret(&savedLogin{Password: passA})
	second := recentServer{IP: testRelayHost, User: "root"}
	second.setSecret(&savedLogin{Password: passB})
	if first.Secret == "" || second.Secret == "" {
		t.Fatal("cannot encrypt test secret")
	}
	writeRecent([]recentServer{first, second})
	for port, want := range map[string]string{"22": passB, "022": passB, "2222": passA, "": passA, "2200": ""} {
		_, secret := relaySecret(testRelayHost, port, "root")
		if (want == "") != (secret == nil) || (secret != nil && secret.Password != want) {
			t.Fatalf("port %q matched wrong login", port)
		}
	}
	for port, want := range map[int]string{2222: passA, 22: passB} {
		response := callRelay(t, app, "probe", map[string]any{"ip": testRelayHost, "port": port, "saved": true, "fingerprint": testFingerprint})
		if response["ok"] != true || response["saved"] != true || used[len(used)-1] != fmt.Sprint(port)+"/"+want {
			t.Fatalf("port %d: %v %v", port, response, used)
		}
	}
	if response := callRelay(t, app, "probe", map[string]any{"ip": testRelayHost, "port": 2200, "saved": true, "fingerprint": testFingerprint}); response["error"] != errRelayMissingLogin.Error() {
		t.Fatal(response)
	}
	for port, saved := range map[string]bool{"2200": false, "2222": true} {
		record := Relay{ID: "r" + port, Name: "测试", RelayIP: testRelayHost, RelaySSHPort: port, RelayUser: "root", LandingIP: testLanding, Ports: RelayPorts{10443, 18443, 10443}}
		if err := saveRelays([]Relay{record}); err != nil {
			t.Fatal(err)
		}
		if listed := callRelay(t, app, "list", nil)["relays"].([]any)[0].(map[string]any); listed["saved"] != saved {
			t.Fatalf("port %s: %v", port, listed)
		}
	}
}
