package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

type multiClonePanelMock struct {
	t        *testing.T
	xray     map[string]any
	bases    []PClient
	clones   map[string]*PClient
	order    []string
	restarts int
}

func (m *multiClonePanelMock) RunStdin(input, script string) (string, error) {
	body := strings.SplitN(input, "\n", 3)[2]
	var result any
	switch {
	case strings.Contains(script, "/clients/list"):
		rows := make([]any, 0, len(m.bases)+len(m.order))
		for _, base := range m.bases {
			rows = append(rows, base)
		}
		for _, email := range m.order {
			c, ok := m.clones[email]
			if !ok {
				continue
			}
			cp := *c
			traffic := map[string]int64{"up": cp.Up, "down": cp.Down}
			cp.Up, cp.Down = 0, 0
			rows = append(rows, struct {
				PClient
				Traffic map[string]int64 `json:"traffic"`
			}{cp, traffic})
		}
		result = rows
	case strings.Contains(script, "/inbounds/list"):
		result = json.RawMessage(`[{"id":1,"enable":true,"protocol":"vless","port":443,"streamSettings":{"security":"reality","realitySettings":{"serverNames":["lab.test"],"shortIds":["01"],"settings":{"publicKey":"mockPubKey01","fingerprint":"chrome"}}}},{"id":2,"enable":true,"protocol":"hysteria","port":8443}]`)
	case strings.Contains(script, "/xray/update"):
		values, err := url.ParseQuery(body)
		if err != nil {
			return "", err
		}
		var next map[string]any
		if err := json.Unmarshal([]byte(values.Get("xraySetting")), &next); err != nil {
			return "", err
		}
		m.xray = next
	case strings.Contains(script, "/xray/"):
		result = map[string]any{"xraySetting": m.xray}
	case strings.Contains(script, "/server/restartXrayService"):
		m.restarts++
	case strings.Contains(script, "/server/status"):
		result = map[string]any{"xray": map[string]any{"state": "running"}}
	case strings.Contains(script, "/clients/add"):
		var payload struct {
			Client     PClient
			InboundIDs []int
		}
		if err := json.Unmarshal([]byte(body), &payload); err != nil {
			return "", err
		}
		for _, base := range m.bases {
			if payload.Client.Email == base.Email {
				m.t.Fatalf("attempted to overwrite base client %s", base.Email)
			}
		}
		c := payload.Client
		c.InboundIDs = payload.InboundIDs
		c.UUID = randHex(16)
		c.ID = "10"
		c.Auth = randHex(12)
		m.clones[c.Email] = &c
		m.order = append(m.order, c.Email)
	case strings.Contains(script, "/clients/update/"):
		email := script[strings.Index(script, "/clients/update/")+len("/clients/update/"):]
		email, _, _ = strings.Cut(email, "'")
		email, _, _ = strings.Cut(email, "\"")
		email = strings.TrimSpace(email)
		for _, base := range m.bases {
			if email == base.Email {
				m.t.Fatalf("attempted to modify existing base client %s", email)
			}
		}
		target, ok := m.clones[email]
		if !ok {
			m.t.Fatalf("update unknown clone %s", email)
		}
		if err := json.Unmarshal([]byte(body), target); err != nil {
			return "", err
		}
	case strings.Contains(script, "/clients/resetTraffic/"):
		for email, c := range m.clones {
			if strings.Contains(script, "/clients/resetTraffic/"+email) {
				c.Up, c.Down = 0, 0
			}
		}
	case strings.Contains(script, "/clients/del/"):
		for _, base := range m.bases {
			if strings.Contains(script, "/clients/del/"+base.Email) {
				m.t.Fatalf("attempted to delete existing base client %s", base.Email)
			}
		}
		for email := range m.clones {
			if strings.Contains(script, "/clients/del/"+email) {
				delete(m.clones, email)
			}
		}
	default:
		m.t.Fatalf("unexpected panel script: %s", script)
	}
	data, _ := json.Marshal(map[string]any{"success": true, "obj": result})
	return string(data) + "\n__HTTP__200", nil
}

type v32TestEnv struct {
	app        *App
	mock       *multiClonePanelMock
	outputRoot string
	clonePath  string
}

func newV32TestEnv(t *testing.T) *v32TestEnv {
	t.Helper()
	root := t.TempDir()
	outRoot := filepath.Join(root, "输出")
	cloneFile := filepath.Join(root, "克隆.json")
	relayFile := filepath.Join(root, "中转.json")

	oldRelay := relayStorePath
	oldOut := outputRootDir
	oldClone := cloneStorePath
	relayStorePath = relayFile
	outputRootDir = func() string { return outRoot }
	cloneStorePath = func() string { return cloneFile }
	t.Cleanup(func() {
		relayStorePath = oldRelay
		outputRootDir = oldOut
		cloneStorePath = oldClone
	})

	relays := []Relay{
		{
			ID: "r-us", Name: "美国", RelayIP: "203.0.113.21", RelaySSHPort: "22", RelayUser: "root",
			Country: "US", Flag: "🇺🇸", LandingIP: "203.0.113.10",
			Ports: RelayPorts{TCP443: 1443, UDP8443: 18443, UDP443: 2443},
		},
		{
			ID: "r-jp", Name: "日本", RelayIP: "203.0.113.22", RelaySSHPort: "22", RelayUser: "root",
			Country: "JP", Flag: "🇯🇵", LandingIP: "203.0.113.10",
			Ports: RelayPorts{TCP443: 3443, UDP8443: 38443, UDP443: 4443},
		},
		{
			ID: "r-other", Name: "其他落地", RelayIP: "203.0.113.25", RelaySSHPort: "22", RelayUser: "root",
			Country: "SG", Flag: "🇸🇬", LandingIP: "203.0.113.99",
			Ports: RelayPorts{TCP443: 5443, UDP8443: 58443, UDP443: 6443},
		},
	}
	if err := saveRelays(relays); err != nil {
		t.Fatal(err)
	}

	mock := &multiClonePanelMock{
		t: t,
		bases: []PClient{
			{Email: "base", Comment: "🇺🇸 美国住宅", Enable: true, Flow: "xtls-rprx-vision", InboundIDs: []int{1, 2}},
			{Email: "VPS", Comment: "VPS直连", Enable: true, Flow: "xtls-rprx-vision", InboundIDs: []int{1, 2}},
			{Email: "home", Comment: "回国专线[CN]", Enable: true, Flow: "xtls-rprx-vision", InboundIDs: []int{1, 2}},
		},
		clones: map[string]*PClient{},
		xray:   asObj(`{"routing":{"rules":[{"user":["base"],"outboundTag":"res-us"}]},"outbounds":[{"tag":"res-us"}]}`),
	}
	sess := &session{
		remote: &Remote{},
		info:   &ServerInfo{IP: "203.0.113.10", HasXUI: true},
		outDir: filepath.Join(outRoot, "203.0.113.10"),
	}
	panel := &Panel{Remote: mock, tok: &panelToken{}}
	app := &App{token: "mock-test-token", sess: sess, panelSess: sess, panel: panel}
	return &v32TestEnv{app: app, mock: mock, outputRoot: outRoot, clonePath: cloneFile}
}

type parsedClashDoc struct {
	IPv6            *bool  `yaml:"ipv6"`
	FindProcessMode string `yaml:"find-process-mode"`
	GeodataMode     bool   `yaml:"geodata-mode"`
	Sniffer         struct {
		Enable bool `yaml:"enable"`
	} `yaml:"sniffer"`
	Tun struct {
		Enable              bool     `yaml:"enable"`
		Stack               string   `yaml:"stack"`
		AutoRoute           bool     `yaml:"auto-route"`
		StrictRoute         bool     `yaml:"strict-route"`
		AutoDetectInterface bool     `yaml:"auto-detect-interface"`
		DNSHijack           []string `yaml:"dns-hijack"`
	} `yaml:"tun"`
	DNS struct {
		Enable            bool           `yaml:"enable"`
		IPv6              *bool          `yaml:"ipv6"`
		EnhancedMode      string         `yaml:"enhanced-mode"`
		RespectRules      bool           `yaml:"respect-rules"`
		DefaultNameserver []string       `yaml:"default-nameserver"`
		ProxyServerNS     []string       `yaml:"proxy-server-nameserver"`
		Nameserver        []string       `yaml:"nameserver"`
		Fallback          []string       `yaml:"fallback"`
		NameserverPolicy  map[string]any `yaml:"nameserver-policy"`
	} `yaml:"dns"`
	Proxies []struct {
		Name        string         `yaml:"name"`
		Type        string         `yaml:"type"`
		Server      string         `yaml:"server"`
		Port        int            `yaml:"port"`
		RealityOpts map[string]any `yaml:"reality-opts"`
	} `yaml:"proxies"`
	ProxyGroups []struct {
		Name    string   `yaml:"name"`
		Type    string   `yaml:"type"`
		Proxies []string `yaml:"proxies"`
		URL     string   `yaml:"url"`
	} `yaml:"proxy-groups"`
	Rules []string `yaml:"rules"`
}

func postJSON(t *testing.T, handler http.HandlerFunc, path, payload string) map[string]any {
	t.Helper()
	rec := httptest.NewRecorder()
	handler(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(payload)))
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("POST %s returned invalid JSON %q: %v", path, rec.Body.String(), err)
	}
	return resp
}

func TestCloneRoutesYAMLAndFileReadWhitelist(t *testing.T) {
	env := newV32TestEnv(t)

	type endpoint struct {
		server string
		port   int
	}
	cases := []struct {
		name               string
		payload            string
		wantEndpoints      []endpoint
		wantStoredRoutes   []string
		wantFallbackDirect bool
		wantRouteLabels    []string
	}{
		{
			name:    "single_relay",
			payload: `{"baseLine":"VPS","name":"单中转","routes":["r-us"],"hardened":true}`,
			wantEndpoints: []endpoint{
				{"203.0.113.21", 18443},
				{"203.0.113.21", 1443},
			},
			wantStoredRoutes:   []string{"r-us"},
			wantFallbackDirect: false,
			wantRouteLabels:    []string{"中转·美国"},
		},
		{
			name:    "multi_relay_dedup",
			payload: `{"baseLine":"VPS","name":"双中转","routes":["r-us","r-jp","r-us"],"hardened":true}`,
			wantEndpoints: []endpoint{
				{"203.0.113.21", 18443},
				{"203.0.113.21", 1443},
				{"203.0.113.22", 38443},
				{"203.0.113.22", 3443},
			},
			wantStoredRoutes:   []string{"r-us", "r-jp"},
			wantFallbackDirect: false,
			wantRouteLabels:    []string{"中转·美国", "中转·日本"},
		},
		{
			name:    "direct_only",
			payload: `{"baseLine":"VPS","name":"仅直连","routes":["direct"],"hardened":false}`,
			wantEndpoints: []endpoint{
				{"203.0.113.10", 8443},
				{"203.0.113.10", 443},
			},
			wantStoredRoutes:   []string{"direct"},
			wantFallbackDirect: false,
			wantRouteLabels:    []string{"直连"},
		},
		{
			name:    "relay_with_fallback_direct",
			payload: `{"baseLine":"VPS","name":"中转加兜底","routes":["r-jp"],"fallbackDirect":true,"hardened":true}`,
			wantEndpoints: []endpoint{
				{"203.0.113.22", 38443},
				{"203.0.113.22", 3443},
				{"203.0.113.10", 8443},
				{"203.0.113.10", 443},
			},
			wantStoredRoutes:   []string{"r-jp"},
			wantFallbackDirect: true,
			wantRouteLabels:    []string{"中转·日本"},
		},
		{
			name:    "explicit_relay_and_direct_routes",
			payload: `{"baseLine":"VPS","name":"显式中转加直连","routes":["r-us","direct"],"fallbackDirect":false,"hardened":false}`,
			wantEndpoints: []endpoint{
				{"203.0.113.21", 18443},
				{"203.0.113.21", 1443},
				{"203.0.113.10", 8443},
				{"203.0.113.10", 443},
			},
			wantStoredRoutes:   []string{"r-us", "direct"},
			wantFallbackDirect: false,
			wantRouteLabels:    []string{"中转·美国", "直连"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := postJSON(t, env.app.cloneHandler("add"), "/api/clone/add", tc.payload)
			if resp["ok"] != true {
				t.Fatalf("add failed: %v", resp)
			}
			rawFiles, ok := resp["files"].([]any)
			if !ok || len(rawFiles) != 2 {
				t.Fatalf("expected 2 exported files, got: %v", resp["files"])
			}

			var yamlContent, uriContent string
			for idx, item := range rawFiles {
				fileObj := asObj(item)
				name := getStr(fileObj, "name")
				path := getStr(fileObj, "path")
				rel, err := filepath.Rel(env.outputRoot, path)
				if err != nil || !filepath.IsLocal(rel) {
					t.Fatalf("file path %q not inside output root %q", path, env.outputRoot)
				}
				if idx == 0 && !strings.HasSuffix(name, ".yaml") {
					t.Fatalf("expected .yaml file name, got %q", name)
				}
				if idx == 1 && !strings.HasSuffix(name, "_分享链接.txt") {
					t.Fatalf("expected _分享链接.txt file name, got %q", name)
				}
				// 验证必须能通过 /api/file/read 白名单读取
				pathJSON, _ := json.Marshal(path)
				readResp := postJSON(t, env.app.apiFileRead, "/api/file/read", `{"path":`+string(pathJSON)+`}`)
				if readResp["ok"] != true {
					t.Fatalf("/api/file/read rejected clone output file %q: %v", path, readResp)
				}
				if idx == 0 {
					yamlContent = getStr(readResp, "content")
				} else {
					uriContent = getStr(readResp, "content")
				}
			}

			var doc parsedClashDoc
			if err := yaml.Unmarshal([]byte(yamlContent), &doc); err != nil {
				t.Fatalf("YAML unmarshal failed: %v", err)
			}
			if len(doc.Proxies) != len(tc.wantEndpoints) {
				t.Fatalf("proxies count = %d, want %d; proxies=%+v", len(doc.Proxies), len(tc.wantEndpoints), doc.Proxies)
			}
			uriLines := strings.Split(strings.TrimSpace(uriContent), "\n")
			if len(uriLines) != len(tc.wantEndpoints) {
				t.Fatalf("URI count = %d, want %d", len(uriLines), len(tc.wantEndpoints))
			}
			for i, want := range tc.wantEndpoints {
				got := doc.Proxies[i]
				if got.Server != want.server || got.Port != want.port {
					t.Fatalf("proxy[%d] = %s:%d, want %s:%d", i, got.Server, got.Port, want.server, want.port)
				}
				if got.Type == "vless" && got.RealityOpts["support-x25519mlkem768"] != true {
					t.Fatalf("vless proxy[%d] missing support-x25519mlkem768", i)
				}
				parsedURI, err := url.Parse(uriLines[i])
				if err != nil || parsedURI.Hostname() != want.server || parsedURI.Port() != fmt.Sprint(want.port) {
					t.Fatalf("uri[%d] = %q, want %s:%d", i, uriLines[i], want.server, want.port)
				}
			}

			cloneObj := asObj(resp["clone"])
			if !slices.Equal(strList(cloneObj["routes"]), tc.wantStoredRoutes) {
				t.Fatalf("clone.routes = %v, want %v", cloneObj["routes"], tc.wantStoredRoutes)
			}
			if !slices.Equal(strList(cloneObj["routeLabels"]), tc.wantRouteLabels) {
				t.Fatalf("clone.routeLabels = %v, want %v", cloneObj["routeLabels"], tc.wantRouteLabels)
			}
			gotFB, _ := cloneObj["fallbackDirect"].(bool)
			if gotFB != tc.wantFallbackDirect {
				t.Fatalf("clone.fallbackDirect = %v, want %v", gotFB, tc.wantFallbackDirect)
			}
		})
	}

	// 验证住宅出口 + 指定机子 + 防泄露：未传 confirmRestart 时仍返回 needConfirm，确认后才创建并重启 Xray。
	prompt := postJSON(t, env.app.cloneHandler("add"), "/api/clone/add",
		`{"baseLine":"base","name":"住宅防泄露","routes":["r-us"],"hardened":true,"mode":"global"}`)
	if prompt["ok"] != false || prompt["needConfirm"] != true || prompt["restartsXray"] != true {
		t.Fatalf("expected needConfirm for residential base line, got: %v", prompt)
	}
	confirmed := postJSON(t, env.app.cloneHandler("add"), "/api/clone/add",
		`{"baseLine":"base","name":"住宅防泄露","routes":["r-us"],"hardened":true,"mode":"global","confirmRestart":true}`)
	if confirmed["ok"] != true || env.mock.restarts != 1 {
		t.Fatalf("confirmed residential add failed: resp=%v restarts=%d", confirmed, env.mock.restarts)
	}

	// 验证磁盘上的 克隆.json 里，fallbackDirect 为 true 的记录绝不把 "direct" 写进 routes
	diskBytes, err := os.ReadFile(env.clonePath)
	if err != nil {
		t.Fatal(err)
	}
	var stored map[string][]cloneRecord
	if err := json.Unmarshal(diskBytes, &stored); err != nil {
		t.Fatal(err)
	}
	for _, rec := range stored["203.0.113.10"] {
		if rec.Name == "中转加兜底" {
			if !slices.Equal(rec.Routes, []string{"r-jp"}) || !rec.FallbackDirect || !rec.Hardened || rec.Mode != "global" {
				t.Fatalf("unexpected stored record for fallbackDirect clone: %+v", rec)
			}
		}
	}
}

func TestClonePreflightBeforeRestart(t *testing.T) {
	env := newV32TestEnv(t)
	env.mock.bases[0].InboundIDs = []int{99}
	before, _ := json.Marshal(env.mock.xray)
	for _, tc := range []struct{ payload, message string }{
		{`{"baseLine":"home","name":"回国一","hardened":true}`, "回国线路不支持防泄露模板，请关闭防泄露后生成"},
		{`{"baseLine":"home","name":"回国二","routes":["direct"],"hardened":true,"mode":"cn-direct","confirmRestart":true}`, "回国线路不支持防泄露模板，请关闭防泄露后生成"},
		{`{"baseLine":"base","name":"无匹配入站","routes":["r-us"],"hardened":true}`, "原线路没有与所选中转匹配的入站"},
	} {
		resp := postJSON(t, env.app.cloneHandler("add"), "/api/clone/add", tc.payload)
		if resp["ok"] != false || resp["err"] != tc.message || resp["needConfirm"] != nil {
			t.Fatalf("unexpected preflight response: %v", resp)
		}
	}
	after, _ := json.Marshal(env.mock.xray)
	if !slices.Equal(before, after) || len(env.mock.order) != 0 || env.mock.restarts != 0 {
		t.Fatal("failed preflight changed panel state")
	}
	for _, path := range []string{env.clonePath, env.app.sess.outDir} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("unexpected disk changes after preflight: %v", err)
		}
	}
}

func TestOrdinaryCloneModeAndChinaRouting(t *testing.T) {
	env := newV32TestEnv(t)
	for _, payload := range []string{
		`{"baseLine":"home","name":"回国","routes":["r-us"],"hardened":false,"mode":"global"}`,
		`{"baseLine":"VPS","name":"普通","mode":"cn-direct"}`,
		`{"baseLine":"VPS","name":"默认","routes":["direct"]}`,
	} {
		resp := postJSON(t, env.app.cloneHandler("add"), "/api/clone/add", payload)
		clone := asObj(resp["clone"])
		if resp["ok"] != true || clone["mode"] != "" {
			t.Fatalf("ordinary clone must return an empty mode: %v", resp)
		}
		if clone["baseLine"] == "home" {
			files := clone["files"].([]any)
			content, err := os.ReadFile(getStr(asObj(files[0]), "path"))
			if err != nil || !strings.Contains(string(content), clashRulesChina) {
				t.Fatalf("ordinary China rules lost: %v", err)
			}
		}
	}
	data, err := os.ReadFile(env.clonePath)
	if err != nil || strings.Contains(string(data), `"mode"`) {
		t.Fatalf("ordinary clone mode persisted: %s (%v)", data, err)
	}
	stale := strings.Replace(string(data), `"baseLine":`, `"mode":"global","baseLine":`, 1)
	if err := os.WriteFile(env.clonePath, []byte(stale), 0600); err != nil {
		t.Fatal(err)
	}
	list := postJSON(t, env.app.cloneHandler("list"), "/api/clone/list", "{}")
	for _, clone := range list["clones"].([]any) {
		if asObj(clone)["mode"] != "" {
			t.Fatalf("stale ordinary mode in list: %v", clone)
		}
	}
}

func TestExportAndDeleteRoutedClone(t *testing.T) {
	env := newV32TestEnv(t)
	sess := env.app.sess
	add := func(req cloneRequest) cloneView {
		t.Helper()
		resp, err := runClone(env.app.panel, sess, "add", req, env.clonePath)
		if err != nil {
			t.Fatal(err)
		}
		return resp["clone"].(cloneView)
	}
	custom := add(cloneRequest{BaseLine: "VPS", Name: "只选中转", Routes: []string{"r-us"}, Hardened: true})
	direct := add(cloneRequest{BaseLine: "VPS", Name: "只选直连", Routes: []string{"direct"}})
	legacy := add(cloneRequest{BaseLine: "VPS", Name: "旧克隆"})
	for _, selected := range [][]string{nil, {custom.Email, direct.Email, legacy.Email}} {
		files, err := exportAll(env.app.panel, sess.info.IP, sess.outDir, selected, nil)
		if err != nil || !slices.Contains(files, legacy.Files[0].Path) {
			t.Fatalf("legacy export failed: %v %v", err, files)
		}
		merged := false
		for _, file := range files {
			content, err := os.ReadFile(file)
			if err != nil || strings.Contains(string(content), custom.Name) || strings.Contains(string(content), direct.Name) {
				t.Fatalf("unexpected export: %s (%v)", filepath.Base(file), err)
			}
			if strings.HasSuffix(file, "_合并.yaml") && strings.Contains(string(content), legacy.Name) {
				merged = true
			}
		}
		if !merged {
			t.Fatal("missing merged legacy export")
		}
		for _, view := range []cloneView{custom, direct} {
			for _, file := range view.Files {
				if _, err := os.Stat(filepath.Join(sess.outDir, file.Name)); !os.IsNotExist(err) {
					t.Fatalf("unexpected root copy: %s", file.Name)
				}
			}
		}
	}
	stale := filepath.Join(sess.outDir, "旧名_"+custom.Email)
	remove := []string{stale + ".yaml", stale + "_分享链接.txt"}
	keep := []string{stale + ".txt", stale + "-other.yaml", stale + "_VPS.yaml", filepath.Join(sess.outDir, "其他", custom.Files[0].Name)}
	for _, path := range slices.Concat(remove, keep) {
		if err := writePrivateFile(path, []byte("fixture")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := runClone(env.app.panel, sess, "delete", cloneRequest{ID: custom.ID}, env.clonePath); err != nil {
		t.Fatal(err)
	}
	for _, path := range append(remove, custom.Files[0].Path, custom.Files[1].Path) {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("left stale clone file: %s", filepath.Base(path))
		}
	}
	for _, path := range append(keep, legacy.Files[0].Path, direct.Files[0].Path) {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("unrelated file lost: %v", err)
		}
	}
	if env.mock.clones[custom.Email] != nil || env.mock.clones[direct.Email] == nil || env.mock.clones[legacy.Email] == nil {
		t.Fatal("wrong panel client removed")
	}
}

func TestCloneRejectsInvalidRelayIDsAndModes(t *testing.T) {
	env := newV32TestEnv(t)

	badPayloads := []struct {
		name    string
		payload string
		wantSub string
	}{
		{
			name:    "nonexistent_relay",
			payload: `{"baseLine":"VPS","name":"测试1","routes":["no-such-relay"]}`,
			wantSub: "不存在",
		},
		{
			name:    "other_landing_relay",
			payload: `{"baseLine":"VPS","name":"测试2","routes":["r-other"]}`,
			wantSub: "不属于当前落地机",
		},
		{
			name:    "reserved_all_route",
			payload: `{"baseLine":"VPS","name":"测试3","routes":["all"]}`,
			wantSub: "不存在",
		},
		{
			name:    "empty_route_entry",
			payload: `{"baseLine":"VPS","name":"测试4","routes":[""]}`,
			wantSub: "不能为空",
		},
		{
			name:    "invalid_mode",
			payload: `{"baseLine":"VPS","name":"测试5","routes":["r-us"],"hardened":true,"mode":"invalid-mode"}`,
			wantSub: "global",
		},
	}

	for _, tc := range badPayloads {
		t.Run(tc.name, func(t *testing.T) {
			resp := postJSON(t, env.app.cloneHandler("add"), "/api/clone/add", tc.payload)
			if resp["ok"] != false {
				t.Fatalf("expected failure for %s, got: %v", tc.name, resp)
			}
			errMsg := getStr(resp, "err")
			if errMsg == "" || !strings.Contains(errMsg, tc.wantSub) {
				t.Fatalf("error %q did not contain %q", errMsg, tc.wantSub)
			}
		})
	}
	if len(env.mock.clones) != 0 {
		t.Fatalf("rejected requests must not add panel clients: %+v", env.mock.clones)
	}
}

func TestHardenedClashTemplateAndExistingBuildersUnchanged(t *testing.T) {
	inbounds := []Inbound{
		{
			ID: 1, Enable: true, Protocol: "vless", Port: 443,
			Stream: json.RawMessage(`{"security":"reality","realitySettings":{"serverNames":["lab.test"],"shortIds":["01"],"settings":{"publicKey":"mockPubKey01","fingerprint":"chrome"}}}`),
		},
		{ID: 2, Enable: true, Protocol: "hysteria", Port: 8443},
	}
	client := PClient{
		Email: "clone-test", ID: "1", UUID: "11111111-2222-3333-4444-555555555555",
		Auth: "mockHy2Pass", Flow: "xtls-rprx-vision", Enable: true, InboundIDs: []int{1, 2},
	}
	lines := buildEndpointLines(client, inbounds, "203.0.113.21", "🇺🇸 美国 · 中转·美国", &RelayPorts{TCP443: 1443, UDP8443: 18443, UDP443: 2443})
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines, got %d", len(lines))
	}

	// 1. 确认原有 BuildClash / BuildClashMulti 输出结构保持原样（ipv6: true，PROXY 含 DIRECT，带 nameserver-policy）
	legacyYAML := BuildClash("🇺🇸 美国", lines, false)
	var legacyDoc parsedClashDoc
	if err := yaml.Unmarshal([]byte(legacyYAML), &legacyDoc); err != nil {
		t.Fatalf("BuildClash YAML invalid: %v", err)
	}
	if legacyDoc.IPv6 == nil || !*legacyDoc.IPv6 || legacyDoc.DNS.NameserverPolicy == nil ||
		!slices.Contains(legacyDoc.ProxyGroups[0].Proxies, "DIRECT") {
		t.Fatalf("BuildClash existing output was unexpectedly altered")
	}

	// 2. 校验 BuildClashHardened 的 global 和 cn-direct 两种模式，以及保留名分组回退
	for _, tc := range []struct {
		mode      string
		label     string
		china     bool
		wantCN    bool
		wantGroup string
		wantURL   string
	}{
		{mode: "", label: "🇺🇸 美国专线", china: false, wantCN: false, wantGroup: "🇺🇸 美国专线", wantURL: "https://www.gstatic.com/generate_204"},
		{mode: "global", label: "DIRECT", china: false, wantCN: false, wantGroup: "自动切换", wantURL: "https://www.gstatic.com/generate_204"},
		{mode: "cn-direct", label: "🇯🇵 日本分流", china: false, wantCN: true, wantGroup: "🇯🇵 日本分流", wantURL: "https://www.gstatic.com/generate_204"},
		{mode: "global", label: "回国", china: true, wantCN: false, wantGroup: "回国", wantURL: "https://www.baidu.com"},
	} {
		t.Run(fmt.Sprintf("mode=%s_label=%s", tc.mode, tc.label), func(t *testing.T) {
			out := BuildClashHardened(tc.label, lines, tc.mode, tc.china)

			// 注释必须写明 WebRTC 防泄露靠虚拟网卡模式，必须打开
			if !strings.Contains(out, "WebRTC") || !strings.Contains(out, "虚拟网卡模式") || !strings.Contains(out, "必须打") {
				t.Fatalf("hardened comment missing WebRTC/TUN warning:\n%s", out)
			}

			var doc parsedClashDoc
			if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
				t.Fatalf("hardened YAML parse failed: %v\n%s", err, out)
			}

			if doc.IPv6 == nil || !*doc.IPv6 || doc.DNS.IPv6 == nil || *doc.DNS.IPv6 {
				t.Fatalf("ipv6 must be true at root and false in dns: root=%v dns=%v", doc.IPv6, doc.DNS.IPv6)
			}
			if !strings.Contains(out, "IPv6 由 TUN 接管后一律拒绝") || !strings.Contains(out, "只有局域网域名") ||
				strings.Contains(out, "首次需要下载 geo 数据库，国内网络可能失败，失败时请改用全部走代理") != tc.wantCN {
				t.Fatal("missing or incorrect hardening guidance")
			}
			policy := doc.DNS.NameserverPolicy
			if len(policy) != 2 || policy["+.lan"] != "system" || policy["+.local"] != "system" {
				t.Fatalf("unexpected local DNS exceptions: %v", policy)
			}
			record := cloneRecord{Hardened: true, Mode: tc.mode}
			if err := checkCloneClash(out, lines, record); err != nil {
				t.Fatal(err)
			}
			for _, unsafe := range []string{
				strings.Replace(out, "ipv6: true", "ipv6: false", 1),
				strings.Replace(out, "ipv6: false", "ipv6: true", 1),
				strings.Replace(out, "'+.lan': system", "'+.lan': system\n    '+.example': system", 1),
				strings.Replace(out, "DST-PORT,853,REJECT", "DST-PORT,853,DIRECT", 1),
			} {
				if checkCloneClash(unsafe, lines, record) == nil {
					t.Fatal("accepted unsafe hardened configuration")
				}
			}

			// TUN 字段齐全
			if !doc.Tun.Enable || doc.Tun.Stack != "mixed" || !doc.Tun.AutoRoute || !doc.Tun.StrictRoute ||
				!doc.Tun.AutoDetectInterface || !slices.Equal(doc.Tun.DNSHijack, []string{"any:53", "tcp://any:53"}) {
				t.Fatalf("tun config incomplete: %+v", doc.Tun)
			}

			// sniffer 与 find-process-mode: off
			if !doc.Sniffer.Enable || doc.FindProcessMode != "off" {
				t.Fatalf("sniffer=%v find-process-mode=%q", doc.Sniffer.Enable, doc.FindProcessMode)
			}

			// DNS: fake-ip、仅 DoH、respect-rules: true、default-nameserver 只填 IP
			if !doc.DNS.Enable || doc.DNS.EnhancedMode != "fake-ip" || !doc.DNS.RespectRules ||
				len(doc.DNS.Nameserver) == 0 || len(doc.DNS.ProxyServerNS) == 0 || len(doc.DNS.DefaultNameserver) == 0 {
				t.Fatalf("dns config incomplete: %+v", doc.DNS)
			}
			for _, ns := range append(slices.Clone(doc.DNS.Nameserver), doc.DNS.ProxyServerNS...) {
				u, err := url.Parse(ns)
				if err != nil || u.Scheme != "https" || u.Path != "/dns-query" {
					t.Fatalf("non-DoH nameserver found: %q", ns)
				}
			}
			for _, ip := range doc.DNS.DefaultNameserver {
				if !relayIPv4(ip) {
					t.Fatalf("default-nameserver must only contain IP, got %q", ip)
				}
			}

			// Reality 节点保留 support-x25519mlkem768: true，且 PROXY 不含 DIRECT
			hasReality := false
			for _, p := range doc.Proxies {
				if p.Type == "vless" {
					hasReality = true
					if p.RealityOpts["support-x25519mlkem768"] != true {
						t.Fatalf("Reality node lost support-x25519mlkem768: %+v", p)
					}
				}
			}
			if !hasReality {
				t.Fatal("expected vless Reality node in test lines")
			}
			if len(doc.ProxyGroups) != 2 || doc.ProxyGroups[0].Name != "PROXY" ||
				slices.Contains(doc.ProxyGroups[0].Proxies, "DIRECT") ||
				doc.ProxyGroups[1].Name != tc.wantGroup || doc.ProxyGroups[1].URL != tc.wantURL {
				t.Fatalf("unexpected proxy-groups: %+v", doc.ProxyGroups)
			}

			wantRules := []string{
				"IP-CIDR6,::/0,REJECT,no-resolve",
				"DOMAIN-SUFFIX,lan,DIRECT",
				"DOMAIN-SUFFIX,local,DIRECT",
				"IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
				"IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
				"IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
				"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
				"IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
				"IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
				"DST-PORT,853,REJECT",
			}
			if tc.wantCN {
				wantRules = append(wantRules, "GEOSITE,cn,DIRECT", "GEOIP,CN,DIRECT")
			}
			wantRules = append(wantRules, "MATCH,PROXY")
			if !slices.Equal(doc.Rules, wantRules) {
				t.Fatalf("rules=%v, want %v", doc.Rules, wantRules)
			}
			if tc.wantCN && !doc.GeodataMode {
				t.Fatal("cn-direct mode must enable geodata-mode")
			}

			// 若本机装有 PyYAML（YAML 1.1 解析器），同时校验 find-process-mode 不会退化为布尔 False
			if exec.Command("python", "-c", "import yaml").Run() == nil {
				cmd := exec.Command("python", "-c", `import sys, yaml
cfg = yaml.safe_load(sys.stdin.buffer.read())
assert cfg["ipv6"] is True and cfg["dns"]["ipv6"] is False
assert cfg["find-process-mode"] == "off"
assert cfg["tun"]["stack"] == "mixed" and cfg["tun"]["dns-hijack"] == ["any:53", "tcp://any:53"]
assert "DIRECT" not in cfg["proxy-groups"][0]["proxies"]
`)
				cmd.Stdin = strings.NewReader(out)
				if err := cmd.Run(); err != nil {
					t.Fatalf("PyYAML check failed: %v", err)
				}
			}
		})
	}
}

func TestLegacyCloneCompatibilityAndRelayUsage(t *testing.T) {
	env := newV32TestEnv(t)

	// 1. 先手工写入一条旧版 v3.1 格式的 克隆.json 记录（不含 routes / fallbackDirect / hardened / mode），
	// 以及一条指向已删除中转 r-deleted 且面板已不存在的记录。
	legacyRec := cloneRecord{
		ID:         "0123456789abcdef0123",
		Name:       "老用户",
		BaseLine:   "VPS",
		TotalGB:    10 << 30,
		ExpiryTime: 1765000000000,
	}
	legacyRec.Email = legacyRec.email()
	env.mock.clones[legacyRec.Email] = &PClient{
		Email: legacyRec.Email, Comment: "老用户", Enable: true,
		ID: "99", UUID: randHex(16), Auth: randHex(12),
		Flow: "xtls-rprx-vision", InboundIDs: []int{1, 2},
		Up: 90, Down: 110, TotalGB: 10 << 30, ExpiryTime: 1765000000000,
	}
	env.mock.order = append(env.mock.order, legacyRec.Email)

	deletedRelayRec := cloneRecord{
		ID:         "abcdef0123456789abcd",
		Name:       "旧中转孤儿",
		BaseLine:   "VPS",
		TotalGB:    2 << 30,
		ExpiryTime: 0,
		Routes:     []string{"r-deleted"},
		Hardened:   true,
		Mode:       "global",
	}
	deletedRelayRec.Email = deletedRelayRec.email()

	// 按 v3.1 JSON 格式拼接老记录（完全不含 routes 等新字段）
	rawOldJSON := fmt.Sprintf(`{
  "203.0.113.10": [
    {
      "id": %q,
      "name": %q,
      "baseLine": "VPS",
      "email": %q,
      "totalGB": %d,
      "expiryTime": %d
    },
    {
      "id": %q,
      "name": %q,
      "baseLine": "VPS",
      "email": %q,
      "totalGB": %d,
      "expiryTime": 0,
      "routes": ["r-deleted"],
      "hardened": true,
      "mode": "global"
    }
  ]
}`, legacyRec.ID, legacyRec.Name, legacyRec.Email, legacyRec.TotalGB, legacyRec.ExpiryTime,
		deletedRelayRec.ID, deletedRelayRec.Name, deletedRelayRec.Email, deletedRelayRec.TotalGB)
	if err := os.WriteFile(env.clonePath, []byte(rawOldJSON), 0600); err != nil {
		t.Fatal(err)
	}

	// 验证旧记录 renderCloneConfig 行为完全不变：所有当前落地机中转在前（r-us、r-jp），直连兜底在最后
	inbounds, err := env.app.panel.Inbounds()
	if err != nil {
		t.Fatal(err)
	}
	relays, err := loadRelays()
	if err != nil {
		t.Fatal(err)
	}
	legacyCfg, err := renderCloneConfig(legacyRec, *env.mock.clones[legacyRec.Email], inbounds, "203.0.113.10", env.app.sess.outDir, relays)
	if err != nil {
		t.Fatalf("renderCloneConfig for legacy record failed: %v", err)
	}
	var legacyDoc parsedClashDoc
	if err := yaml.Unmarshal([]byte(legacyCfg.clashYAML), &legacyDoc); err != nil {
		t.Fatal(err)
	}
	var gotServers []string
	for _, p := range legacyDoc.Proxies {
		gotServers = append(gotServers, p.Server)
	}
	wantLegacyServers := []string{"203.0.113.21", "203.0.113.21", "203.0.113.22", "203.0.113.22", "203.0.113.10", "203.0.113.10"}
	if !slices.Equal(gotServers, wantLegacyServers) {
		t.Fatalf("legacy config servers = %v, want %v", gotServers, wantLegacyServers)
	}

	// 2. 再通过 /api/clone/add 创建各种新配置，设置独立流量，验证统计口径
	addAndSetTraffic := func(payload string, up, down int64) string {
		t.Helper()
		resp := postJSON(t, env.app.cloneHandler("add"), "/api/clone/add", payload)
		if resp["ok"] != true {
			t.Fatalf("add failed: %v", resp)
		}
		cloneObj := asObj(resp["clone"])
		email := getStr(cloneObj, "email")
		env.mock.clones[email].Up = up
		env.mock.clones[email].Down = down
		return getStr(cloneObj, "id")
	}

	// cUS1: 单走美国中转 (up=100, down=200) -> 计入 r-us sum
	idUS1 := addAndSetTraffic(`{"baseLine":"VPS","name":"美国独享","routes":["r-us"],"totalGB":5,"days":30,"hardened":true}`, 100, 200)
	// cUSFallback: 美国中转 + fallbackDirect:true (up=300, down=400) -> 仅归 r-us（不归 direct），不标 shared，计入 r-us sum
	idUSFB := addAndSetTraffic(`{"baseLine":"VPS","name":"美国带直连兜底","routes":["r-us"],"fallbackDirect":true,"hardened":true}`, 300, 400)
	// cSharedRelays: 美国+日本双中转 + fallbackDirect:true (up=1000, down=2000) -> 归 r-us 和 r-jp（不归 direct），shared:true，只计入 sharedUp/sharedDown
	idShared := addAndSetTraffic(`{"baseLine":"VPS","name":"美日共享","routes":["r-us","r-jp"],"fallbackDirect":true,"hardened":true,"mode":"cn-direct"}`, 1000, 2000)
	// cJPDirect: 显式选日本中转+直连（无 fallbackDirect）(up=50, down=60) -> 归 r-jp 和 direct，shared:true
	idJPDirect := addAndSetTraffic(`{"baseLine":"VPS","name":"日本加直连","routes":["r-jp","direct"],"fallbackDirect":false}`, 50, 60)
	// cDirect: 纯直连 (up=70, down=80) -> 仅归 direct，shared:false，计入 direct sum
	idDirect := addAndSetTraffic(`{"baseLine":"VPS","name":"纯直连","routes":["direct"]}`, 70, 80)

	// 3. 验证 /api/clone/list：旧克隆 routes 与 routeLabels 都是 []（非 null），新克隆标签正确，totalGB 为字节、expiryTime 为毫秒
	listRec := httptest.NewRecorder()
	env.app.cloneHandler("list")(listRec, httptest.NewRequest(http.MethodPost, "/api/clone/list", strings.NewReader(`{}`)))
	if strings.Contains(listRec.Body.String(), `"routes":null`) || strings.Contains(listRec.Body.String(), `"routeLabels":null`) {
		t.Fatalf("/api/clone/list returned null routes or routeLabels: %s", listRec.Body.String())
	}
	var listResp struct {
		OK     bool        `json:"ok"`
		Clones []cloneView `json:"clones"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil || !listResp.OK {
		t.Fatalf("clone/list decode error: %v, body=%s", err, listRec.Body.String())
	}
	byID := map[string]cloneView{}
	for _, c := range listResp.Clones {
		byID[c.ID] = c
	}
	if len(byID[legacyRec.ID].Routes) != 0 || len(byID[legacyRec.ID].RouteLabels) != 0 || byID[legacyRec.ID].TotalGB != 10<<30 {
		t.Fatalf("legacy clone list item mismatch: %+v", byID[legacyRec.ID])
	}
	if !slices.Equal(byID[idUSFB].Routes, []string{"r-us"}) || !slices.Equal(byID[idUSFB].RouteLabels, []string{"中转·美国"}) {
		t.Fatalf("fallbackDirect clone list item mismatch: %+v", byID[idUSFB])
	}
	if !slices.Equal(byID[idJPDirect].Routes, []string{"r-jp", "direct"}) ||
		!slices.Equal(byID[idJPDirect].RouteLabels, []string{"中转·日本", "直连"}) {
		t.Fatalf("explicit relay+direct list item mismatch: %+v", byID[idJPDirect])
	}
	if byID[idUS1].TotalGB != 5<<30 || byID[idUS1].ExpiryTime < 1700000000000 {
		t.Fatalf("expected totalGB in bytes and expiryTime in ms, got totalGB=%d expiryTime=%d", byID[idUS1].TotalGB, byID[idUS1].ExpiryTime)
	}

	// 4. 验证 /api/relay/usage：GET 和 POST（空体与 JSON 体）都可用，分组、shared 标记和防重复合计完全正确
	type usageReply struct {
		OK       bool           `json:"ok"`
		Machines []usageMachine `json:"machines"`
	}
	var firstRaw string
	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodGet, "/api/relay/usage", nil),
		httptest.NewRequest(http.MethodPost, "/api/relay/usage", nil),
		httptest.NewRequest(http.MethodPost, "/api/relay/usage", strings.NewReader(`{}`)),
	} {
		rec := httptest.NewRecorder()
		env.app.cloneHandler("usage")(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s /api/relay/usage status=%d body=%s", req.Method, rec.Code, rec.Body.String())
		}
		if firstRaw == "" {
			firstRaw = rec.Body.String()
		} else if rec.Body.String() != firstRaw {
			t.Fatalf("%s response differed from GET:\ngot:  %s\nwant: %s", req.Method, rec.Body.String(), firstRaw)
		}
	}

	var usage usageReply
	if err := json.Unmarshal([]byte(firstRaw), &usage); err != nil || !usage.OK {
		t.Fatalf("usage decode failed: %v\n%s", err, firstRaw)
	}

	machines := map[string]usageMachine{}
	for _, m := range usage.Machines {
		if _, dup := machines[m.Key]; dup {
			t.Fatalf("duplicate machine key %q", m.Key)
		}
		machines[m.Key] = m
	}
	// 其他落地机的中转 r-other 不应出现在当前落地机的 usage 里
	if _, exists := machines["r-other"]; exists {
		t.Fatalf("relay from another landing machine leaked into usage: %+v", machines["r-other"])
	}

	// 核对 r-us：含 idUS1 (shared=false, 100/200)、idUSFB (shared=false, 300/400)、idShared (shared=true, 1000/2000)
	us := machines["r-us"]
	if us.Label != "中转·美国" || us.Flag != "🇺🇸" || len(us.Clones) != 3 ||
		us.SumUp != 400 || us.SumDown != 600 || us.SharedUp != 1000 || us.SharedDown != 2000 {
		t.Fatalf("r-us usage mismatch: %+v", us)
	}
	for _, c := range us.Clones {
		if c.FallbackDirect != (c.ID == idUSFB || c.ID == idShared) {
			t.Fatalf("incorrect usage fallbackDirect: %+v", c)
		}
		wantShared := c.ID == idShared
		if c.Shared != wantShared {
			t.Fatalf("r-us clone %s shared=%v, want %v", c.Name, c.Shared, wantShared)
		}
	}

	// 核对 r-jp：含 idShared (shared=true, 1000/2000)、idJPDirect (shared=true, 50/60) -> sum 为 0，shared 为 1050/2060
	jp := machines["r-jp"]
	if jp.Label != "中转·日本" || jp.Flag != "🇯🇵" || len(jp.Clones) != 2 ||
		jp.SumUp != 0 || jp.SumDown != 0 || jp.SharedUp != 1050 || jp.SharedDown != 2060 {
		t.Fatalf("r-jp usage mismatch: %+v", jp)
	}

	// 核对 direct：只含 idJPDirect (shared=true, 50/60) 和 idDirect (shared=false, 70/80)；fallbackDirect 的两条绝不归入 direct！
	direct := machines["direct"]
	if direct.Label != "直连" || len(direct.Clones) != 2 ||
		direct.SumUp != 70 || direct.SumDown != 80 || direct.SharedUp != 50 || direct.SharedDown != 60 {
		t.Fatalf("direct usage mismatch: %+v", direct)
	}
	if direct.Clones[0].ID != idJPDirect || !direct.Clones[0].Shared ||
		direct.Clones[1].ID != idDirect || direct.Clones[1].Shared {
		t.Fatalf("direct clones mismatch: %+v", direct.Clones)
	}
	for _, c := range direct.Clones {
		if c.ID == idUSFB || c.ID == idShared {
			t.Fatalf("fallbackDirect clone %s wrongly grouped under direct", c.Name)
		}
	}

	// 核对已删除中转 r-deleted：missing=true，totalGB 仍为字节
	deletedGroup := machines["r-deleted"]
	if len(deletedGroup.Clones) != 1 || !deletedGroup.Clones[0].Missing || deletedGroup.Clones[0].TotalGB != 2<<30 {
		t.Fatalf("deleted relay usage mismatch: %+v", deletedGroup)
	}

	// 核对旧克隆组 all：含 legacyRec (shared=false, 90/110)
	allGroup := machines["all"]
	if allGroup.Key != "all" || len(allGroup.Clones) != 1 || allGroup.Clones[0].ID != legacyRec.ID ||
		allGroup.Clones[0].Shared || allGroup.SumUp != 90 || allGroup.SumDown != 110 ||
		allGroup.SharedUp != 0 || allGroup.SharedDown != 0 {
		t.Fatalf("legacy 'all' usage mismatch: %+v", allGroup)
	}

	// 5. 验证非法方法（PUT）被拒绝，以及 /api/relay/usage 路由挂载在 a.guard 之下
	putRec := httptest.NewRecorder()
	env.app.cloneHandler("usage")(putRec, httptest.NewRequest(http.MethodPut, "/api/relay/usage", nil))
	if putRec.Code != http.StatusMethodNotAllowed || !strings.Contains(putRec.Body.String(), `"ok":false`) {
		t.Fatalf("PUT /api/relay/usage expected 405 JSON error, got code=%d body=%s", putRec.Code, putRec.Body.String())
	}

	mux := env.app.routes()
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		// 未携带 X-Token 时，a.guard 必须拦截并返回 403 forbidden
		noTok := httptest.NewRecorder()
		mux.ServeHTTP(noTok, httptest.NewRequest(method, "/api/relay/usage", nil))
		if noTok.Code != http.StatusForbidden {
			t.Fatalf("%s /api/relay/usage without X-Token returned %d, expected 403 from a.guard", method, noTok.Code)
		}
		// 携带正确 X-Token 时通过 token 校验进入 guard 后续授权逻辑（非 403 / 404）
		withTokReq := httptest.NewRequest(method, "/api/relay/usage", nil)
		withTokReq.Header.Set("X-Token", env.app.token)
		withTok := httptest.NewRecorder()
		mux.ServeHTTP(withTok, withTokReq)
		if withTok.Code == http.StatusForbidden || withTok.Code == http.StatusNotFound {
			t.Fatalf("%s /api/relay/usage with X-Token unexpectedly returned %d", method, withTok.Code)
		}
	}
}
