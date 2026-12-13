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
	"slices"
	"strings"
	"testing"
	"time"
)

type clonePanelMock struct {
	testing       *testing.T
	modern        bool
	xray          map[string]any
	bases         []PClient
	added         *PClient
	last          map[string]any
	ops           []string
	restarts      int
	xrayUpdates   int
	failXraySave  bool
	failClientAdd bool
	failClientDel bool
	failRestart   bool
}

func (mock *clonePanelMock) findBase(email string) (PClient, bool) {
	for _, base := range mock.bases {
		if base.Email == email {
			return base, true
		}
	}
	return PClient{}, false
}

func (mock *clonePanelMock) RunStdin(input, script string) (string, error) {
	body := strings.SplitN(input, "\n", 3)[2]
	var result any
	switch {
	case strings.Contains(script, "/clients/list"):
		rows := make([]any, 0, len(mock.bases)+1)
		for _, base := range mock.bases {
			rows = append(rows, base)
		}
		if mock.added != nil {
			if mock.modern {
				client := *mock.added
				traffic := map[string]int64{"up": client.Up, "down": client.Down}
				client.Up, client.Down = 0, 0
				rows = append(rows, struct {
					PClient
					Traffic map[string]int64 `json:"traffic"`
				}{client, traffic})
			} else {
				rows = append(rows, mock.added)
			}
		}
		result = rows
	case strings.Contains(script, "/inbounds/list"):
		result = json.RawMessage(`[{"id":1,"enable":true,"protocol":"vless","port":443,"streamSettings":{"security":"reality","realitySettings":{"serverNames":["lab.test"],"shortIds":["01"]}}},{"id":2,"enable":true,"protocol":"hysteria","port":8443},{"id":3,"enable":true,"protocol":"hysteria","port":443}]`)
	case strings.Contains(script, "/xray/update"):
		mock.ops = append(mock.ops, "xray/update")
		if mock.failXraySave {
			return `{"success":false,"msg":"save xray failed"}` + "\n__HTTP__200", nil
		}
		values, _ := url.ParseQuery(body)
		var next map[string]any
		if err := json.Unmarshal([]byte(values.Get("xraySetting")), &next); err != nil {
			return "", err
		}
		mock.xray = next
		mock.xrayUpdates++
	case strings.Contains(script, "/xray/"):
		var settings any = mock.xray
		if !mock.modern {
			raw, _ := json.Marshal(settings)
			settings = string(raw)
		}
		result = map[string]any{"xraySetting": settings}
	case strings.Contains(script, "/server/restartXrayService"):
		mock.ops = append(mock.ops, "xray/restart")
		if mock.failRestart {
			return `{"success":false,"msg":"restart xray failed"}` + "\n__HTTP__200", nil
		}
		mock.restarts++
	case strings.Contains(script, "/server/status"):
		result = map[string]any{"xray": map[string]any{"state": "running"}}
	case strings.Contains(script, "/clients/add"):
		mock.ops = append(mock.ops, "clients/add")
		if mock.failClientAdd {
			return `{"success":false,"msg":"add client failed"}` + "\n__HTTP__200", nil
		}
		var payload struct {
			Client     PClient
			InboundIDs []int
		}
		if err := json.Unmarshal([]byte(body), &payload); err != nil {
			return "", err
		}
		expected := mock.bases[0]
		for _, candidate := range mock.bases {
			if strings.HasPrefix(payload.Client.Email, "clone-"+candidate.Email+"-") {
				expected = candidate
				break
			}
		}
		if strings.Contains(body, "tgId") || !slices.Equal(payload.InboundIDs, expected.InboundIDs) || payload.Client.Flow != expected.Flow || !payload.Client.Enable {
			mock.testing.Fatal("wrong clone payload")
		}
		client := payload.Client
		client.InboundIDs = payload.InboundIDs
		client.ID = flexID(randHex(16))
		client.Password = randHex(12)
		if mock.modern {
			client.UUID, client.ID = string(client.ID), "12"
			client.Auth, client.Password = client.Password, ""
		}
		mock.added = &client
	case mock.added != nil && strings.Contains(script, "/clients/update/"+mock.added.Email):
		mock.last = nil
		if err := json.Unmarshal([]byte(body), &mock.last); err != nil {
			return "", err
		}
		if err := json.Unmarshal([]byte(body), mock.added); err != nil {
			return "", err
		}
	case mock.added != nil && strings.Contains(script, "/clients/resetTraffic/"+mock.added.Email):
		mock.added.Up, mock.added.Down = 0, 0
	case mock.added != nil && strings.Contains(script, "/clients/del/"+mock.added.Email):
		mock.ops = append(mock.ops, "clients/del")
		if mock.failClientDel {
			return `{"success":false,"msg":"delete client failed"}` + "\n__HTTP__200", nil
		}
		mock.added = nil
	default:
		mock.testing.Fatal("unexpected panel operation or unrelated client changed: " + script)
	}
	data, _ := json.Marshal(map[string]any{"success": true, "obj": result})
	return string(data) + "\n__HTTP__200", nil
}

func newCloneTestApp(t *testing.T, modern bool) (*App, *clonePanelMock) {
	t.Helper()
	oldRelayPath := relayStorePath
	relayStorePath = filepath.Join(t.TempDir(), "中转.json")
	t.Cleanup(func() { relayStorePath = oldRelayPath })

	mock := &clonePanelMock{
		testing: t,
		modern:  modern,
		bases: []PClient{
			{Email: "base", Enable: true, Flow: "xtls-rprx-vision", InboundIDs: []int{1, 2}},
			{Email: "VPS", Comment: "VPS直连", Enable: true, Flow: "xtls-rprx-vision", InboundIDs: []int{1, 2}},
		},
		xray: asObj(`{"routing":{"rules":[{"user":["base","other"],"outboundTag":"exit"}]},"outbounds":[{"tag":"exit"}]}`),
	}
	sess := &session{remote: &Remote{}, info: &ServerInfo{IP: "203.0.113.10", HasXUI: true}, outDir: filepath.Join(t.TempDir(), "out")}
	panel := &Panel{Remote: mock, tok: &panelToken{}}
	app := &App{sess: sess, panelSess: sess, panel: panel}
	return app, mock
}

func TestCloneLifecycle(t *testing.T) {
	for _, modern := range []bool{true, false} {
		t.Run(fmt.Sprintf("modern=%t", modern), func(t *testing.T) {
			app, mock := newCloneTestApp(t, modern)
			if err := saveRelays([]Relay{{ID: "relay", RelayIP: testRelayHost, RelaySSHPort: "22", RelayUser: "root", LandingIP: app.sess.info.IP, Ports: RelayPorts{1443, 18443, 2443}}}); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "nested", "克隆.json")
			call := func(action, body string) map[string]any {
				t.Helper()
				var req cloneRequest
				if err := json.Unmarshal([]byte(body), &req); err != nil {
					t.Fatal(err)
				}
				result, err := runClone(app.panel, app.sess, action, req, path)
				if err != nil {
					t.Fatal(err)
				}
				return result
			}

			// 带住宅出口的线路：未传 confirmRestart 时提示确认，且不做任何改动。
			prompt := call("add", `{"baseLine":"base","name":"小明","totalGB":1.5,"days":7}`)
			if prompt["ok"] != false || prompt["needConfirm"] != true || prompt["restartsXray"] != true ||
				prompt["err"] != "该线路带住宅出口，创建克隆需要重启 Xray，Hy2 会断开几秒后自动重连" {
				t.Fatalf("unexpected add confirm prompt: %v", prompt)
			}
			if mock.added != nil || mock.restarts != 0 || mock.xrayUpdates != 0 || len(mock.ops) != 0 {
				t.Fatal("unconfirmed add modified panel state")
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unconfirmed add wrote 克隆.json")
			}

			// 即使输出目录尚不存在，确认后应先 MkdirAll，并按 改路由 → 加客户端 → RestartXray 顺序执行。
			_ = os.RemoveAll(app.sess.outDir)
			start := time.Now()
			view := call("add", `{"baseLine":"base","name":"小明","totalGB":1.5,"days":7,"confirmRestart":true}`)["clone"].(cloneView)
			if !slices.Equal(mock.ops, []string{"xray/update", "clients/add", "xray/restart"}) || mock.restarts != 1 {
				t.Fatalf("unexpected add operation order: %v (restarts=%d)", mock.ops, mock.restarts)
			}
			if view.TotalGB != 3<<29 || view.ExpiryTime < start.Add(7*24*time.Hour).UnixMilli() || view.ExpiryTime > time.Now().Add(7*24*time.Hour).UnixMilli() || len(view.Files) != 2 || OutboundForUser(mock.xray, view.Email) != "exit" || view.Missing {
				t.Fatal("incorrect limit, route or export")
			}
			metadata, err := os.ReadFile(path)
			if err != nil || strings.Contains(string(metadata), mock.added.VlessUUID()) || strings.Contains(string(metadata), mock.added.Hy2Password()) {
				t.Fatal("unsafe metadata")
			}
			checkCloneYAML(t, view.Files[0].Path)
			mock.added.Up, mock.added.Down = 131, 777
			got := call("list", "{}")["clones"].([]cloneView)
			if len(got) != 1 || got[0].Up != 131 || got[0].Down != 777 || got[0].Missing {
				t.Fatal("traffic not refreshed")
			}
			id := `{"id":"` + view.ID + `"`
			call("update", id+`,"enable":false}`)
			if len(mock.last) != 1 || mock.added.Enable || mock.added.ExpiryTime != view.ExpiryTime {
				t.Fatal("toggle changed expiry")
			}
			call("update", id+`,"totalGB":0,"days":0}`)
			if mock.added.TotalGB != 0 || mock.added.ExpiryTime != 0 || mock.added.Enable {
				t.Fatal("unlimited limits or disabled state lost")
			}
			call("reset", id+`}`)
			if mock.added.Up+mock.added.Down != 0 {
				t.Fatal("traffic not reset")
			}
			if _, err := runClone(app.panel, app.sess, "delete", cloneRequest{ID: "base"}, path); err == nil {
				t.Fatal("accepted unmanaged id")
			}

			// 删除带住宅出口的克隆：未传 confirmRestart 时提示确认，且不做任何改动。
			mock.ops = nil
			delPrompt := call("delete", id+`}`)
			if delPrompt["ok"] != false || delPrompt["needConfirm"] != true || delPrompt["restartsXray"] != true ||
				delPrompt["err"] != "该线路带住宅出口，删除克隆需要重启 Xray，Hy2 会断开几秒后自动重连" {
				t.Fatalf("unexpected delete confirm prompt: %v", delPrompt)
			}
			if mock.added == nil || OutboundForUser(mock.xray, view.Email) != "exit" || len(mock.ops) != 0 {
				t.Fatal("unconfirmed delete modified state")
			}

			call("delete", id+`,"confirmRestart":true}`)
			if !slices.Equal(mock.ops, []string{"xray/update", "clients/del", "xray/restart"}) || mock.restarts != 2 {
				t.Fatalf("unexpected delete operation order: %v (restarts=%d)", mock.ops, mock.restarts)
			}
			if mock.added != nil || OutboundForUser(mock.xray, "base") != "exit" || OutboundForUser(mock.xray, "other") != "exit" || OutboundForUser(mock.xray, view.Email) != "" || findOutbound(mock.xray, "exit") == nil {
				t.Fatal("incorrect removal scope")
			}
			for _, file := range view.Files {
				if _, err := os.Stat(file.Path); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("clone file remains")
				}
			}
		})
	}
}

func TestCloneDirectNoRestartAndFailureRollbacks(t *testing.T) {
	app, mock := newCloneTestApp(t, true)
	path := filepath.Join(t.TempDir(), "克隆.json")

	// 1. 直连线路（无需改路由）：不要求 confirmRestart，也不重启 Xray。
	res, err := runClone(app.panel, app.sess, "add", cloneRequest{BaseLine: "VPS", Name: "直连用户"}, path)
	if err != nil {
		t.Fatal(err)
	}
	directView := res["clone"].(cloneView)
	if mock.restarts != 0 || mock.xrayUpdates != 0 || !slices.Equal(mock.ops, []string{"clients/add"}) {
		t.Fatalf("direct add touched routing or restarted Xray: ops=%v restarts=%d", mock.ops, mock.restarts)
	}
	mock.ops = nil
	if _, err := runClone(app.panel, app.sess, "delete", cloneRequest{ID: directView.ID}, path); err != nil {
		t.Fatal(err)
	}
	if mock.restarts != 0 || mock.xrayUpdates != 0 || !slices.Equal(mock.ops, []string{"clients/del"}) || mock.added != nil {
		t.Fatalf("direct delete touched routing or restarted Xray: ops=%v restarts=%d", mock.ops, mock.restarts)
	}

	// 2. 住宅出口克隆：未确认时 HTTP 接口返回 needConfirm 且不改状态；改路由失败时不创建客户端也不写记录。
	recorder := httptest.NewRecorder()
	app.cloneHandler("add")(recorder, httptest.NewRequest(http.MethodPost, "/api/clone/add", strings.NewReader(`{"baseLine":"base","name":"待确认"}`)))
	var httpPrompt map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &httpPrompt); err != nil ||
		httpPrompt["ok"] != false || httpPrompt["needConfirm"] != true || httpPrompt["restartsXray"] != true ||
		!strings.Contains(fmt.Sprint(httpPrompt["err"]), "需要重启 Xray，Hy2 会断开几秒后自动重连") {
		t.Fatalf("unexpected HTTP add confirm prompt: %s", recorder.Body.String())
	}

	mock.ops, mock.failXraySave = nil, true
	if _, err := runClone(app.panel, app.sess, "add", cloneRequest{BaseLine: "base", Name: "路由失败", ConfirmRestart: true}, path); err == nil {
		t.Fatal("expected xray save error")
	}
	mock.failXraySave = false
	if !slices.Equal(mock.ops, []string{"xray/update"}) || mock.added != nil || mock.restarts != 0 {
		t.Fatalf("unexpected ops after SaveXray failure: ops=%v restarts=%d", mock.ops, mock.restarts)
	}
	if list, err := runClone(app.panel, app.sess, "list", cloneRequest{}, path); err != nil || len(list["clones"].([]cloneView)) != 0 {
		t.Fatalf("records not rolled back after SaveXray failure: %v %v", list, err)
	}

	// 3. 住宅出口克隆：加客户端失败时回滚路由与克隆.json。
	mock.ops, mock.failClientAdd = nil, true
	if _, err := runClone(app.panel, app.sess, "add", cloneRequest{BaseLine: "base", Name: "回滚A", ConfirmRestart: true}, path); err == nil {
		t.Fatal("expected add client error")
	}
	mock.failClientAdd = false
	rules, _ := asObj(mock.xray["routing"])["rules"].([]any)
	if len(rules) != 1 || !slices.Equal(strList(asObj(rules[0])["user"]), []string{"base", "other"}) || mock.added != nil {
		t.Fatalf("route not rolled back after clients/add failure: %v", mock.xray)
	}
	if list, err := runClone(app.panel, app.sess, "list", cloneRequest{}, path); err != nil || len(list["clones"].([]cloneView)) != 0 {
		t.Fatalf("records not rolled back: %v %v", list, err)
	}

	// 3. 住宅出口克隆：RestartXray 失败时删除已加客户端并回滚路由与克隆.json。
	mock.ops, mock.failRestart = nil, true
	if _, err := runClone(app.panel, app.sess, "add", cloneRequest{BaseLine: "base", Name: "回滚B", ConfirmRestart: true}, path); err == nil {
		t.Fatal("expected restart error")
	}
	mock.failRestart = false
	rules, _ = asObj(mock.xray["routing"])["rules"].([]any)
	if len(rules) != 1 || !slices.Equal(strList(asObj(rules[0])["user"]), []string{"base", "other"}) || mock.added != nil {
		t.Fatalf("route or client not rolled back after RestartXray failure: %v", mock.xray)
	}
	if list, err := runClone(app.panel, app.sess, "list", cloneRequest{}, path); err != nil || len(list["clones"].([]cloneView)) != 0 {
		t.Fatalf("records not rolled back: %v %v", list, err)
	}

	// 4. 住宅出口克隆删除：删客户端失败时回滚路由；RestartXray 失败时也回滚路由。
	res, err = runClone(app.panel, app.sess, "add", cloneRequest{BaseLine: "base", Name: "待删", ConfirmRestart: true}, path)
	if err != nil {
		t.Fatal(err)
	}
	created := res["clone"].(cloneView)

	mock.failClientDel = true
	if _, err := runClone(app.panel, app.sess, "delete", cloneRequest{ID: created.ID, ConfirmRestart: true}, path); err == nil {
		t.Fatal("expected delete client error")
	}
	mock.failClientDel = false
	if OutboundForUser(mock.xray, created.Email) != "exit" || mock.added == nil {
		t.Fatal("route not rolled back after DelClient failure")
	}

	mock.failRestart = true
	if _, err := runClone(app.panel, app.sess, "delete", cloneRequest{ID: created.ID, ConfirmRestart: true}, path); err == nil {
		t.Fatal("expected delete restart error")
	}
	mock.failRestart = false
	if OutboundForUser(mock.xray, created.Email) != "exit" {
		t.Fatal("route not rolled back after delete RestartXray failure")
	}
}

func TestCloneValidationAndMissingPanelClient(t *testing.T) {
	app, mock := newCloneTestApp(t, true)
	path := filepath.Join(t.TempDir(), "克隆.json")

	for _, invalid := range []string{"", "   ", ".", "..", " . ", " .. ", "🇺🇸 .", "🇺🇸 ..", "a/b", `a\b`, "a:b", "朋友~1", "test[CN]", "bad\nname"} {
		if _, err := runClone(app.panel, app.sess, "add", cloneRequest{BaseLine: "VPS", Name: invalid}, path); err == nil {
			t.Fatalf("accepted invalid clone name %q", invalid)
		}
	}

	// 创建一条住宅克隆，随后模拟用户在 3x-ui 面板中手动删除了该客户端。
	total := 2.0
	days := 5
	res, err := runClone(app.panel, app.sess, "add", cloneRequest{BaseLine: "base", Name: "孤儿克隆", TotalGB: &total, Days: &days, ConfirmRestart: true}, path)
	if err != nil {
		t.Fatal(err)
	}
	created := res["clone"].(cloneView)
	mock.added = nil

	listed, err := runClone(app.panel, app.sess, "list", cloneRequest{}, path)
	if err != nil {
		t.Fatal(err)
	}
	clones := listed["clones"].([]cloneView)
	if len(clones) != 1 || !clones[0].Missing || clones[0].TotalGB != 2<<30 || clones[0].ExpiryTime == 0 {
		t.Fatalf("missing clone view mismatch: %+v", clones)
	}
	rawJSON, _ := json.Marshal(clones[0])
	if !strings.Contains(string(rawJSON), `"missing":true`) {
		t.Fatalf("expected missing:true in JSON: %s", rawJSON)
	}

	if _, err := runClone(app.panel, app.sess, "reset", cloneRequest{ID: created.ID}, path); err == nil {
		t.Fatal("reset should fail for missing client")
	}

	// 路由里仍有残留规则时，确认重启后可正常清理记录、路由与本地文件，不因面板无此客户端而报错。
	prompt, err := runClone(app.panel, app.sess, "delete", cloneRequest{ID: created.ID}, path)
	if err != nil || prompt["needConfirm"] != true {
		t.Fatalf("expected confirm prompt for remaining route: %v %v", prompt, err)
	}
	if _, err := runClone(app.panel, app.sess, "delete", cloneRequest{ID: created.ID, ConfirmRestart: true}, path); err != nil {
		t.Fatalf("deleting missing client failed: %v", err)
	}
	if OutboundForUser(mock.xray, created.Email) != "" {
		t.Fatal("stale route was not cleaned")
	}
	for _, file := range created.Files {
		if _, err := os.Stat(file.Path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("orphan clone file remains")
		}
	}
	listed, err = runClone(app.panel, app.sess, "list", cloneRequest{}, path)
	if err != nil || len(listed["clones"].([]cloneView)) != 0 {
		t.Fatalf("orphan record remains: %v %v", listed, err)
	}

	// 直连克隆在面板被手动删除后：list 标记 missing:true，delete 无需 confirmRestart 且不重启 Xray。
	mock.restarts = 0
	directRes, err := runClone(app.panel, app.sess, "add", cloneRequest{BaseLine: "VPS", Name: "直连孤儿"}, path)
	if err != nil {
		t.Fatal(err)
	}
	directClone := directRes["clone"].(cloneView)
	mock.added = nil
	listed, err = runClone(app.panel, app.sess, "list", cloneRequest{}, path)
	if err != nil {
		t.Fatal(err)
	}
	clones = listed["clones"].([]cloneView)
	if len(clones) != 1 || !clones[0].Missing {
		t.Fatalf("direct missing clone mismatch: %+v", clones)
	}
	if _, err := runClone(app.panel, app.sess, "delete", cloneRequest{ID: directClone.ID}, path); err != nil {
		t.Fatalf("deleting direct missing client failed: %v", err)
	}
	if mock.restarts != 0 {
		t.Fatalf("deleting direct missing client restarted Xray: %d", mock.restarts)
	}
	listed, err = runClone(app.panel, app.sess, "list", cloneRequest{}, path)
	if err != nil || len(listed["clones"].([]cloneView)) != 0 {
		t.Fatalf("direct orphan record remains: %v %v", listed, err)
	}
}

func checkCloneYAML(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil || strings.Count(string(data), "support-x25519mlkem768: true") != 2 || !strings.HasPrefix(filepath.Base(path), "小明_") {
		t.Fatal("bad exported config")
	}
	if err := exec.Command("python", "-c", "import yaml").Run(); err != nil {
		t.Log("PyYAML unavailable; skipping external parser check")
		return
	}
	cmd := exec.Command("python", "-c", `import sys,yaml
config=yaml.safe_load(sys.stdin.buffer.read())
nodes=config['proxies']
assert [node['server'] for node in nodes]==['203.0.113.23']*2+['203.0.113.10']*2
assert {node['port'] for node in nodes}=={1443,18443,443,8443}
assert all(node['reality-opts']['support-x25519mlkem768'] and node['flow']=='xtls-rprx-vision' for node in nodes if node['type']=='vless')
assert any(group['proxies']==[node['name'] for node in nodes] for group in config['proxy-groups'])`)
	cmd.Stdin = strings.NewReader(string(data))
	if err := cmd.Run(); err != nil {
		t.Fatal("YAML structure invalid", err)
	}
}

func TestReadOutputFile(t *testing.T) {
	root := t.TempDir()
	sub := filepath.Join(root, "203.0.113.10")
	if err := os.MkdirAll(sub, 0700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.yaml")
	tildeDir := filepath.Join(root, "203011~1")
	if err := os.MkdirAll(tildeDir, 0700); err != nil {
		t.Fatal(err)
	}
	fixtures := []string{
		outside,
		filepath.Join(root, "line.yaml"),
		filepath.Join(root, "upper.YAML"),
		filepath.Join(root, "line_分享链接.txt"),
		filepath.Join(sub, "clone_分享链接.TXT"),
		filepath.Join(sub, "clone.yaml"),
		filepath.Join(root, "share.TXT"),
		filepath.Join(root, "调试日志.txt"),
		filepath.Join(root, "崩溃日志.txt"),
		filepath.Join(sub, "运行日志.txt"),
		filepath.Join(sub, "面板信息.txt"),
		filepath.Join(root, "面板信息.txt"),
		filepath.Join(root, "other.json"),
		filepath.Join(root, "line~1.yaml"),
		filepath.Join(root, "面板信~1.txt"),
		filepath.Join(root, "line~1_分享链接.txt"),
		filepath.Join(tildeDir, "line.yaml"),
	}
	for _, path := range fixtures {
		if err := os.WriteFile(path, []byte("hello"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{
		"line.yaml",
		"upper.YAML",
		"输出/line_分享链接.txt",
		"输出/203.0.113.10/clone_分享链接.TXT",
		"203.0.113.10/clone.yaml",
		filepath.Join(root, "line.yaml"),
		filepath.Join(sub, "clone_分享链接.TXT"),
	} {
		if data, err := readOutputFile(root, path); err != nil || string(data) != "hello" {
			t.Fatalf("rejected valid file %q: %v", path, err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "huge.yaml"), make([]byte, maxConfigSize+1), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		outside,
		"../outside.yaml",
		"203.0.113.10/../line.yaml",
		"other.json",
		"huge.yaml",
		"share.TXT",
		"调试日志.txt",
		"输出/调试日志.txt",
		"崩溃日志.txt",
		"203.0.113.10/运行日志.txt",
		"输出/203.0.113.10/运行日志.txt",
		"面板信息.txt",
		"203.0.113.10/面板信息.txt",
		"line~1.yaml",
		"面板信~1.txt",
		"line~1_分享链接.txt",
		"203011~1/line.yaml",
		filepath.Join(root, "line~1.yaml"),
		"line.yaml:stream.yaml",
		".yaml",
		"_分享链接.txt",
	} {
		if _, err := readOutputFile(root, path); err == nil {
			t.Fatalf("read forbidden file %q", path)
		}
	}
	for link, target := range map[string]string{
		"link.yaml":          outside,
		"alias_分享链接.txt":     "面板信息.txt",
		"alias.yaml":         "other.json",
	} {
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			t.Log("symlink unavailable", err)
			continue
		}
		if _, err := readOutputFile(root, link); err == nil {
			t.Fatal("followed symlink", link)
		}
	}

	oldRoot := outputRootDir
	outputRootDir = func() string { return root }
	t.Cleanup(func() { outputRootDir = oldRoot })

	for _, allowed := range []string{"输出/203.0.113.10/clone.yaml", "输出/line_分享链接.txt"} {
		recorder := httptest.NewRecorder()
		(&App{}).apiFileRead(recorder, httptest.NewRequest(http.MethodPost, "/api/file/read", strings.NewReader(`{"path":"`+allowed+`"}`)))
		if !strings.Contains(recorder.Body.String(), `"ok":true`) || !strings.Contains(recorder.Body.String(), `"content":"hello"`) {
			t.Fatalf("apiFileRead rejected allowed %q: %s", allowed, recorder.Body.String())
		}
	}
	for _, blocked := range []string{"../outside.yaml", "输出/调试日志.txt", "输出/203.0.113.10/运行日志.txt", "输出/崩溃日志.txt", "输出/203.0.113.10/面板信息.txt", "输出/line~1.yaml", "输出/line~1_分享链接.txt", "输出/203011~1/line.yaml"} {
		recorder := httptest.NewRecorder()
		(&App{}).apiFileRead(recorder, httptest.NewRequest(http.MethodPost, "/api/file/read", strings.NewReader(`{"path":"`+blocked+`"}`)))
		if !strings.Contains(recorder.Body.String(), `"ok":false`) {
			t.Fatalf("apiFileRead accepted blocked %q: %s", blocked, recorder.Body.String())
		}
	}
}
