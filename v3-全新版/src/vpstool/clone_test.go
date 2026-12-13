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
	testing *testing.T
	modern  bool
	xray    map[string]any
	base    PClient
	added   *PClient
	last    map[string]any
}

func (mock *clonePanelMock) RunStdin(input, script string) (string, error) {
	body := strings.SplitN(input, "\n", 3)[2]
	var result any
	switch {
	case strings.Contains(script, "/clients/list"):
		rows := []any{mock.base}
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
		values, _ := url.ParseQuery(body)
		if err := json.Unmarshal([]byte(values.Get("xraySetting")), &mock.xray); err != nil {
			return "", err
		}
	case strings.Contains(script, "/xray/"):
		var settings any = mock.xray
		if !mock.modern {
			raw, _ := json.Marshal(settings)
			settings = string(raw)
		}
		result = map[string]any{"xraySetting": settings}
	case strings.Contains(script, "/clients/add"):
		var payload struct {
			Client     PClient
			InboundIDs []int
		}
		if err := json.Unmarshal([]byte(body), &payload); err != nil {
			return "", err
		}
		if strings.Contains(body, "tgId") || !slices.Equal(payload.InboundIDs, mock.base.InboundIDs) || payload.Client.Flow != mock.base.Flow || !payload.Client.Enable {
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
		mock.added = nil
	default:
		mock.testing.Fatal("unexpected panel operation or unrelated client changed")
	}
	data, _ := json.Marshal(map[string]any{"success": true, "obj": result})
	return string(data) + "\n__HTTP__200", nil
}

func TestCloneLifecycle(t *testing.T) {
	for _, modern := range []bool{true, false} {
		t.Run(fmt.Sprintf("modern=%t", modern), func(t *testing.T) {
			app, _ := relayTestApp(t)
			app.sess.info.IP = "203.0.113.10"
			mock := &clonePanelMock{testing: t, modern: modern, base: PClient{Email: "base", Enable: true, Flow: "xtls-rprx-vision", InboundIDs: []int{1, 2}}, xray: asObj(`{"routing":{"rules":[{"user":["base","other"],"outboundTag":"exit"}]},"outbounds":[{"tag":"exit"}]}`)}
			app.panel.Remote = mock
			if err := saveRelays([]Relay{{ID: "relay", RelayIP: testRelayHost, RelaySSHPort: "22", RelayUser: "root", LandingIP: app.sess.info.IP, Ports: RelayPorts{1443, 18443, 2443}}}); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "克隆.json")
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
			start := time.Now()
			view := call("add", `{"baseLine":"base","name":"小明","totalGB":1.5,"days":7}`)["clone"].(cloneView)
			if view.TotalGB != 3<<29 || view.ExpiryTime < start.Add(7*24*time.Hour).UnixMilli() || view.ExpiryTime > time.Now().Add(7*24*time.Hour).UnixMilli() || len(view.Files) != 2 || OutboundForUser(mock.xray, view.Email) != "exit" {
				t.Fatal("incorrect limit, route or export")
			}
			metadata, err := os.ReadFile(path)
			if err != nil || strings.Contains(string(metadata), mock.added.VlessUUID()) || strings.Contains(string(metadata), mock.added.Hy2Password()) {
				t.Fatal("unsafe metadata")
			}
			checkCloneYAML(t, view.Files[0].Path)
			mock.added.Up, mock.added.Down = 131, 777
			got := call("list", "{}")["clones"].([]cloneView)
			if len(got) != 1 || got[0].Up != 131 || got[0].Down != 777 {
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
			call("delete", id+`}`)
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
	outside := filepath.Join(t.TempDir(), "outside.yaml")
	for _, path := range []string{outside, filepath.Join(root, "line.yaml"), filepath.Join(root, "share.TXT"), filepath.Join(root, "other.json"), filepath.Join(root, "面板信息.txt")} {
		if err := os.WriteFile(path, []byte("hello"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"line.yaml", "输出/share.TXT", filepath.Join(root, "line.yaml")} {
		if data, err := readOutputFile(root, path); err != nil || string(data) != "hello" {
			t.Fatal("rejected valid file", err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "huge.txt"), make([]byte, maxConfigSize+1), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{outside, "../outside.yaml", "sub/../line.yaml", "other.json", "huge.txt", "面板信息.txt", "line.yaml:stream.txt"} {
		if _, err := readOutputFile(root, path); err == nil {
			t.Fatal("read forbidden file")
		}
	}
	for link, target := range map[string]string{"link.yaml": outside, "alias.txt": "面板信息.txt", "alias.yaml": "other.json"} {
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			t.Log("symlink unavailable", err)
			continue
		}
		if _, err := readOutputFile(root, link); err == nil {
			t.Fatal("followed symlink", link)
		}
	}
	recorder := httptest.NewRecorder()
	(&App{}).apiFileRead(recorder, httptest.NewRequest(http.MethodPost, "/api/file/read", strings.NewReader(`{"path":"../bad.yaml"}`)))
	if !strings.Contains(recorder.Body.String(), `"ok":false`) {
		t.Fatal("traversal accepted")
	}
}
