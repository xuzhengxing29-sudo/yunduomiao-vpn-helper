package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

const airportFixture = `proxies:
  - {name: '🇭🇰 香港.1+', type: ss, server: example.com, port: 443, cipher: aes-128-gcm, password: dummy, udp: true}
  - name: Japan-02
    type: trojan
    server: example.com
    port: 443
    password: dummy
    udp: false
    network: ws
    ws-opts:
      headers: {Host: example.com}
      path: /ws
proxy-groups: [{name: unused, type: select, proxies: [Japan-02]}]
rules: [MATCH,unused]
`

func airportTestStore(t *testing.T) {
	t.Helper()
	old := airports.path
	airports.path = filepath.Join(t.TempDir(), "机场.json")
	t.Cleanup(func() { airports.path = old })
}

type airportReply struct {
	OK       bool                          `json:"ok"`
	Err      string                        `json:"err"`
	Airport  airportSummary                `json:"airport"`
	Airports []airportSummary              `json:"airports"`
	Files    []struct{ Name, Path string } `json:"files"`
	Warnings []string                      `json:"warnings"`
}

func callAirport(t *testing.T, handler http.HandlerFunc, input any, absent ...string) airportReply {
	t.Helper()
	data, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	handler(response, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(data))))
	for _, secret := range absent {
		if strings.Contains(response.Body.String(), secret) {
			t.Fatal("接口响应泄露了敏感字段")
		}
	}
	var reply airportReply
	if json.Unmarshal(response.Body.Bytes(), &reply) != nil || !reply.OK && reply.Err == "" {
		t.Fatal("接口响应不符合约定")
	}
	return reply
}

func TestAirportLifecycle(t *testing.T) {
	airportTestStore(t)
	app := &App{}
	secret := randHex(16)
	var phase atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Query().Get("token") != secret {
			t.Error("刷新没有使用原订阅地址")
		}
		switch phase.Load() {
		case 0:
			io.WriteString(w, airportFixture)
		case 1:
			io.WriteString(w, "<html>"+secret)
		case 2:
			io.WriteString(w, "trojan://dummy@example.com:443#SG-03\ntrojan://dummy@example.com:443#"+secret)
		}
	}))
	defer server.Close()
	raw := server.URL + "/api/v1/client/" + secret + "?token=" + secret + "&type=1"
	private := []string{secret, server.URL, "/api/v1/", "example.com", "dummy", "password"}
	reply := callAirport(t, app.apiAirportImport, map[string]string{"name": raw, "url": raw}, private...)
	if !reply.OK || reply.Airport.Name != "***" || reply.Airport.Source != "http://***/***" || len(reply.Airport.Nodes) != 2 || reply.Airport.ID == "" {
		t.Fatalf("订阅导入失败：%s", reply.Err)
	}
	id := airportID{ID: reply.Airport.ID}
	file := callAirport(t, app.apiAirportImport, map[string]string{"name": "本地", "fileText": airportFixture}, private...)
	if !file.OK || file.Airport.Source != "本地文件" {
		t.Fatalf("文件导入失败：%s", file.Err)
	}
	saved, err := os.ReadFile(airports.path)
	if err != nil || !json.Valid(saved) || strings.Contains(string(saved), secret) || strings.Contains(string(saved), "dummy") {
		t.Fatal("本地记录未妥善保存")
	}
	phase.Store(1)
	if result := callAirport(t, app.apiAirportRefresh, id, private...); result.OK || !strings.Contains(result.Err, "网页") {
		t.Error("未正确拒绝失效订阅")
	}
	list := callAirport(t, app.apiAirportList, nil, private...)
	if !list.OK || len(list.Airports) != 2 || len(list.Airports[0].Nodes) != 2 {
		t.Fatal("刷新失败影响了原数据")
	}
	phase.Store(2)
	fresh := callAirport(t, app.apiAirportRefresh, id, private...)
	if !fresh.OK || fresh.Airport.ID != id.ID || len(fresh.Airport.Nodes) != 1 || fresh.Airport.Nodes[0].Name != "SG-03" {
		t.Fatal("刷新未更新节点")
	}
	if callAirport(t, app.apiAirportRefresh, airportID{ID: file.Airport.ID}).OK {
		t.Error("不应在线刷新本地文件")
	}
	old, err := airports.get(id.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !callAirport(t, app.apiAirportDelete, id).OK || airports.change(id.ID, &old) != errAirportMissing || callAirport(t, app.apiAirportDelete, id).OK {
		t.Error("删除后不应再更新")
	}
	if !callAirport(t, app.apiAirportDelete, airportID{ID: file.Airport.ID}).OK || callAirport(t, app.apiAirportList, nil).Airports == nil {
		t.Error("删除后应返回空数组")
	}
	if err := os.WriteFile(airports.path, []byte(secret), 0600); err != nil {
		t.Fatal(err)
	}
	if callAirport(t, app.apiAirportImport, map[string]string{"name": "本地", "fileText": airportFixture}, private...).OK {
		t.Error("不应覆盖损坏的存储")
	}
}

func TestAirportSubscriptionFormats(t *testing.T) {
	encode := base64.RawURLEncoding.EncodeToString
	vmess := `{"ps":"Japan 1","add":"example.com","port":"1234","id":"dummy-id","aid":2,"scy":"auto","tls":"tls","net":"ws","path":"/ws","host":"example.com","sni":"example.com"}`
	plain := strings.Join([]string{
		"ss://" + encode([]byte("aes-128-gcm:dummy:pass")) + "@example.com:443/?plugin=obfs-local%3Bobfs%3Dhttp#HK%2001",
		"ss://" + base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:dummy@example.com:8080")) + "#香港",
		"vmess://" + encode([]byte(vmess)),
		"vless://dummy-id@example.com:443?security=reality&pbk=sample-key&sid=abcd&fp=firefox&sni=example.com&flow=xtls-rprx-vision&type=tcp#🇺🇸1",
		"trojan://dummy%3Apass@example.com:8443?type=grpc&serviceName=demo&sni=example.com#Singapore",
		"hy2://dummy@example.com:8443?sni=example.com&insecure=1&obfs=salamander&obfs-password=dummy#台北",
		"hysteria2://dummy@example.com:443?alpn=h3#UK-1",
	}, "\r\n")
	for name, body := range map[string]string{"yaml": airportFixture, "plain": plain, "base64": base64.StdEncoding.EncodeToString([]byte(plain)), "url-safe": encode([]byte(plain))} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.UserAgent() != "clash.meta" || req.Header.Get("Referer") != "" || req.Header.Get("Authorization") != "" {
					t.Error("订阅请求头异常")
				}
				if req.URL.Path == "/start" {
					http.Redirect(w, req, "/result", http.StatusFound)
					return
				}
				io.WriteString(w, body)
			}))
			defer server.Close()
			proxies, err := fetchAirport(t.Context(), server.URL+"/start?token="+randHex(10))
			if err != nil {
				t.Fatal(err)
			}
			if name == "yaml" {
				if len(proxies) != 2 || !describeAirportNode(proxies[0]).UDP || describeAirportNode(proxies[1]).UDP || asObj(proxies[1]["ws-opts"])["path"] != "/ws" {
					t.Fatal("YAML 节点参数不完整")
				}
				return
			}
			if len(proxies) != 7 {
				t.Fatalf("节点数 %d", len(proxies))
			}
			for index, want := range []string{"ss/HK", "ss/HK", "vmess/JP", "vless/US", "trojan/SG", "hysteria2/TW", "hysteria2/GB"} {
				node := describeAirportNode(proxies[index])
				if node.Type+"/"+node.Region != want || !node.UDP || proxies[index]["server"] != "example.com" {
					t.Errorf("节点 %d 类型、地区或 UDP 不符", index)
				}
			}
			if proxies[0]["name"] != "HK 01" || proxies[0]["password"] != "dummy:pass" || proxies[0]["plugin"] != "obfs" || asObj(proxies[0]["plugin-opts"])["mode"] != "http" || proxies[1]["cipher"] != "aes-256-gcm" || proxies[1]["port"] != 8080 {
				t.Error("SS 解析错误")
			}
			vm := proxies[2]
			if vm["uuid"] != "dummy-id" || vm["port"] != 1234 || vm["alterId"] != 2 || vm["tls"] != true || asObj(vm["ws-opts"])["path"] != "/ws" || asObj(asObj(vm["ws-opts"])["headers"])["Host"] != "example.com" {
				t.Error("VMess 解析错误")
			}
			vl := proxies[3]
			real := asObj(vl["reality-opts"])
			if real["public-key"] != "sample-key" || real["short-id"] != "abcd" || vl["client-fingerprint"] != "firefox" || vl["servername"] != "example.com" || vl["flow"] != "xtls-rprx-vision" || vl["tls"] != true {
				t.Error("Reality 解析错误")
			}
			if proxies[4]["password"] != "dummy:pass" || asObj(proxies[4]["grpc-opts"])["grpc-service-name"] != "demo" || proxies[4]["sni"] != "example.com" {
				t.Error("Trojan 解析错误")
			}
			if proxies[5]["obfs-password"] != "dummy" || proxies[5]["skip-cert-verify"] != true || proxies[5]["obfs"] != "salamander" || proxies[6]["password"] != "dummy" {
				t.Error("Hy2 解析错误")
			}
		})
	}
}

func TestAirportBadSubscription(t *testing.T) {
	secret := randHex(12)
	for _, sample := range []struct{ body, want string }{
		{"", "为空"}, {"<html>" + secret, "网页"}, {"not*base64!", "有效"}, {"proxies: [{" + secret, "解析"},
		{"proxies: []", "没有"}, {"proxies: [null]", "无效"}, {"proxies: [{name: a, type: ss, server: example.com, port: 70000}]", "无效"},
		{"ss://bad", "格式"}, {"vmess://bad", "格式"}, {"vless://dummy@example.com:443?security=reality", "格式"},
		{"trojan://example.com:443", "格式"}, {strings.Repeat("a", airportLimit+1), "过大"},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			io.WriteString(w, sample.body)
		}))
		_, err := fetchAirport(t.Context(), server.URL+"/"+secret)
		server.Close()
		if err == nil || !strings.Contains(err.Error(), sample.want) || strings.Contains(err.Error(), secret) {
			t.Errorf("错误应包含 %s，实际为 %v", sample.want, err)
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { <-req.Context().Done() }))
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := fetchAirport(ctx, server.URL+"/"+secret); err == nil || !strings.Contains(err.Error(), "超时") || strings.Contains(err.Error(), secret) {
		t.Error("超时未脱敏")
	}
	if _, err := fetchAirport(t.Context(), "file:///"+secret); err == nil || strings.Contains(err.Error(), secret) {
		t.Error("协议未校验")
	}
}

func TestAirportSourceAndRegion(t *testing.T) {
	secret := randHex(10)
	raw := fmt.Sprintf("https://%s@example.com/%s?token=%s#%s", secret, secret, secret, secret)
	if maskAirportSource(raw) != "https://***/***" || maskAirportSource("%"+secret) != "***" || maskAirportSource("") != "本地文件" {
		t.Fatal("订阅源脱敏错误")
	}
	for name, want := range map[string]string{"高速 🇰🇷 01": "KR", "香港 02": "HK", "London 01": "GB", "United States": "US", "sg01": "SG", "HKG-1": "HK", "unknown": ""} {
		if got := airportRegion(name); got != want {
			t.Errorf("%s: %s != %s", name, got, want)
		}
	}
}

type airportConfig struct {
	Proxies   []map[string]any          `yaml:"proxies"`
	Providers map[string]map[string]any `yaml:"proxy-providers"`
	Groups    []struct {
		Name    string   `yaml:"name"`
		Type    string   `yaml:"type"`
		Proxies []string `yaml:"proxies"`
		Use     []string `yaml:"use"`
		Filter  string   `yaml:"filter"`
		URL     string   `yaml:"url"`
	} `yaml:"proxy-groups"`
	Rules []string `yaml:"rules"`
}

func TestAirportBuild(t *testing.T) {
	airportTestStore(t)
	sess := &session{remote: &Remote{}, info: &ServerInfo{IP: "203.0.113.20"}, outDir: t.TempDir()}
	app := &App{sess: sess, panelSess: sess, panel: &Panel{Remote: relayPanel{}, tok: &panelToken{}}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { io.WriteString(w, airportFixture) }))
	defer server.Close()
	secret := randHex(16)
	raw := server.URL + "/subscribe?token=" + secret
	for _, online := range []bool{true, false} {
		input := map[string]string{"name": "示例机场"}
		if online {
			input["url"] = raw
		} else {
			input["fileText"] = airportFixture
		}
		result := callAirport(t, app.apiAirportImport, input, secret)
		if !result.OK {
			t.Fatal(result.Err)
		}
		for _, mode := range []string{"auto", "nodes", "region"} {
			t.Run(fmt.Sprintf("online=%t/%s", online, mode), func(t *testing.T) {
				request := airportBuildRequest{AirportID: result.Airport.ID, Mode: mode, Nodes: []string{"🇭🇰 香港.1+"}, Region: "日本"}
				reply := callAirport(t, app.apiAirportBuild, request, secret, server.URL, "dummy")
				if !reply.OK || len(reply.Files) != 1 || !slices.Contains(reply.Warnings, airportUDPWarning) || slices.Contains(reply.Warnings, airportURLWarning) != online {
					t.Fatalf("导出结果异常：%s", reply.Err)
				}
				file := reply.Files[0]
				if file.Name != "日本_经机场.yaml" || file.Path != filepath.Join(sess.outDir, file.Name) {
					t.Error("输出文件名或目录有误")
				}
				data, err := os.ReadFile(file.Path)
				if err != nil {
					t.Fatal(err)
				}
				var config airportConfig
				if yaml.Unmarshal(data, &config) != nil || len(config.Groups) != 2 || !strings.Contains(string(data), "# "+airportUDPWarning) || !slices.Contains(config.Rules, "MATCH,PROXY") {
					t.Fatal("导出 YAML 不完整")
				}
				main, jump := config.Groups[0], config.Groups[1]
				if main.Name != "PROXY" || main.Type != "select" || len(main.Proxies) != 6 || jump.Name != "机场跳板" {
					t.Fatal("主组或跳板组配置异常")
				}
				byName := map[string]map[string]any{}
				for _, proxy := range config.Proxies {
					byName[getStr(proxy, "name")] = proxy
				}
				for index, name := range main.Proxies[:3] {
					via := byName[name]
					directName := main.Proxies[index+3]
					direct := byName[directName]
					if via["dialer-proxy"] != jump.Name || direct["dialer-proxy"] != nil || !strings.Contains(name, "经机场") || strings.Contains(directName, "经机场") || via["server"] != sess.info.IP || direct["server"] != sess.info.IP || via["port"] != direct["port"] || via["type"] != direct["type"] {
						t.Error("链式线路和直连兜底不匹配")
					}
				}
				if mode == "auto" {
					if jump.Type != "url-test" || jump.URL == "" || jump.Filter != "" {
						t.Fatal("自动测速配置错误")
					}
				} else if jump.Type != "select" {
					t.Fatal("手选模式配置错误")
				}
				wanted := []string{"🇭🇰 香港.1+", "Japan-02"}
				if mode == "nodes" {
					wanted = wanted[:1]
				} else if mode == "region" {
					wanted = wanted[1:]
				}
				if online {
					provider := config.Providers[airportProvider]
					if len(config.Proxies) != 6 || !slices.Equal(jump.Use, []string{airportProvider}) || provider["url"] != raw || provider["type"] != "http" || provider["interval"] == nil || asObj(provider["health-check"])["enable"] != true || strings.Count(string(data), secret) != 1 {
						t.Fatal("订阅引用配置错误")
					}
					if mode != "auto" {
						filter, err := regexp.Compile(jump.Filter)
						if err != nil || !filter.MatchString(wanted[0]) || filter.MatchString(wanted[0]+"extra") || filter.MatchString("🇭🇰 香港x111") || filter.MatchString("Japan-02") != (mode == "region") {
							t.Fatal("节点名称未精确匹配")
						}
					}
				} else {
					if len(config.Providers) != 0 || !slices.Equal(jump.Proxies, wanted) || strings.Contains(string(data), secret) {
						t.Fatal("内联组选择错误")
					}
					for _, name := range wanted {
						if byName[name]["password"] != "dummy" {
							t.Error("内联节点缺少认证字段")
						}
					}
				}
			})
		}
		for _, request := range []airportBuildRequest{{Mode: "unknown"}, {Mode: "region", Region: "US"}, {Mode: "nodes"}, {Mode: "nodes", Nodes: []string{"Japan-02", "missing"}}} {
			request.AirportID = result.Airport.ID
			if callAirport(t, app.apiAirportBuild, request, secret).OK {
				t.Error("不应接受空选择、失效节点或未知模式")
			}
		}
	}
}

func TestAirportRealityHybrid(t *testing.T) {
	for _, body := range []string{
		"vless://dummy-id@example.com:443?security=reality&pbk=sample-key&sid=1234&support-x25519mlkem768=1#JP-1",
		`proxies:
  - name: JP-1
    type: vless
    server: example.com
    port: 443
    uuid: dummy-id
    tls: true
    reality-opts: {public-key: sample-key, short-id: '1234', support-x25519mlkem768: true}`,
	} {
		record := airportRecord{}
		if err := record.populate(t.Context(), body); err != nil {
			t.Fatal(err)
		}
		lines := buildEndpointLines(PClient{}, []Inbound{{Protocol: "vless", Port: 443, Enable: true, Stream: json.RawMessage(`{"security":"reality"}`)}}, "203.0.113.21", "出口", nil)
		data, hy2, err := buildAirportClash(lines, true, record, "auto", []string{"JP-1"})
		var config airportConfig
		if err != nil || hy2 || yaml.Unmarshal(data, &config) != nil || len(config.Proxies) != 3 || !slices.Contains(config.Rules, "MATCH,DIRECT") || strings.Contains(string(data), airportUDPWarning) {
			t.Fatal("Reality 回国配置生成失败")
		}
		real := asObj(config.Proxies[0]["reality-opts"])
		if real["support-x25519mlkem768"] != true || real["short-id"] != "1234" || real["public-key"] != "sample-key" {
			t.Error("未保留 Reality 混合密钥选项")
		}
	}
}

func TestAirportRoutes(t *testing.T) {
	app := &App{token: randHex(16)}
	routes := app.routes()
	for name, handler := range map[string]http.HandlerFunc{"import": app.apiAirportImport, "list": app.apiAirportList, "delete": app.apiAirportDelete, "refresh": app.apiAirportRefresh, "build": app.apiAirportBuild} {
		req := httptest.NewRequest(http.MethodGet, "/api/airport/"+name, nil)
		response := httptest.NewRecorder()
		routes.ServeHTTP(response, req)
		if response.Code != http.StatusForbidden {
			t.Errorf("%s 未经过授权检查", name)
		}
		response = httptest.NewRecorder()
		handler(response, req)
		if response.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s 未拒绝 GET", name)
		}
	}
}
