package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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
