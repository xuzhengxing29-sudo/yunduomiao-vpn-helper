package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeXUI 模拟服务器上的 3x-ui：记录收到的命令，按脚本内容返回结果。
// newVersion=true 时模拟新版：getApiToken 每次都重新生成令牌，旧令牌立刻作废。
type fakeXUI struct {
	mu         sync.Mutex
	newVersion bool
	noTokenCmd bool   // 很老的版本：没有 -getApiToken
	envToken   string // install-result.env 里的令牌
	password   string
	valid      string // 面板当前认可的令牌
	always401  bool
	seq        int
	delay      time.Duration

	loads, tokenCalls, apiCalls int
	log                         io.Writer
}

func (f *fakeXUI) LogWriter() io.Writer { return f.log }

func (f *fakeXUI) regenerate() string {
	f.seq++
	f.valid = fmt.Sprintf("tok-%d-%x", f.seq, f.seq*7919)
	return f.valid
}

// getApiToken 的输出（调用方持锁）。
func (f *fakeXUI) tokenOutputLocked() string {
	f.tokenCalls++
	if f.noTokenCmd {
		return "flag provided but not defined: -getApiToken\n"
	}
	if f.newVersion {
		tok := f.regenerate()
		return "There are 2 API token(s) configured. Existing tokens cannot be retrieved in plaintext because only hashes are stored.\n" +
			`The API token "cli-fallback" has been regenerated (any previous one is now invalid): apiToken: ` + tok + "\n"
	}
	return "apiToken: " + f.valid + "\n"
}

func (f *fakeXUI) envLocked() string {
	s := "XUI_USERNAME=admin\nXUI_PASSWORD='" + f.password + "'\nXUI_PANEL_PORT=2053\nXUI_WEB_BASE_PATH=/secret\n"
	if f.envToken != "" {
		s += "XUI_API_TOKEN='" + f.envToken + "'\n"
	}
	return s
}

func (f *fakeXUI) RunStdin(stdin, script string) (string, error) {
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var out string
	switch {
	case strings.Contains(script, "setting -show"): // LoadPanel
		f.loads++
		out = f.envLocked() + "---SHOW\nusername: admin\nport: 2053\nwebBasePath: /secret\n---TOKEN\n"
		// 模拟脚本里的条件：install-result.env 没有令牌才调用 getApiToken。
		if strings.Contains(script, "getApiToken") && f.envToken == "" {
			out += f.tokenOutputLocked()
		}
		out += "---CERT\ncert: \n"
	case strings.HasPrefix(script, xuiTokenScript): // 刷新令牌
		out = f.tokenOutputLocked() + "---ENV\n"
		if f.envToken != "" {
			out += "XUI_API_TOKEN='" + f.envToken + "'\n"
		}
	case strings.Contains(script, "__HTTP__"): // Panel.Call
		f.apiCalls++
		tok, _, _ := strings.Cut(stdin, "\n")
		if tok != "" && tok == f.valid && !f.always401 {
			out = `{"success":true,"msg":"","obj":[]}` + "\n__HTTP__200"
		} else {
			out = `{"message":"Unauthorized"}` + "\n__HTTP__401"
		}
	default:
		return "", fmt.Errorf("unexpected script: %.60s", script)
	}
	if f.log != nil {
		_, _ = io.WriteString(f.log, out+"\n")
	}
	return out, nil
}

func (f *fakeXUI) counts() (loads, tokenCalls, apiCalls int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.loads, f.tokenCalls, f.apiCalls
}

func TestLoadPanelConcurrentOnlyOnce(t *testing.T) {
	sess := &session{remote: &Remote{}, info: &ServerInfo{IP: "203.0.113.9"}}
	a := &App{sess: sess}
	var calls atomic.Int32
	orig := loadPanelFn
	defer func() { loadPanelFn = orig }()
	loadPanelFn = func(s *session) (*Panel, error) {
		calls.Add(1)
		time.Sleep(50 * time.Millisecond)
		return &Panel{PublicURL: "x"}, nil
	}

	const n = 20
	var wg sync.WaitGroup
	results := make([]*Panel, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			p, err := a.loadPanel()
			if err != nil {
				t.Errorf("loadPanel: %v", err)
			}
			results[i] = p
		}(i)
	}
	wg.Wait()
	if c := calls.Load(); c != 1 {
		t.Fatalf("LoadPanel ran %d times, want 1", c)
	}
	for i := 1; i < n; i++ {
		if results[i] != results[0] {
			t.Fatalf("callers got different panels")
		}
	}
	// 之后直接用缓存。
	if _, err := a.loadPanel(); err != nil || calls.Load() != 1 {
		t.Fatalf("cached loadPanel: err=%v calls=%d", err, calls.Load())
	}
}

func TestLoadPanelConcurrentErrorShared(t *testing.T) {
	sess := &session{remote: &Remote{}, info: &ServerInfo{IP: "203.0.113.9"}}
	a := &App{sess: sess}
	var calls atomic.Int32
	orig := loadPanelFn
	defer func() { loadPanelFn = orig }()
	loadPanelFn = func(s *session) (*Panel, error) {
		calls.Add(1)
		time.Sleep(30 * time.Millisecond)
		return nil, errors.New("boom")
	}
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := a.loadPanel(); err == nil {
				t.Error("want error")
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("LoadPanel ran %d times, want 1", calls.Load())
	}
	// 失败不缓存：下一次会重新加载。
	_, _ = a.loadPanel()
	if calls.Load() != 2 {
		t.Fatalf("failed load should not be cached, calls=%d", calls.Load())
	}
}

func TestLoadPanelPanicDoesNotHang(t *testing.T) {
	sess := &session{remote: &Remote{}, info: &ServerInfo{IP: "203.0.113.9"}}
	a := &App{sess: sess}
	orig := loadPanelFn
	defer func() { loadPanelFn = orig }()
	loadPanelFn = func(s *session) (*Panel, error) { panic("nil map") }
	if _, err := a.loadPanel(); err == nil || !strings.Contains(err.Error(), "程序出错") {
		t.Fatalf("err = %v", err)
	}
	loadPanelFn = func(s *session) (*Panel, error) { return &Panel{}, nil }
	done := make(chan struct{})
	go func() { _, _ = a.loadPanel(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("loadPanel hung after a panic")
	}
}

// 真实 LoadPanel 并发调用：新版 3x-ui 下只生成一次令牌。
func TestLoadPanelConcurrentTokenGeneratedOnce(t *testing.T) {
	f := &fakeXUI{newVersion: true, password: "panel-pass-1", delay: 20 * time.Millisecond}
	var wg sync.WaitGroup
	panels := make([]*Panel, 8)
	for i := range panels {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			p, err := LoadPanel(f, "203.0.113.9")
			if err != nil {
				t.Errorf("LoadPanel: %v", err)
			}
			panels[i] = p
		}(i)
	}
	wg.Wait()
	_, tokenCalls, _ := f.counts()
	if tokenCalls != 1 {
		t.Fatalf("getApiToken called %d times, want 1", tokenCalls)
	}
	for _, p := range panels {
		if _, err := p.Clients(); err != nil {
			t.Fatalf("Clients with shared token: %v", err)
		}
	}
}

func TestPanelCall401RefreshesAndRetries(t *testing.T) {
	f := &fakeXUI{newVersion: true, password: "panel-pass-2"}
	p, err := LoadPanel(f, "203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Clients(); err != nil {
		t.Fatalf("first call: %v", err)
	}
	// 别处（另一个实例/用户在服务器上）运行了 getApiToken，令牌被作废。
	f.mu.Lock()
	f.regenerate()
	f.mu.Unlock()
	_, before, _ := f.counts()

	if _, err := p.Clients(); err != nil {
		t.Fatalf("call after token invalidated: %v", err)
	}
	_, after, apiCalls := f.counts()
	if after-before != 1 {
		t.Fatalf("refreshed %d times, want 1", after-before)
	}
	if apiCalls != 3 { // 成功 1 + 401 1 + 重试 1
		t.Fatalf("api calls = %d, want 3", apiCalls)
	}
	f.mu.Lock()
	valid := f.valid
	f.mu.Unlock()
	if p.Token() != valid {
		t.Fatalf("panel token not updated")
	}
}

func TestPanelConcurrent401MergedIntoOneRefresh(t *testing.T) {
	f := &fakeXUI{newVersion: true, password: "panel-pass-3"}
	p, err := LoadPanel(f, "203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.regenerate() // 令牌被外部作废
	f.mu.Unlock()
	_, before, _ := f.counts()

	// 同一连接上的另一个 Panel（例如体检任务自己加载的）也共用令牌。
	p2, err := LoadPanel(f, "203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			pp := p
			if i%2 == 1 {
				pp = p2
			}
			if _, err := pp.Clients(); err != nil {
				t.Errorf("concurrent call %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()
	_, after, _ := f.counts()
	if after-before != 1 {
		t.Fatalf("concurrent 401s refreshed %d times, want 1", after-before)
	}
}

func TestPanelPersistent401RefreshesOnceThenChineseError(t *testing.T) {
	f := &fakeXUI{newVersion: true, password: "panel-pass-4", always401: true}
	p, err := LoadPanel(f, "203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	_, base, _ := f.counts()

	_, err = p.Clients()
	if err == nil || !strings.Contains(err.Error(), "面板令牌无效，请在 3x-ui 面板 设置→API 令牌 检查") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("raw 401 leaked into message: %v", err)
	}
	_, tc, apiCalls := f.counts()
	if tc-base != 1 || apiCalls != 2 {
		t.Fatalf("refreshes=%d apiCalls=%d, want 1 and 2", tc-base, apiCalls)
	}
	// 冷却期内后续请求不再重新生成令牌。
	for i := 0; i < 3; i++ {
		if _, err := p.ServerStatus(); err == nil {
			t.Fatal("want error")
		}
	}
	_, tc, _ = f.counts()
	if tc-base != 1 {
		t.Fatalf("token regenerated %d times during cooldown, want 1", tc-base)
	}
}

func TestPanelOldVersionTokenStillWorks(t *testing.T) {
	// 旧版：getApiToken 直接返回现有令牌。
	f := &fakeXUI{password: "pp"}
	f.valid = "existing-token-abc"
	p, err := LoadPanel(f, "203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	if p.Token() != "existing-token-abc" {
		t.Fatalf("token = %q", p.Token())
	}
	if _, err := p.Clients(); err != nil {
		t.Fatal(err)
	}
	// 令牌真的不对时：旧版 getApiToken 返回同一个，不应死循环，直接报中文错误。
	f.mu.Lock()
	f.always401 = true
	f.mu.Unlock()
	if _, err := p.Clients(); err == nil || !errors.Is(err, errPanelToken) {
		t.Fatalf("err = %v", err)
	}
}

func TestPanelEnvTokenOnly(t *testing.T) {
	// 很老的版本没有 -getApiToken，只有 install-result.env 里有令牌。
	f := &fakeXUI{noTokenCmd: true, password: "pp", envToken: "env-token-xyz"}
	f.valid = "env-token-xyz"
	p, err := LoadPanel(f, "203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	if p.Token() != "env-token-xyz" {
		t.Fatalf("token = %q", p.Token())
	}
	if _, err := p.Clients(); err != nil {
		t.Fatal(err)
	}
	if _, tc, _ := f.counts(); tc != 0 {
		t.Fatalf("getApiToken called %d times, want 0 when env has a token", tc)
	}
}

func TestPanelStaleEnvTokenRefreshedOnNewVersion(t *testing.T) {
	// 新版：安装记录里的令牌已经失效，第一次 401 后自动刷新。
	f := &fakeXUI{newVersion: true, password: "pp", envToken: "stale-env-token"}
	f.valid = "something-else"
	p, err := LoadPanel(f, "203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Clients(); err != nil {
		t.Fatalf("Clients: %v", err)
	}
	if _, tc, _ := f.counts(); tc != 1 {
		t.Fatalf("getApiToken called %d times, want 1", tc)
	}
}

func TestRunLogHidesPanelSecrets(t *testing.T) {
	var buf bytes.Buffer
	rw := &redactWriter{w: &buf, secrets: []string{"ssh-pass-xyz"}}
	f := &fakeXUI{newVersion: true, password: "Panel#Pass-77", log: rw}
	p, err := LoadPanel(f, "203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	tok1 := p.Token()
	f.mu.Lock()
	f.regenerate()
	f.mu.Unlock()
	if _, err := p.Clients(); err != nil {
		t.Fatal(err)
	}
	tok2 := p.Token()
	// 之后日志里再出现这些值（例如某条命令回显）也要隐藏。
	fmt.Fprintf(rw, "echo %s %s %s ssh-pass-xyz\n", "Panel#Pass-77", tok1, tok2)
	fmt.Fprintf(rw, "header = \"Authorization: Bearer %s\"\n", "raw-bearer-value-123")

	logText := buf.String()
	for _, secret := range []string{"Panel#Pass-77", tok1, tok2, "ssh-pass-xyz", "raw-bearer-value-123"} {
		if secret != "" && strings.Contains(logText, secret) {
			t.Fatalf("log leaks %q:\n%s", secret, logText)
		}
	}
	for _, want := range []string{"XUI_PASSWORD=***", "apiToken: ***", "Authorization: Bearer ***"} {
		if !strings.Contains(logText, want) {
			t.Fatalf("log missing %q:\n%s", want, logText)
		}
	}
}

func TestRedactPatterns(t *testing.T) {
	in := "XUI_PASSWORD='p@ss w'\nXUI_API_TOKEN=abc.def\n  apiToken:   zzz999\nAuthorization: Bearer qqq111\nXUI_USERNAME=admin\n"
	out := redactText(in, nil)
	for _, leak := range []string{"p@ss", "abc.def", "zzz999", "qqq111"} {
		if strings.Contains(out, leak) {
			t.Fatalf("leak %q in %q", leak, out)
		}
	}
	if !strings.Contains(out, "XUI_USERNAME=admin") {
		t.Fatalf("over-redacted: %q", out)
	}
}

func TestRedactWriterConcurrent(t *testing.T) {
	var mu sync.Mutex
	var buf bytes.Buffer
	w := writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return buf.Write(p)
	})
	rw := &redactWriter{w: w, secrets: []string{"topsecret"}}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				fmt.Fprintf(rw, "g%d line %d topsecret\n", g, i)
				if i%10 == 0 {
					rw.AddSecrets(fmt.Sprintf("extra-%d", i))
				}
			}
		}(g)
	}
	wg.Wait()
	if n := strings.Count(buf.String(), "\n"); n != 8*200 {
		t.Fatalf("lines = %d, want %d", n, 8*200)
	}
	if strings.Contains(buf.String(), "topsecret") {
		t.Fatal("secret leaked")
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestSafeServeRecoversPanic(t *testing.T) {
	dir := t.TempDir()
	origPath := crashLogPath
	crashLogPath = func() string { return filepath.Join(dir, "输出", "崩溃日志.txt") }
	defer func() { crashLogPath = origPath }()
	registerSecrets("crash-secret-pw")

	a := &App{}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/exits", nil)
	a.safeServe("/api/exits", func(w http.ResponseWriter, r *http.Request) {
		var p *Panel
		_ = p.LocalURL + "crash-secret-pw" // nil 指针解引用
	}, rec, req)

	var body struct {
		OK  bool   `json:"ok"`
		Err string `json:"err"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("response not JSON: %q", rec.Body.String())
	}
	if body.OK || !strings.Contains(body.Err, "程序内部出错") || !strings.Contains(body.Err, "输出/崩溃日志.txt") {
		t.Fatalf("body = %+v", body)
	}
	b, err := os.ReadFile(filepath.Join(dir, "输出", "崩溃日志.txt"))
	if err != nil {
		t.Fatal(err)
	}
	log := string(b)
	if !strings.Contains(log, "/api/exits") || !strings.Contains(log, "goroutine") {
		t.Fatalf("crash log missing details:\n%s", log)
	}

	// panic 内容里带密码/令牌时，响应和崩溃日志都不能出现明文。
	rec2 := httptest.NewRecorder()
	a.safeServe("/api/status", func(w http.ResponseWriter, r *http.Request) {
		panic("bad state apiToken: tok-leak-1 pw=crash-secret-pw")
	}, rec2, req)
	b, _ = os.ReadFile(filepath.Join(dir, "输出", "崩溃日志.txt"))
	for _, leak := range []string{"tok-leak-1", "crash-secret-pw"} {
		if strings.Contains(string(b), leak) || strings.Contains(rec2.Body.String(), leak) {
			t.Fatalf("leak %q\nlog:\n%s\nresp: %s", leak, b, rec2.Body.String())
		}
	}
}

func TestExplainNetErrEOF(t *testing.T) {
	raw := "https://api.deepseek.com/v1/chat/completions"
	cases := []error{
		&url.Error{Op: "Post", URL: raw, Err: io.EOF},
		errors.New(`Post "` + raw + `": EOF`),
		errors.New("read tcp 1.2.3.4:5->6.7.8.9:443: wsarecv: An existing connection was forcibly closed by the remote host."),
		errors.New("read: connection reset by peer"),
	}
	for _, c := range cases {
		msg := explainNetErr(raw, c, 90).Error()
		if !strings.Contains(msg, "连接被中途断开") || !strings.Contains(msg, "TUN/全局模式") || !strings.Contains(msg, "api.deepseek.com 设为直连") {
			t.Fatalf("%v -> %q", c, msg)
		}
	}
}

func TestAITransportUsesEnvProxy(t *testing.T) {
	tr, ok := aiTransport.(*http.Transport)
	if !ok || tr.Proxy == nil {
		t.Fatal("aiTransport must use http.ProxyFromEnvironment")
	}
}
