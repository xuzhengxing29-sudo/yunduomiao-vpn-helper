package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// ---------- 进程内模拟 SSH 服务器（只监听 127.0.0.1，绝不连接真实 VPS） ----------

var (
	testHostKeyOnce sync.Once
	testHostSigner  ssh.Signer
)

// 所有模拟服务器共用一个主机密钥，否则 known_hosts.txt 里 127.0.0.1 的指纹会对不上。
func testHostKey(t *testing.T) ssh.Signer {
	testHostKeyOnce.Do(func() {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			panic(err)
		}
		s, err := ssh.NewSignerFromKey(priv)
		if err != nil {
			panic(err)
		}
		testHostSigner = s
	})
	return testHostSigner
}

type mockSSH struct {
	t        *testing.T
	ln       net.Listener
	cfg      *ssh.ServerConfig
	mu       sync.Mutex
	conns    []net.Conn
	accepted atomic.Int32 // 成功握手的连接数
	attempts atomic.Int32 // TCP 连接次数（含被拒绝的）
	refuse   atomic.Int32 // 接下来要直接掐掉的连接数
	freezeKA atomic.Bool  // 不回应保活包（模拟网络半断）
	execs    atomic.Int32
}

func startMockSSH(t *testing.T, password string) *mockSSH {
	t.Helper()
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) == password {
				return nil, nil
			}
			return nil, fmt.Errorf("bad password")
		},
	}
	cfg.AddHostKey(testHostKey(t))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := &mockSSH{t: t, ln: ln, cfg: cfg}
	go m.serve()
	t.Cleanup(func() {
		_ = ln.Close()
		m.dropAll()
	})
	return m
}

func (m *mockSSH) port() string {
	return fmt.Sprint(m.ln.Addr().(*net.TCPAddr).Port)
}

func (m *mockSSH) serve() {
	for {
		c, err := m.ln.Accept()
		if err != nil {
			return
		}
		m.attempts.Add(1)
		if m.refuse.Load() > 0 {
			m.refuse.Add(-1)
			_ = c.Close()
			continue
		}
		m.mu.Lock()
		m.conns = append(m.conns, c)
		m.mu.Unlock()
		go m.handle(c)
	}
}

// dropAll 从服务器这边强制断开所有连接。
func (m *mockSSH) dropAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.conns {
		_ = c.Close()
	}
	m.conns = nil
}

func (m *mockSSH) handle(c net.Conn) {
	sc, chans, reqs, err := ssh.NewServerConn(c, m.cfg)
	if err != nil {
		_ = c.Close()
		return
	}
	m.accepted.Add(1)
	defer sc.Close()
	go func() {
		for req := range reqs {
			if req.Type == "keepalive@openssh.com" && m.freezeKA.Load() {
				continue // 不回应
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		}
	}()
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "only session")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go m.session(ch, creqs)
	}
}

func (m *mockSSH) session(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for req := range reqs {
		if req.Type != "exec" {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			continue
		}
		var p struct{ Cmd string }
		_ = ssh.Unmarshal(req.Payload, &p)
		_ = req.Reply(true, nil)
		stdin, _ := io.ReadAll(ch)
		m.execs.Add(1)
		fmt.Fprintf(ch, "cmd=%s\nstdin=%s\n", p.Cmd, stdin)
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
		return
	}
}

// ---------- 辅助 ----------

// testExeDirSafe 确认 exeDir() 是 go test 的临时目录，避免碰到用户真实的数据文件。
func testExeDirSafe(t *testing.T) string {
	t.Helper()
	d := exeDir()
	tmp, _ := filepath.EvalSymlinks(os.TempDir())
	dd, _ := filepath.EvalSymlinks(d)
	if !strings.Contains(strings.ToLower(dd), "go-build") &&
		!(tmp != "" && strings.HasPrefix(strings.ToLower(dd), strings.ToLower(tmp))) {
		t.Skipf("exeDir %s 不是临时目录，跳过以免改动真实数据", d)
	}
	return d
}

func fastReconnect(t *testing.T, backoff ...time.Duration) {
	t.Helper()
	oldB, oldA, oldW := reconnectBackoff, autoReconnect.Load(), reconnectWaitMax
	oldKE, oldKT := keepAliveEvery, keepAliveTimeout
	if len(backoff) == 0 {
		backoff = []time.Duration{20 * time.Millisecond, 40 * time.Millisecond, 80 * time.Millisecond, 160 * time.Millisecond, 320 * time.Millisecond}
	}
	reconnectBackoff = backoff
	autoReconnect.Store(true)
	reconnectWaitMax = 20 * time.Second
	t.Cleanup(func() {
		reconnectBackoff, reconnectWaitMax = oldB, oldW
		autoReconnect.Store(oldA)
		keepAliveEvery, keepAliveTimeout = oldKE, oldKT
	})
}

func dialMock(t *testing.T, m *mockSSH, pass string) *Remote {
	t.Helper()
	d := testExeDirSafe(t)
	_ = os.Remove(filepath.Join(d, "known_hosts.txt"))
	r, err := Dial("127.0.0.1", m.port(), "root", pass, "", "", func(string) bool { return true }, nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func waitFor(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("超时：%s", what)
}

// ---------- 根因 A：旧实现断线后 ssh.Client 永久失效 ----------

func TestRootCauseA_DeadClientNeverRecovers(t *testing.T) {
	m := startMockSSH(t, "pw")
	cli, err := ssh.Dial("tcp", "127.0.0.1:"+m.port(), &ssh.ClientConfig{
		User: "root", Auth: []ssh.AuthMethod{ssh.Password("pw")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	m.dropAll()
	_ = cli.Wait()
	// 旧代码里 keepAlive 此时直接 return，没有任何地方重建 Client，之后每次操作都失败：
	for i := 0; i < 3; i++ {
		if s, err := cli.NewSession(); err == nil {
			s.Close()
			t.Fatal("断开后的旧连接居然还能开会话")
		}
	}
}

// ---------- 断线自动重连 ----------

func TestReconnectAfterForcedDisconnect(t *testing.T) {
	fastReconnect(t)
	m := startMockSSH(t, "pw")
	r := dialMock(t, m, "pw")
	if out, err := r.RunStdin("", "echo before"); err != nil || !strings.Contains(out, "echo before") {
		t.Fatalf("断线前执行失败: %q %v", out, err)
	}
	old := r.Client
	m.dropAll()
	waitFor(t, 5*time.Second, "重连完成", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.Client != old && r.state == stateConnected
	})
	out, err := r.RunStdin("", "echo after")
	if err != nil || !strings.Contains(out, "echo after") {
		t.Fatalf("重连后执行失败: %q %v", out, err)
	}
	out2, code, _, err := r.Exec("ls", 5*time.Second)
	if err != nil || code != 0 || !strings.Contains(out2, "cmd=") {
		t.Fatalf("重连后 Exec 失败: %q %d %v", out2, code, err)
	}
	if got := m.accepted.Load(); got != 2 {
		t.Fatalf("期望握手 2 次（登录 + 重连），实际 %d", got)
	}
	if r.State() != stateConnected {
		t.Fatalf("state = %v", r.State())
	}
}

// 断线后立刻调用（还没发现断线 / 正在重连），调用应等待重连完成而不是报错。
func TestCallWaitsForReconnect(t *testing.T) {
	fastReconnect(t, 100*time.Millisecond, 100*time.Millisecond, 100*time.Millisecond, 100*time.Millisecond, 100*time.Millisecond)
	m := startMockSSH(t, "pw")
	r := dialMock(t, m, "pw")
	m.refuse.Store(2) // 前两次重连被掐断，第三次才成功
	m.dropAll()

	var sawReconnecting atomic.Bool
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			if r.State() == stateReconnecting {
				sawReconnecting.Store(true)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()
	start := time.Now()
	out, err := r.RunStdin("", "echo during")
	close(stop)
	if err != nil || !strings.Contains(out, "echo during") {
		t.Fatalf("重连期间的调用没有等到重连: %q %v", out, err)
	}
	if time.Since(start) < 250*time.Millisecond {
		t.Fatalf("调用太快返回（%v），说明没有经过重连等待", time.Since(start))
	}
	if !sawReconnecting.Load() {
		t.Fatal("没有观察到 reconnecting 状态")
	}
	if a := m.attempts.Load(); a != 4 {
		t.Fatalf("期望 TCP 连接 4 次（登录 1 + 被拒 2 + 成功 1），实际 %d", a)
	}
}

func TestReconnectGivesUpAfterFiveTries(t *testing.T) {
	fastReconnect(t)
	m := startMockSSH(t, "pw")
	r := dialMock(t, m, "pw")
	m.refuse.Store(100)
	m.dropAll()
	_, err := r.RunStdin("", "echo x")
	if err == nil || err != errConnLost {
		t.Fatalf("期望 errConnLost，得到 %v", err)
	}
	if r.State() != stateDisconnected {
		t.Fatalf("state = %v", r.State())
	}
	if a := m.attempts.Load(); a != 1+5 {
		t.Fatalf("期望重连 5 次，实际 TCP 连接 %d 次（含登录 1 次）", a)
	}
}

func TestReconnectStopsOnAuthFailure(t *testing.T) {
	fastReconnect(t)
	m := startMockSSH(t, "pw")
	r := dialMock(t, m, "pw")
	r.Password = "changed-elsewhere"
	m.dropAll()
	if _, err := r.RunStdin("", "x"); err != errConnLost {
		t.Fatalf("期望 errConnLost，得到 %v", err)
	}
	if a := m.attempts.Load(); a != 2 {
		t.Fatalf("密码错误应只尝试 1 次就放弃（避免触发封禁），实际 TCP 连接 %d 次", a)
	}
}

func TestReconnectUsesUpdatedPassword(t *testing.T) {
	fastReconnect(t)
	m := startMockSSH(t, "pw")
	r := dialMock(t, m, "pw")
	// 模拟 tools.go 里改密码：服务器密码变了，会话里的 Password 也随之更新。
	m.cfg.PasswordCallback = func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
		if string(pass) == "newpw" {
			return nil, nil
		}
		return nil, fmt.Errorf("bad")
	}
	r.Password = "newpw"
	m.dropAll()
	if out, err := r.RunStdin("", "echo ok"); err != nil || !strings.Contains(out, "echo ok") {
		t.Fatalf("用新密码重连失败: %q %v", out, err)
	}
}

func TestAutoReconnectOff(t *testing.T) {
	fastReconnect(t)
	autoReconnect.Store(false)
	m := startMockSSH(t, "pw")
	r := dialMock(t, m, "pw")
	m.dropAll()
	waitFor(t, 3*time.Second, "进入 disconnected", func() bool { return r.State() == stateDisconnected })
	if _, err := r.RunStdin("", "x"); err != errConnLost {
		t.Fatalf("期望 errConnLost，得到 %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	if a := m.attempts.Load(); a != 1 {
		t.Fatalf("关闭自动重连后不应再连，实际 TCP 连接 %d 次", a)
	}
}

func TestCloseDoesNotReconnect(t *testing.T) {
	fastReconnect(t)
	m := startMockSSH(t, "pw")
	r := dialMock(t, m, "pw")
	_ = r.Close()
	time.Sleep(300 * time.Millisecond)
	if a := m.attempts.Load(); a != 1 {
		t.Fatalf("主动关闭后不应重连，实际 TCP 连接 %d 次", a)
	}
	if r.State() != stateDisconnected {
		t.Fatalf("state = %v", r.State())
	}
	if _, err := r.RunStdin("", "x"); err == nil {
		t.Fatal("关闭后执行命令应失败")
	}
}

// main.go 的 session.close() 直接关 r.Client，这种本机主动关闭也不能触发重连。
func TestLocalClientCloseDoesNotReconnect(t *testing.T) {
	fastReconnect(t)
	m := startMockSSH(t, "pw")
	r := dialMock(t, m, "pw")
	_ = r.Client.Close()
	waitFor(t, 3*time.Second, "进入 disconnected", func() bool { return r.State() == stateDisconnected })
	time.Sleep(300 * time.Millisecond)
	if a := m.attempts.Load(); a != 1 {
		t.Fatalf("本机关闭后不应重连，实际 TCP 连接 %d 次", a)
	}
}

// 保活包没有回应（网络半断）也要能发现并重连。
func TestKeepAliveTimeoutTriggersReconnect(t *testing.T) {
	fastReconnect(t)
	keepAliveEvery = 50 * time.Millisecond
	keepAliveTimeout = 100 * time.Millisecond
	m := startMockSSH(t, "pw")
	m.freezeKA.Store(true)
	r := dialMock(t, m, "pw")
	waitFor(t, 5*time.Second, "保活超时后重连", func() bool { return m.accepted.Load() >= 2 })
	m.freezeKA.Store(false)
	waitFor(t, 5*time.Second, "回到 connected", func() bool { return r.State() == stateConnected })
	if out, err := r.RunStdin("", "echo ka"); err != nil || !strings.Contains(out, "echo ka") {
		t.Fatalf("保活重连后执行失败: %q %v", out, err)
	}
}

// ---------- /api/conn/status ----------

func TestConnStatusAPI(t *testing.T) {
	fastReconnect(t, 300*time.Millisecond, 300*time.Millisecond, 300*time.Millisecond, 300*time.Millisecond, 300*time.Millisecond)
	a := &App{token: "tok", lastSeen: time.Now()}

	get := func() map[string]any {
		rec := httptest.NewRecorder()
		a.apiConnStatus(rec, httptest.NewRequest("GET", "/api/conn/status", nil))
		var m map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	if m := get(); m["ok"] != true || m["state"] != "disconnected" || m["server"] != "" {
		t.Fatalf("未登录: %v", m)
	}

	srv := startMockSSH(t, "pw")
	r := dialMock(t, srv, "pw")
	a.sess = &session{remote: r}
	if m := get(); m["state"] != "connected" || m["server"] != "root@127.0.0.1" {
		t.Fatalf("已登录: %v", m)
	}
	srv.dropAll()
	waitFor(t, 3*time.Second, "reconnecting", func() bool { return get()["state"] == "reconnecting" })
	waitFor(t, 5*time.Second, "connected", func() bool { return get()["state"] == "connected" })

	// 路由已注册且经过 guard：错 token 403，对 token 不是 404。
	h := a.routes()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/conn/status", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("没 token 应 403，得到 %d", rec.Code)
	}
	req := httptest.NewRequest("GET", "/api/conn/status", nil)
	req.Header.Set("X-Token", "tok")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusNotFound {
		t.Fatal("/api/conn/status 没有注册")
	}
}

// ---------- 空闲退出（根因 B） ----------

func TestIdleNoExitWhenPingStops60s(t *testing.T) {
	a := &App{lastSeen: time.Unix(1_000_000, 0)}
	iw := &idleWatch{}
	now := a.lastSeen
	for i := 0; i < 20; i++ { // 每 3 秒检查一次，共 60 秒，期间没有 ping
		now = now.Add(3 * time.Second)
		if a.idleCheck(iw, now) {
			t.Fatalf("ping 停了 %v 就退出了", now.Sub(a.lastSeen))
		}
	}
	// 旧规则（15 秒）在这里早就退出了。
	if now.Sub(a.lastSeen) <= 15*time.Second {
		t.Fatal("测试设置有误")
	}
}

func TestIdleMinimizedThrottledPing(t *testing.T) {
	// 窗口最小化：浏览器把定时器降到约 1 分钟一次。
	a := &App{lastSeen: time.Unix(1_000_000, 0)}
	iw := &idleWatch{}
	now := a.lastSeen
	for i := 1; i <= 600; i++ { // 30 分钟
		now = now.Add(3 * time.Second)
		if i%20 == 0 {
			a.lastSeen = now
		}
		if a.idleCheck(iw, now) {
			t.Fatalf("最小化时第 %d 次检查退出了", i)
		}
	}
}

func TestIdleNoExitAfterSleep(t *testing.T) {
	// 电脑睡了 2 小时：唤醒后的第一次检查不能退出，并重新计时。
	a := &App{lastSeen: time.Unix(1_000_000, 0)}
	iw := &idleWatch{}
	now := a.lastSeen.Add(3 * time.Second)
	if a.idleCheck(iw, now) {
		t.Fatal("unexpected exit")
	}
	now = now.Add(2 * time.Hour)
	if a.idleCheck(iw, now) {
		t.Fatal("睡眠唤醒后立即退出了")
	}
	if !a.lastSeen.Equal(now) {
		t.Fatal("睡眠唤醒后应重新计时")
	}
	now = now.Add(3 * time.Second)
	if a.idleCheck(iw, now) {
		t.Fatal("唤醒后短时间内退出了")
	}
}

func TestIdleExitAfterWindowClosed(t *testing.T) {
	// 窗口真正关闭后（再也没有请求）超过阈值会退出；有任务时不退出。
	a := &App{lastSeen: time.Unix(1_000_000, 0)}
	iw := &idleWatch{}
	now := a.lastSeen
	exited := false
	for now.Sub(a.lastSeen) <= idleExitAfter+10*time.Second {
		now = now.Add(3 * time.Second)
		if a.idleCheck(iw, now) {
			exited = true
			break
		}
	}
	if !exited {
		t.Fatal("窗口关闭后超过阈值仍未退出")
	}
	if now.Sub(a.lastSeen) < idleExitAfter {
		t.Fatalf("退出过早: %v", now.Sub(a.lastSeen))
	}

	b := &App{lastSeen: time.Unix(1_000_000, 0), job: &Job{}}
	iw2 := &idleWatch{}
	now = b.lastSeen
	for i := 0; i < 400; i++ {
		now = now.Add(3 * time.Second)
		if b.idleCheck(iw2, now) {
			t.Fatal("任务进行中不应退出")
		}
	}
}

// ---------- 旧格式 最近的服务器.json ----------

func TestOldRecentFileStillReadable(t *testing.T) {
	d := testExeDirSafe(t)
	p := recentPath()
	if filepath.Dir(p) != d {
		t.Fatalf("recentPath 不在 exeDir: %s", p)
	}
	if b, err := os.ReadFile(p); err == nil {
		t.Cleanup(func() { _ = os.WriteFile(p, b, 0600) })
	} else {
		t.Cleanup(func() { _ = os.Remove(p) })
	}

	var withSecret recentServer
	withSecret.setSecret(&savedLogin{Password: "p@ss word"})
	if withSecret.Secret == "" {
		t.Fatal("setSecret 失败")
	}
	old := `[
  {"ip":"203.0.113.5","port":"22","user":"root","os":"debian 12","time":1700000000},
  {"ip":"203.0.113.6","port":"2222","user":"admin","os":"ubuntu 22.04","time":1700000100,"count":3,"times":[1700000100,1690000000]},
  {"ip":"203.0.113.7","port":"22","user":"root","os":"debian 11","time":1700000200,"count":1,"times":[1700000200],"secret":"` + withSecret.Secret + `"}
]`
	if err := os.WriteFile(p, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	list := loadRecent()
	if len(list) != 3 {
		t.Fatalf("读出 %d 条", len(list))
	}
	if list[0].IP != "203.0.113.5" || list[0].Count != 0 || list[0].secret() != nil {
		t.Fatalf("第 1 条: %+v", list[0])
	}
	if list[1].Port != "2222" || list[1].Count != 3 || len(list[1].Times) != 2 {
		t.Fatalf("第 2 条: %+v", list[1])
	}
	sec := list[2].secret()
	if sec == nil || sec.Password != "p@ss word" {
		t.Fatalf("记住的密码解不开: %+v", sec)
	}
	pub := publicRecent()
	if len(pub) != 3 || pub[2]["saved"] != true || pub[0]["saved"] != false {
		t.Fatalf("publicRecent: %v", pub)
	}
}
