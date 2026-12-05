package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

type Remote struct {
	Client      *ssh.Client
	Addr        string
	User        string
	Password    string
	ByKey       bool
	Fingerprint string
	Log         io.Writer
	cwd         string

	// 断线重连相关状态，全部由 mu 保护（Client 的替换也在 mu 下进行）。
	mu      sync.Mutex
	state   connState
	closed  bool
	changed chan struct{} // 状态每变一次就 close 并换新，用来唤醒等待者
	closeCh chan struct{} // Close() 时关闭，打断重连等待
	signer  ssh.Signer    // 私钥登录时保留在内存里，重连用（临时私钥文件会被删掉）
}

// connState 是 SSH 连接的状态。
type connState int

const (
	stateConnected connState = iota
	stateReconnecting
	stateDisconnected
)

func (s connState) String() string {
	switch s {
	case stateConnected:
		return "connected"
	case stateReconnecting:
		return "reconnecting"
	}
	return "disconnected"
}

// autoReconnect 控制断线后是否自动重连（默认开）；设置模块会写它。
var autoReconnect atomic.Bool

func init() {
	autoReconnect.Store(true)
}

// 以下为可调参数（测试里会改小）。
var (
	// 每次重连前的等待时间；长度即最大重连次数（5 次，指数退避）。
	reconnectBackoff = []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second}
	keepAliveEvery   = 25 * time.Second
	keepAliveTimeout = 15 * time.Second
	// API 调用等待重连完成的最长时间。
	reconnectWaitMax = 4 * time.Minute
)

func knownHostsPath() string {
	return filepath.Join(exeDir(), "known_hosts.txt")
}

func dialSSH(addr string, cfg *ssh.ClientConfig) (*ssh.Client, error) {
	conn, err := net.DialTimeout("tcp", addr, 15*time.Second)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(c, chans, reqs), nil
}

func Dial(host, port, user, password, keyPath, keyPass string, confirmHost func(fp string) bool, log io.Writer) (*Remote, error) {
	var auths []ssh.AuthMethod
	var signer ssh.Signer
	byKey := false
	if keyPath != "" {
		raw, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, fmt.Errorf("读取私钥文件失败：%v", err)
		}
		if keyPass != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(raw, []byte(keyPass))
		} else {
			signer, err = ssh.ParsePrivateKey(raw)
		}
		if err != nil {
			return nil, fmt.Errorf("私钥无法使用：%v", err)
		}
		auths = append(auths, ssh.PublicKeys(signer))
		byKey = true
	}
	if password != "" {
		auths = append(auths,
			ssh.Password(password),
			ssh.KeyboardInteractive(func(name, instruction string, questions []string, echos []bool) ([]string, error) {
				ans := make([]string, len(questions))
				for i := range ans {
					ans[i] = password
				}
				return ans, nil
			}),
		)
	}

	var hostFP string
	hostCallback := func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		sum := sha256.Sum256(key.Marshal())
		hostFP = "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
		khPath := knownHostsPath()
		data, _ := os.ReadFile(khPath)
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[0] == host {
				if fields[1] == hostFP {
					return nil
				}
				return fmt.Errorf("服务器 %s 的身份指纹和上次不一样！\n  上次：%s\n  这次：%s\n如果你重装过系统，删除 %s 里这一行后重试；否则可能有人在冒充你的服务器，请停止操作",
					host, fields[1], hostFP, khPath)
			}
		}
		if confirmHost != nil && !confirmHost(hostFP) {
			return errors.New("你取消了连接")
		}
		if f, err := os.OpenFile(khPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600); err == nil {
			_, _ = fmt.Fprintln(f, host+" "+hostFP)
			_ = f.Close()
		}
		return nil
	}

	addr := host + ":" + port
	if strings.Contains(host, ":") {
		addr = "[" + host + "]:" + port
	}
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            auths,
		HostKeyCallback: hostCallback,
		Timeout:         15 * time.Second,
	}
	cli, err := dialSSH(addr, cfg)
	if err != nil {
		return nil, explainSSHError(err)
	}
	r := &Remote{
		Client:      cli,
		Addr:        addr,
		User:        user,
		Password:    password,
		ByKey:       byKey,
		Fingerprint: hostFP,
		Log:         log,
		signer:      signer,
		changed:     make(chan struct{}),
		closeCh:     make(chan struct{}),
	}
	if _, err := r.RunStdin("", "true"); err != nil {
		_ = cli.Close()
		return nil, err
	}
	go r.supervise(cli)
	return r, nil
}

func explainSSHError(err error) error {
	s := err.Error()
	switch {
	case strings.Contains(s, "unable to authenticate"):
		return errors.New("用户名或密码不对（复制密码时注意不要多带空格；如果重装过系统，用新密码）")
	case strings.Contains(s, "handshake failed: EOF"), strings.Contains(s, "connection reset"), strings.Contains(s, "handshake failed: read tcp"):
		return errors.New("服务器接了连接又马上断开，或者一直不回应。\n最常见的原因：短时间内登录失败次数太多，服务器把你的 IP 临时限制了。\n请先不要再试，等 15 分钟（最长 1 小时）后用正确的密码连一次；着急的话换个网络（比如手机热点）。\n如果一次都没输错过，可能是你的网络到这台服务器的 SSH 被干扰了，开着 VPN 的 TUN 模式再试。")
	case strings.Contains(s, "i/o timeout"), strings.Contains(s, "connection timed out"):
		return errors.New("连不上服务器：超时。请确认 IP 和 SSH 端口正确、服务器已开机；如果你在国内且这台 VPS 的 IP 已被墙，需要先开代理（TUN 模式）")
	case strings.Contains(s, "connection refused"):
		return errors.New("服务器拒绝连接：SSH 端口可能不是 22，或者服务器的 SSH 服务没启动")
	}
	return fmt.Errorf("SSH 连接失败：%v", err)
}

// supervise 盯住一条 SSH 连接：定时保活，连接一断就交给 drop 处理（自动重连）。
func (r *Remote) supervise(cli *ssh.Client) {
	stop := make(chan struct{})
	go r.keepAlive(cli, stop)
	err := cli.Wait()
	close(stop)
	if errors.Is(err, net.ErrClosed) {
		// 本机主动关闭了连接（例如直接调用了 Client.Close），不重连。
		r.mu.Lock()
		if r.Client == cli && r.state == stateConnected {
			r.setStateLocked(stateDisconnected)
		}
		r.mu.Unlock()
		return
	}
	r.drop(cli)
}

// keepAlive 定时发保活包；发送失败或超时没回应都视为断线。
func (r *Remote) keepAlive(cli *ssh.Client, stop <-chan struct{}) {
	t := time.NewTicker(keepAliveEvery)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		res := make(chan error, 1)
		go func() {
			_, _, err := cli.SendRequest("keepalive@openssh.com", true, nil)
			res <- err
		}()
		select {
		case <-stop:
			return
		case err := <-res:
			if err != nil {
				r.drop(cli)
				return
			}
		case <-time.After(keepAliveTimeout):
			// 网络半断（睡眠唤醒、换网络）时保活包可能永远等不到回应。
			r.drop(cli)
			return
		}
	}
}

// setStateLocked 修改状态并唤醒所有等待者；调用方必须持有 r.mu。
func (r *Remote) setStateLocked(s connState) {
	r.state = s
	if r.changed != nil {
		close(r.changed)
	}
	r.changed = make(chan struct{})
}

// State 返回当前连接状态。
func (r *Remote) State() connState {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return stateDisconnected
	}
	return r.state
}

// Host 返回服务器地址（不含端口）。
func (r *Remote) Host() string {
	if h, _, err := net.SplitHostPort(r.Addr); err == nil {
		return h
	}
	return r.Addr
}

// Close 主动关闭连接，之后不再自动重连。
func (r *Remote) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	if r.closeCh != nil {
		close(r.closeCh)
	}
	cli := r.Client
	r.setStateLocked(stateDisconnected)
	r.mu.Unlock()
	if cli != nil {
		return cli.Close()
	}
	return nil
}

// drop 处理一条连接的断开：只有它仍是当前连接时才生效，然后按设置开始重连。
func (r *Remote) drop(cli *ssh.Client) {
	r.mu.Lock()
	if r.closed || r.Client != cli || r.state != stateConnected {
		r.mu.Unlock()
		return
	}
	if !autoReconnect.Load() {
		r.setStateLocked(stateDisconnected)
		r.mu.Unlock()
		_ = cli.Close()
		r.logf("和服务器的连接断开了（自动重连已关闭）")
		return
	}
	r.setStateLocked(stateReconnecting)
	r.mu.Unlock()
	_ = cli.Close()
	r.logf("和服务器的连接断开了，正在自动重连…")
	go r.reconnectLoop()
}

func (r *Remote) logf(format string, args ...any) {
	if r.Log != nil {
		_, _ = fmt.Fprintf(r.Log, "[%s] %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
	}
}

var errHostKeyChanged = errors.New("服务器身份指纹和登录时不一样，已停止自动重连")

// reconnectConfig 用会话里已有的凭据构造重连配置。
// 密码在重连时实时读取（改过 SSH 密码后会用新密码）；主机指纹必须和登录时一致。
func (r *Remote) reconnectConfig() *ssh.ClientConfig {
	var auths []ssh.AuthMethod
	if r.signer != nil {
		auths = append(auths, ssh.PublicKeys(r.signer))
	}
	if r.Password != "" {
		auths = append(auths,
			ssh.PasswordCallback(func() (string, error) { return r.Password, nil }),
			ssh.KeyboardInteractive(func(name, instruction string, questions []string, echos []bool) ([]string, error) {
				ans := make([]string, len(questions))
				for i := range ans {
					ans[i] = r.Password
				}
				return ans, nil
			}),
		)
	}
	want := r.Fingerprint
	return &ssh.ClientConfig{
		User: r.User,
		Auth: auths,
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			sum := sha256.Sum256(key.Marshal())
			fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
			if want != "" && fp != want {
				return errHostKeyChanged
			}
			return nil
		},
		Timeout: 15 * time.Second,
	}
}

// permanentDialError：这类错误重试也没用（密码错还可能触发服务器的失败登录封禁），直接放弃。
func permanentDialError(err error) bool {
	if errors.Is(err, errHostKeyChanged) {
		return true
	}
	s := err.Error()
	return strings.Contains(s, "unable to authenticate") || strings.Contains(s, "身份指纹")
}

// reconnectLoop 指数退避重连，最多 len(reconnectBackoff) 次。
func (r *Remote) reconnectLoop() {
	for i, wait := range reconnectBackoff {
		select {
		case <-r.closeCh:
			return
		case <-time.After(wait):
		}
		cli, err := dialSSH(r.Addr, r.reconnectConfig())
		if err == nil {
			r.mu.Lock()
			if r.closed {
				r.mu.Unlock()
				_ = cli.Close()
				return
			}
			r.Client = cli
			r.setStateLocked(stateConnected)
			r.mu.Unlock()
			r.logf("已自动重新连上服务器（第 %d 次尝试）", i+1)
			go r.supervise(cli)
			return
		}
		r.logf("第 %d 次重连失败：%v", i+1, err)
		if permanentDialError(err) {
			break
		}
	}
	r.mu.Lock()
	if !r.closed {
		r.setStateLocked(stateDisconnected)
	}
	r.mu.Unlock()
	r.logf("自动重连没有成功，请重新登录")
}

var (
	errConnClosed    = errors.New("还没有连接服务器")
	errConnLost      = errors.New("和服务器的连接断开了，自动重连没有成功，请重新登录")
	errReconnectSlow = errors.New("和服务器的连接断开了，正在重连，请稍后再试")
)

// client 返回当前可用的 SSH 连接；正在重连时等待重连结束（最长 reconnectWaitMax）。
func (r *Remote) client() (*ssh.Client, error) {
	if r.changed == nil {
		// 不是经 Dial 创建的 Remote（没有重连能力），直接用 Client。
		if r.Client == nil {
			return nil, errConnClosed
		}
		return r.Client, nil
	}
	deadline := time.NewTimer(reconnectWaitMax)
	defer deadline.Stop()
	for {
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			return nil, errConnClosed
		}
		switch r.state {
		case stateConnected:
			cli := r.Client
			r.mu.Unlock()
			return cli, nil
		case stateDisconnected:
			r.mu.Unlock()
			return nil, errConnLost
		}
		ch := r.changed
		r.mu.Unlock()
		select {
		case <-ch:
		case <-deadline.C:
			return nil, errReconnectSlow
		}
	}
}

// newSession 开一个 SSH 会话。连接已断但还没被发现时，先触发重连，等重连完成后再试一次。
// 连接状态类错误（未连接/重连失败/重连太慢）原样返回，其他错误加上"SSH 会话建立失败"前缀。
func (r *Remote) newSession() (*ssh.Session, error) {
	wrap := func(err error) error { return fmt.Errorf("SSH 会话建立失败：%v", err) }
	cli, err := r.client()
	if err != nil {
		return nil, err
	}
	sess, err := cli.NewSession()
	if err == nil {
		return sess, nil
	}
	var oce *ssh.OpenChannelError
	if errors.As(err, &oce) || r.changed == nil {
		// 服务器拒绝开会话（例如会话数超限）：连接本身没问题，不重连。
		return nil, wrap(err)
	}
	r.drop(cli)
	cli2, err2 := r.client()
	if err2 != nil {
		return nil, err2
	}
	if cli2 == cli {
		return nil, wrap(err)
	}
	sess, err = cli2.NewSession()
	if err != nil {
		return nil, wrap(err)
	}
	return sess, nil
}

func (r *Remote) RunStdin(stdinData, script string) (string, error) {
	sess, err := r.newSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()

	var fullScript string
	if stdinData != "" {
		b64 := base64.StdEncoding.EncodeToString([]byte(stdinData))
		fullScript = "DATA=$(printf %s '" + b64 + "' | base64 -d)\n" + script + "\n"
	} else {
		fullScript = script + "\n"
	}

	sess.Stdin = strings.NewReader(fullScript)
	var outBuf, errBuf bytes.Buffer
	if r.Log != nil {
		sess.Stdout = io.MultiWriter(&outBuf, r.Log)
		sess.Stderr = io.MultiWriter(&errBuf, r.Log)
	} else {
		sess.Stdout = &outBuf
		sess.Stderr = &errBuf
	}

	cmd := "bash -s"
	if r.User != "root" {
		cmd = "sudo -n bash -s"
	}
	if err := sess.Run(cmd); err != nil {
		combined := lastLines(outBuf.String()+"\n"+errBuf.String(), 8)
		if combined != "" {
			return outBuf.String(), fmt.Errorf("%v\n%s", err, combined)
		}
		return outBuf.String(), err
	}
	return outBuf.String(), nil
}

func (r *Remote) CanConnectFresh() bool {
	if r.Password == "" {
		return true
	}
	cfg := &ssh.ClientConfig{
		User:            r.User,
		Auth:            []ssh.AuthMethod{ssh.Password(r.Password)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         8 * time.Second,
	}
	cli, err := dialSSH(r.Addr, cfg)
	if err != nil {
		return false
	}
	_ = cli.Close()
	return true
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

type limitBuf struct {
	buf       bytes.Buffer
	truncated bool
}

func (l *limitBuf) Write(p []byte) (int, error) {
	const max = 256 * 1024
	rem := max - l.buf.Len()
	if rem <= 0 {
		l.truncated = true
		return len(p), nil
	}
	if len(p) > rem {
		_, _ = l.buf.Write(p[:rem])
		l.truncated = true
		return len(p), nil
	}
	return l.buf.Write(p)
}

func (l *limitBuf) String() string {
	s := strings.ToValidUTF8(l.buf.String(), "?")
	if l.truncated {
		s += "\n（输出太长，只显示前 256KB）"
	}
	return s
}

func (r *Remote) Exec(cmd string, timeout time.Duration) (string, int, string, error) {
	sess, err := r.newSession()
	if err != nil {
		return "", -1, r.cwd, err
	}
	defer sess.Close()

	cwdInit := ""
	if r.cwd != "" {
		q := "'" + strings.ReplaceAll(r.cwd, "'", `'\''`) + "'"
		cwdInit = "cd " + q + " 2>/dev/null || true\n"
	}
	wrapped := cwdInit + cmd + "\n__rc=$?\nprintf '\\n__YDM_CWD__%%s\\n' \"$(pwd)\"\nexit $__rc\n"
	b64 := base64.StdEncoding.EncodeToString([]byte(wrapped))
	runCmd := `bash -c "eval \"\$(printf %s '` + b64 + `' | base64 -d)\"" < /dev/null 2>&1`
	if r.User != "root" {
		runCmd = "sudo -n " + runCmd
	}

	var out limitBuf
	sess.Stdout = &out
	sess.Stderr = &out

	done := make(chan error, 1)
	go func() {
		done <- sess.Run(runCmd)
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	var runErr error
	select {
	case runErr = <-done:
	case <-timer.C:
		_ = sess.Signal(ssh.SIGKILL)
		return out.String() + "\n（超过 " + timeout.String() + " 没有结束，已中断。长时间运行的命令请在后面加 & 或用 nohup）", -1, r.cwd, nil
	}

	raw := out.String()
	if idx := strings.LastIndex(raw, "__YDM_CWD__"); idx != -1 {
		r.cwd = strings.TrimSpace(raw[idx+len("__YDM_CWD__"):])
		raw = strings.TrimSuffix(raw[:idx], "\n")
	}

	exitCode := 0
	if runErr != nil {
		var exitErr *ssh.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitStatus()
		} else {
			return raw, -1, r.cwd, fmt.Errorf("连接中断：%v", runErr)
		}
	}
	return raw, exitCode, r.cwd, nil
}

// LogWriter 返回这条连接的运行日志写入器（用来把新发现的密码/令牌加入隐藏名单）。
func (r *Remote) LogWriter() io.Writer {
	if r == nil {
		return nil
	}
	return r.Log
}
