package main

import (
	"io"
	"regexp"
	"strings"
	"sync"
)

// 日志里一律隐藏的"键=值"：面板密码、面板 API 令牌、Bearer 认证头。
// 这些值在 LoadPanel 读取 install-result.env / getApiToken 时会原样出现在 SSH 输出里，
// 而那时程序还不知道具体的值，所以必须按格式匹配，不能只靠已知密码名单。
var redactPatterns = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`(XUI_PASSWORD|XUI_API_TOKEN)(\s*=\s*)\S+`), "${1}${2}***"},
	{regexp.MustCompile(`(?i)(apiToken\s*:\s*)\S+`), "${1}***"},
	{regexp.MustCompile(`(?i)(Authorization\s*:\s*Bearer\s+)\S+`), "${1}***"},
	{regexp.MustCompile(`(?i)(\bBearer\s+)[A-Za-z0-9._~+/=-]{8,}`), "${1}***"},
}

// 进程里已知的敏感值（SSH 密码、面板密码、面板令牌），崩溃日志也用它脱敏。
var (
	knownSecretsMu sync.Mutex
	knownSecrets   = map[string]bool{}
)

func registerSecrets(secrets ...string) {
	knownSecretsMu.Lock()
	defer knownSecretsMu.Unlock()
	for _, s := range secrets {
		if len(s) >= 3 {
			knownSecrets[s] = true
		}
	}
}

func allKnownSecrets() []string {
	knownSecretsMu.Lock()
	defer knownSecretsMu.Unlock()
	out := make([]string, 0, len(knownSecrets))
	for s := range knownSecrets {
		out = append(out, s)
	}
	return out
}

// redactText 把一段文字里的敏感信息换成 ***：先按已知值替换，再按格式替换。
func redactText(s string, secrets []string) string {
	for _, sec := range secrets {
		if sec != "" {
			s = strings.ReplaceAll(s, sec, "***")
		}
	}
	for _, p := range redactPatterns {
		s = p.re.ReplaceAllString(s, p.repl)
	}
	return s
}

// redactWriter 按行写日志，写之前隐藏密码和令牌。
// 同一个 Remote 的多个 SSH 会话会同时往里写（stdout/stderr 各一个协程），所以必须加锁；
// 以前没有锁，并发写 buf 会导致切片越界 panic。
type redactWriter struct {
	mu      sync.Mutex
	w       io.Writer
	secrets []string
	buf     []byte
}

// AddSecrets 把新的敏感值加入隐藏名单（例如 LoadPanel 读到的面板密码和令牌）。
func (rw *redactWriter) AddSecrets(secrets ...string) {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	for _, s := range secrets {
		if s == "" {
			continue
		}
		dup := false
		for _, old := range rw.secrets {
			if old == s {
				dup = true
				break
			}
		}
		if !dup {
			rw.secrets = append(rw.secrets, s)
		}
	}
}

func (rw *redactWriter) Write(p []byte) (int, error) {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	rw.buf = append(rw.buf, p...)
	for {
		idx := strings.IndexByte(string(rw.buf), '\n')
		if idx == -1 {
			break
		}
		line := string(rw.buf[:idx+1])
		rw.buf = rw.buf[idx+1:]
		if rw.w != nil {
			_, _ = io.WriteString(rw.w, redactText(line, rw.secrets))
		}
	}
	return len(p), nil
}

// secretAdder 是能接收新敏感值的日志写入器。
type secretAdder interface {
	AddSecrets(secrets ...string)
}

// addLogSecrets 把敏感值加入 runner 日志的隐藏名单，并登记到进程级名单。
func addLogSecrets(r panelRunner, secrets ...string) {
	registerSecrets(secrets...)
	lw, ok := r.(interface{ LogWriter() io.Writer })
	if !ok {
		return
	}
	if sa, ok := lw.LogWriter().(secretAdder); ok && sa != nil {
		sa.AddSecrets(secrets...)
	}
}
