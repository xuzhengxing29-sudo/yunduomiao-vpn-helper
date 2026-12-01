package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// panelRunner 是能在服务器上跑脚本的东西（*Remote；测试里是模拟对象）。
type panelRunner interface {
	RunStdin(stdinData, script string) (string, error)
}

type Panel struct {
	Remote    panelRunner
	Username  string
	Password  string
	Port      string
	BasePath  string
	LocalURL  string
	PublicURL string

	tok *panelToken // API 令牌；同一个连接上的所有 Panel 共用一份
}

type Inbound struct {
	ID       int             `json:"id"`
	Enable   bool            `json:"enable"`
	Port     int             `json:"port"`
	Protocol string          `json:"protocol"`
	Remark   string          `json:"remark"`
	Tag      string          `json:"tag"`
	Settings json.RawMessage `json:"settings"`
	Stream   json.RawMessage `json:"streamSettings"`
}

// flexID 兼容新旧 3x-ui：旧版客户端的 id 是 UUID 字符串，新版是数据库里的数字 id。
type flexID string

func (f *flexID) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "null" {
		*f = ""
		return nil
	}
	if strings.HasPrefix(s, `"`) {
		var v string
		if err := json.Unmarshal(b, &v); err != nil {
			return err
		}
		*f = flexID(v)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	*f = flexID(n.String())
	return nil
}

type PClient struct {
	ID         flexID `json:"id"`
	UUID       string `json:"uuid"` // 新版 3x-ui：VLESS 的 UUID 单独放在这里
	Auth       string `json:"auth"` // 新版 3x-ui：Hysteria2 密码可能放在这里
	Email      string `json:"email"`
	Password   string `json:"password"`
	Flow       string `json:"flow"`
	Comment    string `json:"comment"`
	Enable     bool   `json:"enable"`
	TotalGB    int64  `json:"totalGB"`
	Up         int64  `json:"up"`
	Down       int64  `json:"down"`
	ExpiryTime int64  `json:"expiryTime"`
	InboundIDs []int  `json:"inboundIds"`
}

// VlessUUID 返回生成 VLESS 配置要用的 UUID：新版用 uuid 字段，旧版 id 本身就是 UUID。
func (c PClient) VlessUUID() string {
	if c.UUID != "" {
		return c.UUID
	}
	return string(c.ID)
}

// Hy2Password 返回 Hysteria2 的密码：优先 password，没有就用 auth。
func (c PClient) Hy2Password() string {
	if c.Password != "" {
		return c.Password
	}
	return c.Auth
}

type apiResp struct {
	Success bool            `json:"success"`
	Msg     string          `json:"msg"`
	Obj     json.RawMessage `json:"obj"`
}

func parseEnvFile(text string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if k, v, ok := strings.Cut(line, "="); ok {
			v = strings.Trim(v, `'"`)
			v = strings.ReplaceAll(v, `\`, "")
			m[k] = v
		}
	}
	return m
}

// ---------- API 令牌 ----------
//
// 新版 3x-ui 只保存令牌的哈希，`x-ui setting -getApiToken` 拿不到旧令牌，
// 每调用一次就重新生成名为 "cli-fallback" 的令牌，旧的立刻作废。
// 所以：
//   - 同一个连接只在真正需要时调用 getApiToken（install-result.env 里有令牌就先用它）；
//   - 同一个连接上的所有 Panel 共用一份令牌（panelToken），一个地方刷新了，其它地方立刻用新的；
//   - 面板返回 401 时才刷新，并发的 401 合并成一次刷新，每个请求最多重试一次；
//   - 刷新后的令牌仍然 401，冷却一段时间内不再刷新，直接报错，避免一直重新生成令牌。

const xuiTokenScript = `/usr/local/x-ui/x-ui setting -getApiToken 2>&1`

// ErrPanelToken 是令牌刷新后仍被面板拒绝时的报错。
var errPanelToken = errors.New("面板令牌无效，请在 3x-ui 面板 设置→API 令牌 检查")

// 刷新出来的令牌也被拒绝后，这段时间内不再重新生成令牌。
var tokenRefreshCooldown = time.Minute

type panelToken struct {
	refMu sync.Mutex // 串行化"获取/刷新令牌"（会在服务器上重新生成令牌，只能一个一个来）

	mu    sync.Mutex
	value string
	gen   int       // 每换一次令牌加一
	badAt time.Time // 最近一次"刷新也没用"的时间
}

func (t *panelToken) get() (string, int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.value, t.gen
}

func (t *panelToken) set(v string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if v != t.value {
		t.value = v
		t.gen++
	}
	t.badAt = time.Time{}
}

// 每个连接（runner）一份令牌。
var (
	panelTokensMu sync.Mutex
	panelTokens   = map[panelRunner]*panelToken{}
)

func tokenFor(r panelRunner) *panelToken {
	panelTokensMu.Lock()
	defer panelTokensMu.Unlock()
	t := panelTokens[r]
	if t == nil {
		t = &panelToken{}
		panelTokens[r] = t
	}
	return t
}

// Token 返回当前使用的面板 API 令牌。
func (p *Panel) Token() string {
	if p == nil || p.tok == nil {
		return ""
	}
	v, _ := p.tok.get()
	return v
}

// parseAPIToken 从 getApiToken 的输出里取令牌（兼容新旧版本：都是 "apiToken: xxx"，取最后一个）。
func parseAPIToken(out string) string {
	tok := ""
	for _, line := range strings.Split(out, "\n") {
		if _, v, ok := strings.Cut(line, "apiToken:"); ok {
			if t := strings.Trim(strings.TrimSpace(v), `'"`); t != "" {
				tok = t
			}
		}
	}
	return tok
}

// refreshToken 在面板返回 401 后重新获取令牌。usedGen 是那次请求用的令牌版本。
// 返回 true 表示现在有一个新令牌可以重试。
func (p *Panel) refreshToken(usedGen int) bool {
	t := p.tok
	t.refMu.Lock()
	defer t.refMu.Unlock()

	t.mu.Lock()
	if t.gen != usedGen {
		// 别的请求已经刷新过了（或者别处重新加载了面板），直接用新的。
		t.mu.Unlock()
		return true
	}
	if !t.badAt.IsZero() && time.Since(t.badAt) < tokenRefreshCooldown {
		t.mu.Unlock()
		return false
	}
	old := t.value
	t.mu.Unlock()

	out, _ := p.Remote.RunStdin("", xuiTokenScript+`
echo "---ENV"
if [ -f /etc/x-ui/install-result.env ]; then grep '^XUI_API_TOKEN=' /etc/x-ui/install-result.env; fi`)
	tokPart, envPart, _ := strings.Cut(out, "---ENV")
	tok := parseAPIToken(tokPart)
	if tok == "" || tok == old {
		// 旧版 3x-ui 拿不到新令牌时，试试安装记录里的令牌。
		if envTok := parseEnvFile(envPart)["XUI_API_TOKEN"]; envTok != "" && envTok != old {
			tok = envTok
		}
	}
	if tok == "" || tok == old {
		t.mu.Lock()
		t.badAt = time.Now()
		t.mu.Unlock()
		return false
	}
	addLogSecrets(p.Remote, tok)
	t.set(tok)
	return true
}

func (p *Panel) markTokenBad(gen int) {
	t := p.tok
	t.mu.Lock()
	if t.gen == gen {
		t.badAt = time.Now()
	}
	t.mu.Unlock()
}

// withToken 用当前令牌执行 run；面板返回 401 时刷新令牌并重试一次。
// run 返回 HTTP 状态码。
func (p *Panel) withToken(run func(tok string) (int, error)) error {
	if p.tok == nil {
		p.tok = tokenFor(p.Remote)
	}
	tok, gen := p.tok.get()
	code, err := run(tok)
	if err != nil || code != 401 {
		return err
	}
	if !p.refreshToken(gen) {
		return errPanelToken
	}
	tok, gen = p.tok.get()
	code, err = run(tok)
	if err != nil {
		return err
	}
	if code == 401 {
		p.markTokenBad(gen)
		return errPanelToken
	}
	return nil
}

func LoadPanel(r panelRunner, serverIP string) (*Panel, error) {
	t := tokenFor(r)
	// 和刷新令牌互斥：同一个连接同时只有一个地方在读取/生成令牌。
	t.refMu.Lock()
	defer t.refMu.Unlock()

	known, _ := t.get()
	tokenCmd := ""
	if known == "" {
		// install-result.env 里已经有令牌就不调用 getApiToken（新版会因此作废现有令牌）；
		// 真的不能用时，第一次 401 会自动刷新。
		tokenCmd = `ENVTOK=$(sed -n 's/^XUI_API_TOKEN=//p' /etc/x-ui/install-result.env 2>/dev/null | tr -d "'\"[:space:]")
if [ -z "$ENVTOK" ]; then ` + xuiTokenScript + `; fi`
	}
	script := `
if [ -f /etc/x-ui/install-result.env ]; then cat /etc/x-ui/install-result.env; fi
echo "---SHOW"
/usr/local/x-ui/x-ui setting -show true 2>/dev/null
echo "---TOKEN"
` + tokenCmd + `
echo "---CERT"
/usr/local/x-ui/x-ui setting -getCert true 2>/dev/null`
	out, err := r.RunStdin("", script)
	if err != nil {
		return nil, fmt.Errorf("读取面板信息失败：%v", err)
	}
	envPart, rest, _ := strings.Cut(out, "---SHOW")
	showPart, rest, _ := strings.Cut(rest, "---TOKEN")
	tokPart, certPart, _ := strings.Cut(rest, "---CERT")

	env := parseEnvFile(envPart)
	p := &Panel{
		Remote:   r,
		Username: env["XUI_USERNAME"],
		Password: env["XUI_PASSWORD"],
		Port:     env["XUI_PANEL_PORT"],
		BasePath: env["XUI_WEB_BASE_PATH"],
		tok:      t,
	}
	for _, line := range strings.Split(showPart, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "username":
			if p.Username == "" {
				p.Username = v
			}
		case "port":
			p.Port = v
		case "webBasePath":
			p.BasePath = v
		}
	}
	if known == "" {
		tok := env["XUI_API_TOKEN"]
		if t2 := parseAPIToken(tokPart); t2 != "" {
			tok = t2
		}
		if tok != "" {
			t.set(tok)
		}
	}
	addLogSecrets(r, p.Password, p.Token())

	p.BasePath = "/" + strings.Trim(p.BasePath, "/")
	if p.BasePath == "/" {
		p.BasePath = ""
	}
	scheme := "http"
	if strings.Contains(certPart, "cert:") && !strings.Contains(certPart, "cert: \n") {
		scheme = "https"
	}
	p.LocalURL = fmt.Sprintf("%s://127.0.0.1:%s%s", scheme, p.Port, p.BasePath)
	if u := env["XUI_ACCESS_URL"]; u != "" {
		p.PublicURL = u
	} else {
		p.PublicURL = fmt.Sprintf("%s://%s:%s%s/", scheme, serverIP, p.Port, p.BasePath)
	}
	return p, nil
}

func (p *Panel) Call(method, path string, body any) (*apiResp, error) {
	var ctype, bodyStr string
	if body != nil {
		if vals, ok := body.(url.Values); ok {
			ctype = "application/x-www-form-urlencoded"
			bodyStr = vals.Encode()
		} else {
			b, err := json.Marshal(body)
			if err != nil {
				return nil, err
			}
			ctype = "application/json"
			bodyStr = string(b)
		}
	}
	fullURL := p.LocalURL + path
	script := fmt.Sprintf(`
TOKEN=$(printf '%%s\n' "$DATA" | sed -n 1p)
CTYPE=$(printf '%%s\n' "$DATA" | sed -n 2p)
BODYF=$(mktemp); CFGF=$(mktemp); chmod 600 "$BODYF" "$CFGF"
printf '%%s' "$DATA" | tail -n +3 > "$BODYF"
printf 'header = "Authorization: Bearer %%s"\n' "$TOKEN" > "$CFGF"
args=(-sS -k -m 90 -X %s -K "$CFGF" -w '\n__HTTP__%%{http_code}')
if [ -n "$CTYPE" ]; then args+=(-H "Content-Type: $CTYPE" --data-binary "@$BODYF"); fi
curl "${args[@]}" %q
rc=$?
rm -f "$BODYF" "$CFGF"
exit $rc`, method, fullURL)

	var rawBody string
	var code int
	err := p.withToken(func(tok string) (int, error) {
		out, err := p.Remote.RunStdin(tok+"\n"+ctype+"\n"+bodyStr, script)
		if err != nil {
			return 0, fmt.Errorf("调用面板接口 %s 失败：%v", path, err)
		}
		idx := strings.LastIndex(out, "__HTTP__")
		if idx == -1 {
			return 0, fmt.Errorf("面板接口 %s 没有返回状态码", path)
		}
		rawBody = strings.TrimSpace(out[:idx])
		code, _ = strconv.Atoi(strings.TrimSpace(out[idx+8:]))
		return code, nil
	})
	if err != nil {
		return nil, err
	}
	if code == 404 {
		return nil, fmt.Errorf("接口不存在：%s（3x-ui 版本可能太旧，请先在服务器上运行 x-ui update）", path)
	}
	var resp apiResp
	if err := json.Unmarshal([]byte(rawBody), &resp); err != nil {
		preview := rawBody
		if len(preview) > 200 {
			preview = preview[:200] + "..."
		}
		return nil, fmt.Errorf("HTTP %d，返回内容无法解析：%s", code, preview)
	}
	return &resp, nil
}

func okOrErr(resp *apiResp, err error, action string) error {
	if err != nil {
		return fmt.Errorf("%s失败：%w", action, err)
	}
	if !resp.Success {
		return fmt.Errorf("%s失败：%s", action, resp.Msg)
	}
	return nil
}

func asObj(v any) map[string]any {
	switch x := v.(type) {
	case map[string]any:
		return x
	case json.RawMessage:
		var m map[string]any
		if json.Unmarshal(x, &m) == nil && m != nil {
			return m
		}
		var s string
		if json.Unmarshal(x, &s) == nil {
			_ = json.Unmarshal([]byte(s), &m)
		}
		if m != nil {
			return m
		}
	case string:
		var m map[string]any
		if json.Unmarshal([]byte(x), &m) == nil && m != nil {
			return m
		}
	}
	return map[string]any{}
}

func getStr(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	switch v := m[key].(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}

func (p *Panel) Inbounds() ([]Inbound, error) {
	resp, err := p.Call("GET", "/panel/api/inbounds/list", nil)
	if err := okOrErr(resp, err, "读取入站"); err != nil {
		return nil, err
	}
	var list []Inbound
	if err := json.Unmarshal(resp.Obj, &list); err != nil {
		return nil, fmt.Errorf("解析入站失败：%v", err)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].ID < list[j].ID
	})
	return list, nil
}

func (p *Panel) Clients() ([]PClient, error) {
	resp, err := p.Call("GET", "/panel/api/clients/list", nil)
	if err := okOrErr(resp, err, "读取客户端"); err != nil {
		return nil, err
	}
	var list []PClient
	if err := json.Unmarshal(resp.Obj, &list); err != nil {
		return nil, fmt.Errorf("解析客户端失败：%v", err)
	}
	return list, nil
}

func (p *Panel) GetXray() (map[string]any, string, error) {
	resp, err := p.Call("POST", "/panel/api/xray/", nil)
	if err := okOrErr(resp, err, "读取 Xray 配置"); err != nil {
		return nil, "", err
	}
	return parseXraySetting(resp.Obj)
}

// parseXraySetting 解析 /panel/api/xray/ 的 obj。
// 旧版 3x-ui 把 xraySetting 当字符串返回，新版（3.x）直接返回 JSON 对象，两种都要认。
func parseXraySetting(obj json.RawMessage) (map[string]any, string, error) {
	outer := asObj(obj)
	testURL := getStr(outer, "outboundTestUrl")
	xray := asObj(outer["xraySetting"])
	if len(xray) == 0 {
		return nil, "", errors.New("读取 Xray 配置失败：面板返回的配置为空，已停止，避免覆盖服务器上的配置")
	}
	return xray, testURL, nil
}

func (p *Panel) SaveXray(xray map[string]any, testURL string) error {
	b, err := json.MarshalIndent(xray, "", "  ")
	if err != nil {
		return err
	}
	vals := url.Values{}
	vals.Set("xraySetting", string(b))
	if testURL != "" {
		vals.Set("outboundTestUrl", testURL)
	}
	resp, err := p.Call("POST", "/panel/api/xray/update", vals)
	return okOrErr(resp, err, "保存 Xray 配置")
}

func (p *Panel) XrayState() (string, string) {
	resp, err := p.Call("GET", "/panel/api/server/status", nil)
	if err != nil || !resp.Success {
		return "", ""
	}
	obj := asObj(resp.Obj)
	xr := asObj(obj["xray"])
	return getStr(xr, "state"), getStr(xr, "errorMsg")
}

func (p *Panel) RestartXray() error {
	resp, err := p.Call("POST", "/panel/api/server/restartXrayService", nil)
	if err := okOrErr(resp, err, "重启 Xray"); err != nil {
		return err
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(1500 * time.Millisecond)
		st, msg := p.XrayState()
		if st == "running" {
			return nil
		}
		if st == "error" && msg != "" {
			return fmt.Errorf("Xray 启动出错：%s", msg)
		}
	}
	return nil
}

func (p *Panel) AddInbound(in map[string]any) (int, error) {
	resp, err := p.Call("POST", "/panel/api/inbounds/add", in)
	if err := okOrErr(resp, err, "创建入站 "+ fmt.Sprint(in["remark"])); err != nil {
		return 0, err
	}
	var created Inbound
	_ = json.Unmarshal(resp.Obj, &created)
	return created.ID, nil
}

func (p *Panel) AddClient(email, comment, flow string, inboundIDs []int) error {
	payload := map[string]any{
		"client": map[string]any{
			"email":      email,
			"enable":     true,
			"flow":       flow,
			"comment":    comment,
			"limitIp":    0,
			"totalGB":    0,
			"expiryTime": 0,
			// 不传 tgId：旧版面板要字符串、新版（3.x）要数字，传错类型会直接拒绝创建。
		},
		"inboundIds": inboundIDs,
	}
	resp, err := p.Call("POST", "/panel/api/clients/add", payload)
	return okOrErr(resp, err, "创建客户端 "+email)
}

func (p *Panel) DelClient(email string) error {
	resp, err := p.Call("POST", "/panel/api/clients/del/"+url.PathEscape(email), nil)
	return okOrErr(resp, err, "删除客户端 "+email)
}

func (p *Panel) AttachClient(email string, inboundIDs []int) error {
	payload := map[string]any{"inboundIds": inboundIDs}
	resp, err := p.Call("POST", "/panel/api/clients/"+url.PathEscape(email)+"/attach", payload)
	return okOrErr(resp, err, "关联客户端 "+email)
}

func (p *Panel) EnableClients(emails []string) error {
	payload := map[string]any{"emails": emails}
	resp, err := p.Call("POST", "/panel/api/clients/bulkEnable", payload)
	return okOrErr(resp, err, "启用客户端")
}

func (p *Panel) EnableInbound(id int) error {
	vals := url.Values{}
	vals.Set("enable", "true")
	resp, err := p.Call("POST", fmt.Sprintf("/panel/api/inbounds/setEnable/%d", id), vals)
	return okOrErr(resp, err, fmt.Sprintf("启用入站 %d", id))
}

func (p *Panel) UpdateClient(email string, fields map[string]any) error {
	resp, err := p.Call("POST", "/panel/api/clients/update/"+url.PathEscape(email), fields)
	return okOrErr(resp, err, "修改线路 "+email)
}

func (p *Panel) ResetTraffic(email string) error {
	resp, err := p.Call("POST", "/panel/api/clients/resetTraffic/"+url.PathEscape(email), nil)
	return okOrErr(resp, err, "重置流量 "+email)
}

func (p *Panel) Onlines() map[string]bool {
	m := map[string]bool{}
	resp, err := p.Call("POST", "/panel/api/clients/onlines", nil)
	if err != nil || !resp.Success {
		return m
	}
	var list []string
	_ = json.Unmarshal(resp.Obj, &list)
	for _, e := range list {
		m[e] = true
	}
	return m
}

func (p *Panel) ServerStatus() (map[string]any, error) {
	resp, err := p.Call("GET", "/panel/api/server/status", nil)
	if err := okOrErr(resp, err, "读取服务器状态"); err != nil {
		return nil, err
	}
	return asObj(resp.Obj), nil
}

func (p *Panel) BackupDB() ([]byte, error) {
	fullURL := p.LocalURL + "/panel/api/server/getDb"
	script := fmt.Sprintf(`
CFGF=$(mktemp); OUTF=$(mktemp); chmod 600 "$CFGF" "$OUTF"
printf 'header = "Authorization: Bearer %%s"
' "$DATA" > "$CFGF"
code=$(curl -sS -k -m 120 -K "$CFGF" -o "$OUTF" -w '%%{http_code}' %q)
rc=$?
if [ $rc -eq 0 ] && [ "$code" = 200 ]; then echo "__B64__"; base64 -w0 "$OUTF"; else echo "__HTTP__$code"; echo "HTTP $code" >&2; rc=1; fi
rm -f "$CFGF" "$OUTF"
exit $rc`, fullURL)
	var out string
	err := p.withToken(func(tok string) (int, error) {
		var err error
		out, err = p.Remote.RunStdin(tok, script)
		if err != nil {
			if strings.Contains(out, "__HTTP__401") {
				return 401, nil
			}
			return 0, fmt.Errorf("下载面板备份失败：%v", err)
		}
		return 200, nil
	})
	if err != nil {
		return nil, err
	}
	_, b64, ok := strings.Cut(out, "__B64__")
	if !ok {
		return nil, fmt.Errorf("面板备份返回异常")
	}
	return base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
}
