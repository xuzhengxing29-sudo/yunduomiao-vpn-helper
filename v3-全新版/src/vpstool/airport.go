package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

const airportLimit = 4 << 20

type airportNode struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Region string `json:"region"`
	UDP    bool   `json:"udp"`
}

var airportHTTP = &http.Client{
	Timeout: 15 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 || req.URL.User != nil || (via[0].URL.Scheme == "https" && req.URL.Scheme != "https") {
			return http.ErrUseLastResponse
		}
		req.Header.Del("Referer")
		return nil
	},
}

func maskAirportSource(raw string) string {
	if raw == "" {
		return "本地文件"
	}
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return "***"
	}
	return parsed.Scheme + "://***/***"
}

func airportURLSecrets(raw string) ([]string, []string) {
	if raw == "" {
		return nil, nil
	}
	global := []string{raw}
	source, err := url.Parse(raw)
	if err != nil {
		return nil, global
	}
	var local []string
	add := func(value string, toGlobal bool) {
		if utf8.RuneCountInString(value) < 8 {
			return
		}
		local = append(local, value)
		if toGlobal {
			global = append(global, value)
		}
	}
	add(source.Hostname(), false)
	if source.User != nil {
		add(source.User.Username(), true)
		if password, ok := source.User.Password(); ok {
			add(password, true)
		}
	}
	add(source.Fragment, true)
	for segment := range strings.SplitSeq(source.Path, "/") {
		isEndpoint := strings.EqualFold(segment, "subscribe") || strings.EqualFold(segment, "subscription") || strings.EqualFold(segment, "subscriptions")
		add(segment, !isEndpoint)
	}
	for _, values := range source.Query() {
		for _, value := range values {
			add(value, true)
		}
	}
	return local, global
}

func registerAirportSecrets(raw string) []string {
	local, global := airportURLSecrets(raw)
	registerSecrets(global...)
	return local
}

func fetchAirport(ctx context.Context, raw string) ([]map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil || req.URL.Hostname() == "" || req.URL.User != nil || (req.URL.Scheme != "http" && req.URL.Scheme != "https") {
		return nil, errors.New("请填写有效的 HTTP 或 HTTPS 订阅链接")
	}
	registerAirportSecrets(raw)
	req.Header.Set("User-Agent", "clash.meta")
	resp, err := airportHTTP.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, errors.New("拉取订阅超时，请稍后重试")
		}
		return nil, errors.New("无法拉取订阅，请检查网络和订阅链接")
	}
	defer resp.Body.Close()
	if resp.Request != nil && resp.Request.URL != nil {
		registerAirportSecrets(resp.Request.URL.String())
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("拉取订阅失败（HTTP %d）", resp.StatusCode)
	}
	if strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") {
		return nil, errors.New("订阅返回了 HTML 网页，请检查链接或订阅是否失效")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, airportLimit+1))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, errors.New("读取订阅超时，请稍后重试")
		}
		return nil, errors.New("读取订阅失败，请稍后重试")
	}
	return parseAirport(string(data))
}

func airportBase64(text string) (string, bool) {
	text = strings.NewReplacer("-", "+", "_", "/", "\n", "", "\r", "").Replace(text)
	codec := base64.RawStdEncoding
	if strings.HasSuffix(text, "=") {
		codec = base64.StdEncoding
	}
	data, err := codec.DecodeString(text)
	return string(data), err == nil && utf8.Valid(data)
}

func parseAirport(text string) ([]map[string]any, error) {
	if len(text) > airportLimit {
		return nil, errors.New("订阅内容过大，最大为 4 MiB")
	}
	text = strings.TrimSpace(strings.TrimPrefix(text, "\ufeff"))
	if text == "" {
		return nil, errors.New("订阅内容为空")
	}
	if !strings.Contains(text, ":") && !strings.HasPrefix(text, "<") {
		decoded, ok := airportBase64(text)
		if !ok {
			return nil, errors.New("订阅不是有效的 Base64、链接列表或 Clash YAML")
		}
		text = strings.TrimSpace(decoded)
	}
	if strings.HasPrefix(text, "<") {
		return nil, errors.New("订阅内容是 HTML 网页，请使用订阅链接")
	}
	var config struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if airportLinks.MatchString(text) {
		for line := range strings.SplitSeq(text, "\n") {
			line = strings.TrimSpace(line)
			if !airportLinks.MatchString(line) {
				continue
			}
			proxy := airportLink(line)
			if proxy == nil {
				return nil, errors.New("节点链接格式有误，请检查订阅内容")
			}
			if getStr(proxy, "name") == "" {
				proxy["name"] = fmt.Sprintf("节点 %d", len(config.Proxies)+1)
			}
			config.Proxies = append(config.Proxies, proxy)
		}
	} else {
		decoder := yaml.NewDecoder(strings.NewReader(text))
		if decoder.Decode(&config) != nil || decoder.Decode(new(any)) != io.EOF {
			return nil, errors.New("无法解析 Clash YAML，请检查文件格式和缩进")
		}
	}
	if len(config.Proxies) == 0 {
		return nil, errors.New("订阅中没有可用的代理节点")
	}
	seen := map[string]bool{}
	for _, proxy := range config.Proxies {
		name, _ := proxy["name"].(string)
		kind, _ := proxy["type"].(string)
		server, _ := proxy["server"].(string)
		port, _ := strconv.Atoi(fmt.Sprint(proxy["port"]))
		if strings.TrimSpace(name) == "" || !airportType.MatchString(kind) || strings.TrimSpace(server) == "" || port < 1 || port > 65535 {
			return nil, errors.New("节点名称、类型、服务器或端口无效")
		}
		if seen[name] {
			return nil, errors.New("订阅包含重名节点，请先修改节点名称")
		}
		seen[name] = true
		proxy["port"] = port
	}
	return config.Proxies, nil
}

var (
	airportLinks   = regexp.MustCompile(`(?im)^(ss|vmess|vless|trojan|hysteria2|hy2)://`)
	airportType    = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)
	airportFlag    = regexp.MustCompile(`[🇦-🇿]{2}`)
	airportWords   = regexp.MustCompile(`[A-Za-z]+`)
	airportRegions = map[string]string{
		"hong kong": "HK", "hongkong": "HK", "japan": "JP", "tokyo": "JP", "osaka": "JP", "singapore": "SG",
		"taiwan": "TW", "taipei": "TW", "korea": "KR", "seoul": "KR", "united states": "US", "america": "US",
		"los angeles": "US", "new york": "US", "united kingdom": "GB", "britain": "GB", "london": "GB", "germany": "DE",
		"france": "FR", "canada": "CA", "australia": "AU", "russia": "RU", "india": "IN", "thailand": "TH",
		"vietnam": "VN", "malaysia": "MY", "philippines": "PH", "indonesia": "ID", "turkey": "TR", "brazil": "BR",
		"netherlands": "NL", "switzerland": "CH", "sweden": "SE", "china": "CN", "macau": "MO", "macao": "MO",
	}
	airportChineseAliases = []struct{ keyword, code string }{
		{"澳门", "MO"}, {"澳門", "MO"}, {"臺灣", "TW"}, {"台灣", "TW"}, {"韓國", "KR"}, {"美國", "US"}, {"英國", "GB"},
	}
)

func airportRegion(name string) string {
	if flag := airportFlag.FindString(name); flag != "" {
		return labelCountry(flag)
	}
	for _, item := range cnKeywords {
		if strings.Contains(name, item.kw) {
			return item.code
		}
	}
	for _, alias := range airportChineseAliases {
		if strings.Contains(name, alias.keyword) {
			return alias.code
		}
	}
	words := airportWords.FindAllString(strings.ToLower(name), -1)
	for index, word := range words {
		if index+1 < len(words) {
			if code := airportRegions[word+" "+words[index+1]]; code != "" {
				return code
			}
		}
		if code := airportRegions[word]; code != "" {
			return code
		}
	}
	for _, word := range words {
		word = strings.ToUpper(word)
		if code := codeAlias[word]; code != "" {
			return code
		}
		if len(word) == 2 && strings.Contains(" HK JP SG TW KR US GB DE FR CA AU RU IN TH VN MY PH ID TR BR NL CH SE CN MO NZ AR AE ZA ES IT PL FI NO MX IL IE AT BE PT DK UA CZ ", " "+word+" ") {
			return word
		}
	}
	return ""
}

func describeAirportNode(proxy map[string]any) airportNode {
	name, kind := getStr(proxy, "name"), getStr(proxy, "type")
	udp, err := strconv.ParseBool(fmt.Sprint(proxy["udp"]))
	if err != nil {
		udp = kind == "hysteria2" || kind == "hysteria" || kind == "tuic"
	}
	return airportNode{Name: name, Type: kind, Region: airportRegion(name), UDP: udp}
}

func airportLink(line string) map[string]any {
	scheme, body, _ := strings.Cut(line, "://")
	kind := strings.ToLower(scheme)
	if kind == "vmess" {
		return airportVMess(body)
	}
	if kind == "ss" {
		return airportSS(body)
	}
	parsed, err := url.Parse(line)
	if err != nil || parsed.User == nil || parsed.User.Username() == "" {
		return nil
	}
	query := parsed.Query()
	if kind == "hy2" {
		kind = "hysteria2"
	}
	proxy := map[string]any{"name": parsed.Fragment, "server": parsed.Hostname(), "port": parsed.Port(), "type": kind, "udp": true}
	if kind == "vless" {
		proxy["uuid"] = parsed.User.Username()
		if flow := query.Get("flow"); flow != "" {
			proxy["flow"] = flow
		}
		security := query.Get("security")
		proxy["tls"] = security == "tls" || security == "reality"
		if security == "reality" {
			if query.Get("pbk") == "" {
				return nil
			}
			reality := map[string]any{"public-key": query.Get("pbk"), "short-id": query.Get("sid")}
			if query.Get("support-x25519mlkem768") == "1" {
				reality["support-x25519mlkem768"] = true
			}
			proxy["reality-opts"] = reality
			proxy["client-fingerprint"] = "chrome"
		}
	} else {
		password, _ := url.PathUnescape(parsed.User.String())
		proxy["password"] = password
	}
	if kind == "hysteria2" {
		for _, key := range []string{"obfs", "obfs-password", "mport"} {
			if value := query.Get(key); value != "" {
				if key == "mport" {
					key = "ports"
				}
				proxy[key] = value
			}
		}
	} else {
		airportTransport(proxy, query.Get("type"), query.Get("host"), query.Get("path"), query.Get("serviceName"))
	}
	airportTLS(proxy, query.Get("sni"), query.Get("fp"), query.Get("alpn"))
	if query.Get("insecure") == "1" || query.Get("allowInsecure") == "1" {
		proxy["skip-cert-verify"] = true
	}
	return proxy
}

func airportTLS(proxy map[string]any, sni, fingerprint, alpn string) {
	if sni != "" {
		if proxy["type"] == "trojan" || proxy["type"] == "hysteria2" {
			proxy["sni"] = sni
		} else {
			proxy["servername"] = sni
		}
	}
	if fingerprint != "" {
		proxy["client-fingerprint"] = fingerprint
	}
	if alpn != "" {
		proxy["alpn"] = strings.Split(alpn, ",")
	}
}

func airportTransport(proxy map[string]any, network, host, path, service string) {
	if network == "" || network == "raw" {
		network = "tcp"
	}
	proxy["network"] = network
	switch network {
	case "ws":
		opts := map[string]any{"path": path}
		if host != "" {
			opts["headers"] = map[string]any{"Host": host}
		}
		proxy["ws-opts"] = opts
	case "grpc":
		if service == "" {
			service = path
		}
		proxy["grpc-opts"] = map[string]any{"grpc-service-name": service}
	case "h2":
		opts := map[string]any{"path": path}
		var hosts []string
		for item := range strings.SplitSeq(host, ",") {
			if value := strings.TrimSpace(item); value != "" {
				hosts = append(hosts, value)
			}
		}
		if len(hosts) > 0 {
			opts["host"] = hosts
		}
		proxy["h2-opts"] = opts
	}
}

func airportVMess(body string) map[string]any {
	payload, _, _ := strings.Cut(body, "#")
	decoded, ok := airportBase64(payload)
	var config map[string]any
	if !ok || json.Unmarshal([]byte(decoded), &config) != nil || getStr(config, "id") == "" {
		return nil
	}
	cipher := getStr(config, "scy")
	if cipher == "" {
		cipher = "auto"
	}
	aid, _ := strconv.Atoi(getStr(config, "aid"))
	proxy := map[string]any{"name": getStr(config, "ps"), "type": "vmess", "server": getStr(config, "add"), "port": getStr(config, "port"), "uuid": getStr(config, "id"), "alterId": aid, "cipher": cipher, "tls": getStr(config, "tls") == "tls", "udp": true}
	airportTransport(proxy, getStr(config, "net"), getStr(config, "host"), getStr(config, "path"), "")
	airportTLS(proxy, getStr(config, "sni"), getStr(config, "fp"), getStr(config, "alpn"))
	return proxy
}

func airportSS(body string) map[string]any {
	rest, fragment, _ := strings.Cut(body, "#")
	address, rawQuery, _ := strings.Cut(rest, "?")
	if !strings.Contains(address, "@") {
		decoded, ok := airportBase64(address)
		if !ok {
			return nil
		}
		address = decoded
	}
	at := strings.LastIndex(address, "@")
	if at < 1 {
		return nil
	}
	credentials, err := url.PathUnescape(address[:at])
	if err != nil {
		return nil
	}
	if !strings.Contains(credentials, ":") {
		credentials, _ = airportBase64(credentials)
	}
	cipher, password, _ := strings.Cut(credentials, ":")
	parsed, err := url.Parse("ss://" + address[at+1:])
	if err != nil || cipher == "" || password == "" {
		return nil
	}
	name, _ := url.PathUnescape(fragment)
	proxy := map[string]any{"name": name, "type": "ss", "server": parsed.Hostname(), "port": parsed.Port(), "cipher": cipher, "password": password, "udp": true}
	query, _ := url.ParseQuery(rawQuery)
	if plugin := query.Get("plugin"); plugin != "" {
		parts := strings.Split(plugin, ";")
		opts := map[string]any{}
		for _, part := range parts[1:] {
			key, value, hasValue := strings.Cut(part, "=")
			if key == "obfs" {
				key = "mode"
			} else if key == "obfs-host" {
				key = "host"
			}
			if hasValue {
				opts[key] = value
			} else {
				opts[key] = true
			}
		}
		pluginName := parts[0]
		if pluginName == "obfs-local" {
			pluginName = "obfs"
		}
		proxy["plugin"], proxy["plugin-opts"] = pluginName, opts
	}
	return proxy
}

type airportSummary struct {
	ID     string        `json:"id"`
	Name   string        `json:"name"`
	Source string        `json:"source"`
	Nodes  []airportNode `json:"nodes"`
}

type airportRecord struct {
	Summary airportSummary
	URL     string
	Proxies []map[string]any
}

var airportSensitiveLabel = regexp.MustCompile(`(?i)://|%3a%2f%2f|(?:token|password|passwd|authorization|secret)\s*[:=]|[\x00-\x1f]`)

func (record *airportRecord) populate(ctx context.Context, fileText string) error {
	var proxies []map[string]any
	var err error
	var secrets []string
	if record.URL != "" {
		proxies, err = fetchAirport(ctx, record.URL)
		if err != nil {
			return err
		}
		secrets = registerAirportSecrets(record.URL)
	} else {
		proxies, err = parseAirport(fileText)
		if err != nil {
			return err
		}
	}
	safe := func(label string) bool {
		return !airportSensitiveLabel.MatchString(label) && redactText(label, secrets) == label
	}
	if !safe(record.Summary.Name) {
		record.Summary.Name = "***"
	}
	record.Summary.Source = maskAirportSource(record.URL)
	record.Summary.Nodes = nil
	record.Proxies = nil
	for _, proxy := range proxies {
		node := describeAirportNode(proxy)
		if !safe(node.Name) {
			continue
		}
		record.Summary.Nodes = append(record.Summary.Nodes, node)
		if record.URL == "" {
			record.Proxies = append(record.Proxies, proxy)
		}
	}
	if len(record.Summary.Nodes) == 0 {
		return errors.New("没有可用节点，请检查节点名称是否包含敏感信息")
	}
	return nil
}

type airportStore struct {
	mu   sync.Mutex
	path string
}

var airports = airportStore{path: filepath.Join(exeDir(), "机场.json")}
var errAirportMissing = errors.New("未找到该机场，请刷新列表")

func (store *airportStore) readLocked() ([]airportRecord, error) {
	data, err := os.ReadFile(store.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var encrypted []byte
	if err != nil || json.Unmarshal(data, &encrypted) != nil || len(encrypted) == 0 {
		return nil, errors.New("无法读取机场.json，请检查文件和权限")
	}
	plain, err := unprotectSecret(encrypted)
	var records []airportRecord
	if err != nil || json.Unmarshal(plain, &records) != nil {
		return nil, errors.New("无法解密机场.json，请使用原 Windows 账户或检查文件是否损坏")
	}
	for _, record := range records {
		if record.URL != "" {
			registerAirportSecrets(record.URL)
		}
	}
	return records, nil
}

func (store *airportStore) list() ([]airportRecord, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.readLocked()
}

func (store *airportStore) get(id string) (airportRecord, error) {
	records, err := store.list()
	if err != nil {
		return airportRecord{}, err
	}
	for _, record := range records {
		if record.Summary.ID == id {
			return record, nil
		}
	}
	return airportRecord{}, errAirportMissing
}

func writeAirportFile(path string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".ydm-airport-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(data)
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(file.Name(), path)
}

func (store *airportStore) change(id string, next *airportRecord) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	records, err := store.readLocked()
	if err != nil {
		return err
	}
	if id == "" && next != nil {
		records = append(records, *next)
	} else {
		index := slices.IndexFunc(records, func(record airportRecord) bool { return record.Summary.ID == id })
		if index < 0 {
			return errAirportMissing
		}
		if next == nil {
			records = slices.Delete(records, index, index+1)
		} else {
			records[index] = *next
		}
	}
	plain, err := json.Marshal(records)
	if err != nil {
		return errors.New("节点包含不支持的配置字段，无法保存")
	}
	encrypted, err := protectSecret(plain)
	if err != nil {
		return errors.New("无法使用 Windows 账户加密机场数据")
	}
	data, err := json.Marshal(encrypted)
	if err != nil || writeAirportFile(store.path, data) != nil {
		return errors.New("无法保存机场.json，请检查程序目录写入权限")
	}
	return nil
}

func airportInput(w http.ResponseWriter, req *http.Request, dst any) bool {
	if req.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusMethodNotAllowed)
		fail(w, errors.New("请使用 POST 请求"))
		return false
	}
	if dst == nil {
		return true
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, req.Body, 6*airportLimit+4096))
	if decoder.Decode(dst) != nil || decoder.Decode(new(any)) != io.EOF {
		fail(w, errors.New("请求格式错误或内容过大"))
		return false
	}
	return true
}

type airportID struct {
	ID string `json:"id"`
}

func (app *App) apiAirportImport(w http.ResponseWriter, req *http.Request) {
	var input struct {
		Name     string `json:"name"`
		URL      string `json:"url"`
		FileText string `json:"fileText"`
	}
	if !airportInput(w, req, &input) {
		return
	}
	input.Name, input.URL = strings.TrimSpace(input.Name), strings.TrimSpace(input.URL)
	if input.Name == "" || len(input.Name) > 256 || len(input.URL) > 8192 || (input.URL == "") == (input.FileText == "") {
		fail(w, errors.New("请填写机场名称，并提供订阅链接或文件内容其中一项"))
		return
	}
	record := airportRecord{Summary: airportSummary{ID: randHex(12), Name: input.Name}, URL: input.URL}
	if err := record.populate(req.Context(), input.FileText); err != nil {
		fail(w, err)
		return
	}
	if err := airports.change("", &record); err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "airport": record.Summary})
}

func (app *App) apiAirportList(w http.ResponseWriter, req *http.Request) {
	if !airportInput(w, req, nil) {
		return
	}
	records, err := airports.list()
	if err != nil {
		fail(w, err)
		return
	}
	summaries := make([]airportSummary, 0, len(records))
	for _, record := range records {
		summaries = append(summaries, record.Summary)
	}
	writeJSON(w, map[string]any{"ok": true, "airports": summaries})
}

func (app *App) apiAirportDelete(w http.ResponseWriter, req *http.Request) {
	var input airportID
	if !airportInput(w, req, &input) {
		return
	}
	if err := airports.change(input.ID, nil); err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (app *App) apiAirportRefresh(w http.ResponseWriter, req *http.Request) {
	var input airportID
	if !airportInput(w, req, &input) {
		return
	}
	record, err := airports.get(input.ID)
	if err != nil {
		fail(w, err)
		return
	}
	if record.URL == "" {
		fail(w, errors.New("本地文件不能在线刷新，请重新导入"))
		return
	}
	if err := record.populate(req.Context(), ""); err != nil {
		fail(w, err)
		return
	}
	if err := airports.change(input.ID, &record); err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "airport": record.Summary})
}

const (
	airportGroup        = "机场跳板"
	airportProvider     = "机场订阅"
	airportTestURL      = "https://www.gstatic.com/generate_204"
	airportUDPWarning   = "Hy2 走 UDP，需要机场节点支持 UDP，否则建议用 Reality（TCP）线路"
	airportNoUDPWarning = "所选机场节点均不支持 UDP，Hy2 经机场线路无法使用，已排在直连线路之后"
	airportURLWarning   = "生成的配置文件里含有机场订阅链接，请勿分享给他人"
)

type airportBuildRequest struct {
	AirportID string   `json:"airportId"`
	Mode      string   `json:"mode"`
	Nodes     []string `json:"nodes"`
	Region    string   `json:"region"`
}

type airportSelection struct {
	names       []string
	supportsUDP bool
}

func (input airportBuildRequest) selectNodes(nodes []airportNode) (airportSelection, error) {
	wanted := map[string]bool{}
	region := strings.ToUpper(strings.TrimSpace(input.Region))
	switch input.Mode {
	case "nodes":
		for _, name := range input.Nodes {
			wanted[name] = true
		}
	case "region":
		if code := airportRegion(region); code != "" {
			region = code
		}
		if region == "" {
			return airportSelection{}, errors.New("请选择机场地区")
		}
	case "auto":
	default:
		return airportSelection{}, errors.New("请选择有效的机场跳板模式")
	}
	var selected airportSelection
	for _, node := range nodes {
		if input.Mode == "auto" || input.Mode == "region" && node.Region == region || input.Mode == "nodes" && wanted[node.Name] {
			selected.names = append(selected.names, node.Name)
			selected.supportsUDP = selected.supportsUDP || node.UDP
		}
	}
	if len(selected.names) == 0 || input.Mode == "nodes" && len(wanted) != len(selected.names) {
		return airportSelection{}, errors.New("未找到所选机场节点，请刷新列表后重新选择")
	}
	return selected, nil
}

func airportJump(record airportRecord, mode string, names []string, used map[string]bool) (map[string]any, []map[string]any, map[string]any) {
	jump := map[string]any{"name": airportGroup, "type": "select"}
	if mode == "auto" {
		jump["type"], jump["url"], jump["interval"] = "url-test", airportTestURL, 300
	}
	if record.URL != "" {
		prefix := "机场·"
		for name := range used {
			for strings.HasPrefix(name, prefix) {
				prefix += "·"
			}
		}
		jump["use"] = []string{airportProvider}
		if mode != "auto" {
			escaped := make([]string, 0, len(names))
			for _, name := range names {
				escaped = append(escaped, strings.ReplaceAll(regexp.QuoteMeta(prefix+name), "`", `\x60`))
			}
			jump["filter"] = "^(" + strings.Join(escaped, "|") + ")$"
		}
		provider := map[string]any{
			"type": "http", "url": record.URL, "interval": 3600, "size-limit": airportLimit,
			"override":     map[string]string{"additional-prefix": prefix},
			"header":       map[string][]string{"User-Agent": {"clash.meta"}},
			"health-check": map[string]any{"enable": true, "url": airportTestURL, "interval": 300},
		}
		return jump, nil, map[string]any{airportProvider: provider}
	}
	wanted := map[string]bool{}
	for _, name := range names {
		wanted[name] = true
	}
	var inline []map[string]any
	var references []string
	for _, proxy := range record.Proxies {
		original := getStr(proxy, "name")
		if !wanted[original] {
			continue
		}
		name := original
		if used[name] {
			for index := 2; used[name] || wanted[name]; index++ {
				name = fmt.Sprintf("%s (%d)", original, index)
			}
		}
		used[name] = true
		node := maps.Clone(proxy)
		node["name"] = name
		delete(node, "dialer-proxy")
		inline = append(inline, node)
		references = append(references, name)
	}
	jump["proxies"] = references
	return jump, inline, nil
}

func buildAirportClash(lines []lineInfo, china bool, record airportRecord, mode string, selected airportSelection) ([]byte, bool, error) {
	used := map[string]bool{airportGroup: true, "PROXY": true, "DIRECT": true, "REJECT": true, "GLOBAL": true, "PASS": true, "REJECT-DROP": true}
	var landing []map[string]any
	var chained, direct, unsupported []string
	hasHy2 := false
	for _, line := range lines {
		var block []map[string]any
		if yaml.Unmarshal([]byte(line.Clash), &block) != nil || len(block) != 1 || getStr(block[0], "name") != line.Name {
			return nil, false, errors.New("落地线路配置无效，请检查面板")
		}
		name := line.Name + " · 经机场"
		if used[line.Name] || used[name] {
			return nil, false, errors.New("落地线路重名，请修改名称")
		}
		used[line.Name], used[name] = true, true
		isHy2 := block[0]["type"] == "hysteria2"
		hasHy2 = hasHy2 || isHy2
		via := maps.Clone(block[0])
		via["name"], via["dialer-proxy"] = name, airportGroup
		landing = append(landing, via, block[0])
		if isHy2 && !selected.supportsUDP {
			unsupported = append(unsupported, name)
		} else {
			chained = append(chained, name)
		}
		direct = append(direct, line.Name)
	}
	jump, inline, providers := airportJump(record, mode, selected.names, used)
	mainGroup := map[string]any{"name": "PROXY", "type": "select", "proxies": slices.Concat(chained, direct, unsupported)}
	config := map[string]any{"proxies": append(inline, landing...), "proxy-groups": []map[string]any{mainGroup, jump}}
	if providers != nil {
		config["proxy-providers"] = providers
	}
	body, err := yaml.Marshal(config)
	if err != nil {
		return nil, false, errors.New("生成机场配置失败，请检查节点参数")
	}
	dns, rules := clashDNS, clashRules
	if china {
		dns, rules = clashDNSChina, clashRulesChina
	}
	var output strings.Builder
	if hasHy2 {
		output.WriteString("# " + airportUDPWarning + "\n")
		if !selected.supportsUDP {
			output.WriteString("# " + airportNoUDPWarning + "\n")
		}
	}
	output.WriteString(clashHeader + dns + "\n")
	output.Write(body)
	output.WriteString(rules)
	return []byte(output.String()), hasHy2, nil
}

type airportFile struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

func (app *App) apiAirportBuild(w http.ResponseWriter, req *http.Request) {
	var input airportBuildRequest
	if !airportInput(w, req, &input) {
		return
	}
	record, err := airports.get(input.AirportID)
	if err != nil {
		fail(w, err)
		return
	}
	selected, err := input.selectNodes(record.Summary.Nodes)
	if err != nil {
		fail(w, err)
		return
	}
	sess, err := app.session()
	if err != nil {
		fail(w, err)
		return
	}
	if app.running() {
		fail(w, errors.New("任务进行中，请完成后再生成配置"))
		return
	}
	panel, err := app.loadPanel()
	if err != nil {
		fail(w, errors.New("无法加载落地机面板，请重新连接"))
		return
	}
	clients, err := panel.Clients()
	if err != nil {
		fail(w, errors.New("无法读取落地机客户端"))
		return
	}
	inbounds, err := panel.Inbounds()
	if err != nil {
		fail(w, errors.New("无法读取落地机入站"))
		return
	}
	if current, _ := app.session(); current != sess || sess.info == nil || sess.outDir == "" {
		fail(w, errors.New("落地机会话已切换，请重试"))
		return
	}
	var files []airportFile
	warnings := []string{}
	if record.URL != "" {
		warnings = append(warnings, airportURLWarning)
	}
	used := map[string]bool{}
	for _, client := range clients {
		if !client.Enable {
			continue
		}
		landing, china := airportLandingLines(client, inbounds, sess.info.IP)
		if len(landing.Lines) == 0 {
			continue
		}
		data, hy2, err := buildAirportClash(landing.Lines, china, record, input.Mode, selected)
		if err != nil {
			fail(w, err)
			return
		}
		if hy2 && !slices.Contains(warnings, airportUDPWarning) {
			warnings = append(warnings, airportUDPWarning)
			if !selected.supportsUDP {
				warnings = append(warnings, airportNoUDPWarning)
			}
		}
		base := sanitize(stripFlag(landing.Label))
		if base == "" || airportSensitiveLabel.MatchString(landing.Label) {
			base = "落地线路"
		}
		name := base + "_经机场.yaml"
		for index := 2; used[strings.ToLower(name)]; index++ {
			name = fmt.Sprintf("%s_%d_经机场.yaml", base, index)
		}
		used[strings.ToLower(name)] = true
		path := filepath.Join(sess.outDir, name)
		if os.MkdirAll(sess.outDir, 0700) != nil || writeAirportFile(path, data) != nil {
			fail(w, errors.New("无法写入机场配置，请检查文件名和输出目录权限"))
			return
		}
		files = append(files, airportFile{Name: name, Path: path})
	}
	if len(files) == 0 {
		fail(w, errors.New("落地机没有可用的已启用线路"))
		return
	}
	writeJSON(w, map[string]any{"ok": true, "files": files, "warnings": warnings})
}
