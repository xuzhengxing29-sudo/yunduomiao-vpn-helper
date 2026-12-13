package main

import (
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
	"unicode"

	"go.yaml.in/yaml/v3"
)

const maxConfigSize = 4 << 20

var cloneMu sync.Mutex
var cloneIDPattern = regexp.MustCompile(`^[a-f0-9]{20}$`)
var cloneSlug = regexp.MustCompile(`[^A-Za-z0-9]+`)

type cloneRecord struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	BaseLine   string `json:"baseLine"`
	Email      string `json:"email"`
	TotalGB    int64  `json:"totalGB"`
	ExpiryTime int64  `json:"expiryTime"`
	// 以下为 v3.2 新增字段，旧记录没有它们（routes 为空 = 全部中转在前、直连兜底在后）。
	Routes         []string `json:"routes,omitempty"`
	FallbackDirect bool     `json:"fallbackDirect,omitempty"`
	Hardened       bool     `json:"hardened,omitempty"`
	Mode           string   `json:"mode,omitempty"`
}

type cloneRequest struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	BaseLine       string   `json:"baseLine"`
	TotalGB        *float64 `json:"totalGB"`
	Days           *int     `json:"days"`
	Enable         *bool    `json:"enable"`
	ConfirmRestart bool     `json:"confirmRestart"`
	Routes         []string `json:"routes"`
	FallbackDirect bool     `json:"fallbackDirect"`
	Hardened       bool     `json:"hardened"`
	Mode           string   `json:"mode"`
}

type cloneFile struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

type cloneView struct {
	cloneRecord
	Mode        string      `json:"mode"`
	Routes      []string    `json:"routes"`
	RouteLabels []string    `json:"routeLabels"`
	Up          int64       `json:"up"`
	Down        int64       `json:"down"`
	Enable      bool        `json:"enable"`
	Missing     bool        `json:"missing,omitempty"`
	Files       []cloneFile `json:"files"`
}

var outputRootDir = func() string { return filepath.Join(exeDir(), "输出") }
var cloneStorePath = func() string { return filepath.Join(exeDir(), "克隆.json") }

func writePrivateFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".ydm-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(data)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func readOutputFile(root, path string) ([]byte, error) {
	denied := errors.New("仅支持读取输出目录内不超过 4 MiB 的 .yaml 和 _分享链接.txt 配置文件")
	for _, part := range strings.Split(filepath.ToSlash(path), "/") {
		if part == ".." {
			return nil, denied
		}
	}
	if !filepath.IsAbs(path) {
		if !filepath.IsLocal(path) {
			return nil, denied
		}
		path = filepath.Join(root, strings.TrimPrefix(filepath.ToSlash(path), "输出/"))
	}
	rel, err := filepath.Rel(root, path)
	name := strings.ToLower(filepath.Base(rel))
	if err != nil || !filepath.IsLocal(rel) || strings.ContainsAny(rel, ":~") ||
		(!strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, "_分享链接.txt")) ||
		name == ".yaml" || name == "_分享链接.txt" {
		return nil, denied
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, denied
	}
	dir, err := os.OpenRoot(root)
	if err != nil {
		return nil, denied
	}
	defer dir.Close()
	for current := rel; current != "."; current = filepath.Dir(current) {
		part, err := dir.Lstat(current)
		if err != nil || part.Mode()&os.ModeSymlink != 0 {
			return nil, denied
		}
	}
	file, err := dir.Open(rel)
	if err != nil {
		return nil, denied
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Size() > maxConfigSize {
		return nil, denied
	}
	data, err := io.ReadAll(io.LimitReader(file, maxConfigSize+1))
	if err != nil || len(data) > maxConfigSize {
		return nil, denied
	}
	return data, nil
}

func (app *App) apiFileRead(w http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(w, request.Body, 64<<10)
	var body struct {
		Path string `json:"path"`
	}
	if request.Method != http.MethodPost || decode(request, &body) != nil || body.Path == "" {
		fail(w, errors.New("请指定配置文件"))
		return
	}
	data, err := readOutputFile(outputRootDir(), body.Path)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "name": filepath.Base(body.Path), "content": string(data)})
}

func (record cloneRecord) email() string {
	slug := strings.Trim(cloneSlug.ReplaceAllString(record.Name, "-"), "-")
	if slug == "" {
		slug = strings.Trim(cloneSlug.ReplaceAllString(record.BaseLine, "-"), "-")
	}
	if len(slug) > 20 {
		slug = slug[:20]
	}
	return "clone-" + slug + "-" + record.ID
}

func (record cloneRecord) valid() bool {
	if record.Mode != "" && record.Mode != hardenedModeGlobal && record.Mode != hardenedModeCNDirect {
		return false
	}
	for _, route := range record.Routes {
		if route == "" || route == routeAll {
			return false
		}
	}
	stripped := stripFlag(record.Name)
	return cloneIDPattern.MatchString(record.ID) && record.BaseLine != "" && record.Name != "" && len(record.Name) <= 100 &&
		record.Name != "." && record.Name != ".." && stripped != "." && stripped != ".." &&
		!strings.ContainsAny(record.Name, `\/:*?"<>|`) && !strings.HasSuffix(record.Name, "[CN]") && strings.IndexFunc(record.Name, unicode.IsControl) < 0 &&
		record.Email == record.email() && record.Email != record.BaseLine
}

// custom 表示这份配置不是旧格式（指定了线路或用了防泄露模板）。
func (record cloneRecord) custom() bool {
	return len(record.Routes) > 0 || record.Hardened
}

func (record cloneRecord) paths(dir string) []string {
	if record.custom() {
		dir = filepath.Join(dir, "指定线路")
	}
	base := filepath.Join(dir, sanitize(stripFlag(record.Name))+"_"+record.Email)
	return []string{base + ".yaml", base + "_分享链接.txt"}
}

func (record cloneRecord) view(client PClient, dir string, relays []Relay) cloneView {
	if client.Email != "" {
		record.TotalGB, record.ExpiryTime = client.TotalGB, client.ExpiryTime
	}
	result := cloneView{cloneRecord: record, Mode: record.Mode, Routes: slices.Clone(record.Routes), RouteLabels: record.routeLabels(relays),
		Up: client.Up, Down: client.Down, Enable: client.Enable, Missing: client.Email == "", Files: []cloneFile{}}
	if result.Routes == nil {
		result.Routes = []string{}
	}
	for _, path := range record.paths(dir) {
		if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() {
			result.Files = append(result.Files, cloneFile{filepath.Base(path), path})
		}
	}
	return result
}

func cloneClients(panel *Panel) (map[string]PClient, error) {
	response, err := panel.Call("GET", "/panel/api/clients/list", nil)
	if err := okOrErr(response, err, "读取客户端"); err != nil {
		return nil, err
	}
	var rows []struct {
		PClient
		Traffic *struct{ Up, Down int64 } `json:"traffic"`
	}
	if err := json.Unmarshal(response.Obj, &rows); err != nil {
		return nil, errors.New("无法解析面板客户端")
	}
	clients := make(map[string]PClient, len(rows))
	for _, row := range rows {
		if row.Traffic != nil {
			row.Up, row.Down = row.Traffic.Up, row.Traffic.Down
		}
		clients[row.Email] = row.PClient
	}
	return clients, nil
}

func (req cloneRequest) fields() (map[string]any, error) {
	fields := map[string]any{}
	if req.TotalGB != nil {
		size := *req.TotalGB * (1 << 30)
		if size < 0 || size >= 1<<63 || (size > 0 && size < 1) {
			return nil, errors.New("流量额度超出范围")
		}
		fields["totalGB"] = int64(size)
	}
	if req.Days != nil {
		if *req.Days < 0 || *req.Days > 36500 {
			return nil, errors.New("有效期应为 0–36500 天")
		}
		expiry := int64(0)
		if *req.Days > 0 {
			expiry = time.Now().Add(time.Duration(*req.Days) * 24 * time.Hour).UnixMilli()
		}
		fields["expiryTime"] = expiry
	}
	if req.Enable != nil {
		fields["enable"] = *req.Enable
	}
	return fields, nil
}

type cloneRouteChange struct {
	config  map[string]any
	testURL string
	before  []any
	updated []any
	applied bool
}

func (change *cloneRouteChange) save(panel *Panel, rules []any) error {
	asObj(change.config["routing"])["rules"] = rules
	return panel.SaveXray(change.config, change.testURL)
}

func (change *cloneRouteChange) apply(panel *Panel) error {
	if err := change.save(panel, change.updated); err != nil {
		return err
	}
	change.applied = true
	return nil
}

func (change *cloneRouteChange) rollback(panel *Panel) error {
	if change == nil || !change.applied {
		return nil
	}
	err := change.save(panel, change.before)
	if err == nil {
		change.applied = false
	}
	return err
}

func cloneRestartPrompt(action string) map[string]any {
	return map[string]any{"ok": false, "needConfirm": true, "restartsXray": true,
		"err": "该线路带住宅出口，" + action + "克隆需要重启 Xray，Hy2 会断开几秒后自动重连"}
}

func planCloneRouting(panel *Panel, record cloneRecord, add bool) (*cloneRouteChange, error) {
	config, testURL, err := panel.GetXray()
	if err != nil {
		return nil, err
	}
	routing := asObj(config["routing"])
	rules, _ := routing["rules"].([]any)
	changed := false
	kept := make([]any, 0, len(rules))
	for _, item := range rules {
		rule := asObj(item)
		users := slices.Clone(strList(rule["user"]))
		if add && slices.Contains(users, record.BaseLine) && !slices.Contains(users, record.Email) {
			rule = maps.Clone(rule)
			rule["user"] = append(users, record.Email)
			item = rule
			changed = true
		} else if !add && slices.Contains(users, record.Email) {
			changed = true
			users = slices.DeleteFunc(users, func(email string) bool { return email == record.Email })
			if len(users) == 0 {
				continue
			}
			rule = maps.Clone(rule)
			rule["user"] = users
			item = rule
		}
		kept = append(kept, item)
	}
	if !changed {
		return nil, nil
	}
	config["routing"] = routing
	return &cloneRouteChange{config: config, testURL: testURL, before: rules, updated: kept}, nil
}

func preflightClone(panel *Panel, record cloneRecord, base *PClient, landing string, relays []Relay) ([]Inbound, error) {
	inbounds, err := panel.Inbounds()
	if err != nil {
		return nil, err
	}
	if len(base.InboundIDs) == 0 {
		for _, inbound := range inbounds {
			clients, _ := asObj(inbound.Settings)["clients"].([]any)
			for _, client := range clients {
				if getStr(asObj(client), "email") == base.Email {
					base.InboundIDs = append(base.InboundIDs, inbound.ID)
					break
				}
			}
		}
	}
	if len(base.InboundIDs) == 0 {
		return nil, errors.New("无法确认原线路关联的入站")
	}
	if _, err := cloneLines(record, *base, inbounds, landing, relays); err != nil {
		return nil, err
	}
	return inbounds, nil
}

func addClone(panel *Panel, sess *session, record cloneRecord, base PClient, change *cloneRouteChange, relays []Relay, inbounds []Inbound) (cloneView, bool, error) {
	var empty cloneView
	comment := record.Name
	if strings.HasSuffix(base.Comment, "[CN]") {
		comment += "[CN]"
	}
	payload := map[string]any{"client": map[string]any{"email": record.Email, "enable": true, "comment": comment, "flow": base.Flow, "limitIp": 0, "totalGB": record.TotalGB, "expiryTime": record.ExpiryTime}, "inboundIds": base.InboundIDs}
	paths := record.paths(sess.outDir)
	if err := os.MkdirAll(filepath.Dir(paths[0]), 0700); err != nil {
		return empty, false, errors.New("无法创建克隆输出目录")
	}
	if change != nil {
		if err := change.apply(panel); err != nil {
			return empty, false, err
		}
	}
	response, err := panel.Call("POST", "/panel/api/clients/add", payload)
	if err := okOrErr(response, err, "创建克隆"); err != nil {
		return empty, true, err
	}
	if change != nil {
		if err := panel.RestartXray(); err != nil {
			return empty, true, err
		}
	}
	clients, err := cloneClients(panel)
	if err != nil {
		return empty, true, err
	}
	client, ok := clients[record.Email]
	if !ok {
		return empty, true, errors.New("面板未返回新增的客户端")
	}
	client.Comment, client.InboundIDs, client.Flow = comment, base.InboundIDs, base.Flow
	config, err := renderCloneConfig(record, client, inbounds, sess.info.IP, sess.outDir, relays)
	if err != nil {
		return empty, true, err
	}
	for index, content := range []string{config.clashYAML, config.uriText} {
		if len(content) > maxConfigSize {
			return empty, true, errors.New("克隆配置超过 4 MiB，请减少线路数量")
		}
		if err := writePrivateFile(paths[index], []byte(content)); err != nil {
			return empty, true, errors.New("无法保存克隆配置文件")
		}
	}
	return record.view(client, sess.outDir, relays), true, nil
}

func (app *App) cloneHandler(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, request *http.Request) {
		request.Body = http.MaxBytesReader(w, request.Body, 64<<10)
		var body cloneRequest
		if action == "usage" {
			if request.Method != http.MethodGet && request.Method != http.MethodPost {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(http.StatusMethodNotAllowed)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "err": "请使用 GET 或 POST 请求"})
				return
			}
		} else if request.Method != http.MethodPost || decode(request, &body) != nil {
			fail(w, errors.New("请求参数不正确"))
			return
		}
		cloneMu.Lock()
		defer cloneMu.Unlock()
		if app.running() {
			fail(w, errors.New("当前有任务正在执行，请稍候"))
			return
		}
		sess, err := app.session()
		if err != nil {
			fail(w, err)
			return
		}
		panel, err := app.loadPanel()
		if err != nil {
			fail(w, err)
			return
		}
		if current, _ := app.session(); current != sess {
			fail(w, errors.New("连接已切换，请刷新后重试"))
			return
		}
		result, err := runClone(panel, sess, action, body, cloneStorePath())
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, result)
	}
}

func loadCloneStore(path, landing string) (map[string][]cloneRecord, error) {
	all := map[string][]cloneRecord{}
	data, err := os.ReadFile(path)
	if !errors.Is(err, os.ErrNotExist) && (err != nil || json.Unmarshal(data, &all) != nil || all == nil) {
		return nil, errors.New("无法读取克隆.json，已停止操作")
	}
	for index, record := range all[landing] {
		if !record.valid() {
			return nil, errors.New("克隆记录无效，已停止操作")
		}
		if !record.Hardened {
			all[landing][index].Mode = ""
		}
	}
	return all, nil
}

func excludeRoutedClones(clients []PClient, landing string) ([]PClient, error) {
	all, err := loadCloneStore(cloneStorePath(), landing)
	if err != nil {
		return nil, err
	}
	excluded := make(map[string]bool)
	for _, record := range all[landing] {
		if len(record.Routes) != 0 {
			excluded[record.Email] = true
		}
	}
	return slices.DeleteFunc(clients, func(client PClient) bool { return excluded[client.Email] }), nil
}

func (record cloneRecord) removeConfigs(dir string) error {
	var paths []string
	if record.custom() {
		paths = record.paths(dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("无法读取克隆输出目录")
	}
	suffix := "_" + record.Email
	for _, entry := range entries {
		name := entry.Name()
		if entry.Type().IsRegular() && (strings.HasSuffix(name, suffix+".yaml") || strings.HasSuffix(name, suffix+"_分享链接.txt")) {
			paths = append(paths, filepath.Join(dir, name))
		}
	}
	for _, file := range paths {
		if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("清理克隆配置失败：%s", filepath.Base(file))
		}
	}
	return nil
}

func runClone(panel *Panel, sess *session, action string, req cloneRequest, path string) (map[string]any, error) {
	landing := sess.info.IP
	all, err := loadCloneStore(path, landing)
	if err != nil {
		return nil, err
	}
	records := all[landing]
	save := func(updated []cloneRecord) error {
		all[landing] = updated
		data, err := json.MarshalIndent(all, "", "  ")
		if err != nil || writePrivateFile(path, data) != nil {
			return errors.New("保存克隆.json 失败，请检查目录权限")
		}
		return nil
	}
	clients, err := cloneClients(panel)
	if err != nil {
		return nil, err
	}
	result := map[string]any{"ok": true}
	views := []cloneView{}
	selected := -1
	var relays []Relay
	if action == "list" || action == "usage" || action == "add" {
		relays, err = loadRelays()
		if err != nil && action != "list" {
			return nil, err
		}
		if action == "list" {
			relays = landingRelays(relays, landing, "")
		}
	}
	for index, record := range records {
		if action == "list" {
			views = append(views, record.view(clients[record.Email], sess.outDir, relays))
		}
		if record.ID == req.ID {
			selected = index
		}
	}
	if action == "usage" {
		result["machines"] = buildRelayUsage(records, clients, relays, landing)
		return result, nil
	}
	if action == "list" {
		result["clones"] = views
		return result, nil
	}
	fields, err := req.fields()
	if err != nil {
		return nil, err
	}
	if action == "add" {
		base, ok := clients[req.BaseLine]
		if !ok {
			return nil, errors.New("未找到原线路")
		}
		if req.Hardened && strings.Contains(base.Comment, "[CN]") {
			return nil, errors.New("回国线路不支持防泄露模板，请关闭防泄露后生成")
		}
		record := cloneRecord{ID: randHex(10), Name: strings.TrimSpace(req.Name), BaseLine: base.Email}
		record.Email = record.email()
		if !record.valid() || strings.Contains(record.Name, "~") || clients[record.Email].Email != "" {
			return nil, errors.New("克隆名称为空、过长或含非法字符")
		}
		if err := req.applyRoutes(&record, relays, landing); err != nil {
			return nil, err
		}
		record.TotalGB, _ = fields["totalGB"].(int64)
		record.ExpiryTime, _ = fields["expiryTime"].(int64)
		inbounds, err := preflightClone(panel, record, &base, landing, relays)
		if err != nil {
			return nil, err
		}
		change, err := planCloneRouting(panel, record, true)
		if err != nil {
			return nil, err
		}
		if change != nil && !req.ConfirmRestart {
			return cloneRestartPrompt("创建"), nil
		}
		if err := save(append(records, record)); err != nil {
			return nil, err
		}
		view, attempted, err := addClone(panel, sess, record, base, change, relays, inbounds)
		if err != nil {
			if attempted {
				current, readErr := cloneClients(panel)
				if readErr != nil {
					return nil, errors.Join(err, errors.New("无法确认创建结果，已保留记录，请刷新检查"))
				}
				if _, exists := current[record.Email]; exists {
					if deleteErr := panel.DelClient(record.Email); deleteErr != nil {
						return nil, errors.Join(err, deleteErr)
					}
				}
				for _, file := range record.paths(sess.outDir) {
					_ = os.Remove(file)
				}
			}
			if routeErr := change.rollback(panel); routeErr != nil {
				return nil, errors.Join(err, routeErr)
			}
			return nil, errors.Join(err, save(records))
		}
		result["clone"], result["id"], result["files"] = view, view.ID, view.Files
		return result, nil
	}
	if selected < 0 {
		return nil, errors.New("当前落地机没有此克隆")
	}
	record := records[selected]
	client, exists := clients[record.Email]
	if !exists && action != "delete" {
		return nil, errors.New("面板上没有此克隆")
	}
	switch action {
	case "reset":
		return result, panel.ResetTraffic(record.Email)
	case "update":
		if len(fields) == 0 {
			return nil, errors.New("没有提供要修改的字段")
		}
		if err := panel.UpdateClient(record.Email, fields); err != nil {
			return nil, err
		}
		record.TotalGB, record.ExpiryTime = client.TotalGB, client.ExpiryTime
		if value, ok := fields["totalGB"].(int64); ok {
			record.TotalGB = value
		}
		if value, ok := fields["expiryTime"].(int64); ok {
			record.ExpiryTime = value
		}
		records[selected] = record
		return result, save(records)
	case "delete":
		change, err := planCloneRouting(panel, record, false)
		if err != nil {
			return nil, err
		}
		if change != nil {
			if !req.ConfirmRestart {
				return cloneRestartPrompt("删除"), nil
			}
			if err := change.apply(panel); err != nil {
				return nil, err
			}
		}
		if exists {
			if err := panel.DelClient(record.Email); err != nil {
				return nil, errors.Join(err, change.rollback(panel))
			}
		}
		if change != nil {
			if err := panel.RestartXray(); err != nil {
				return nil, errors.Join(err, change.rollback(panel))
			}
		}
		if err := record.removeConfigs(sess.outDir); err != nil {
			return nil, err
		}
		return result, save(slices.Delete(records, selected, selected+1))
	default:
		return nil, errors.New("未知的克隆操作")
	}
}

const (
	routeDirect = "direct"
	routeAll = "all"
	hardenedModeGlobal = "global"
	hardenedModeCNDirect = "cn-direct"
)

func uniqueRoutes(routes []string) []string {
	unique := make([]string, 0, len(routes))
	seen := make(map[string]bool, len(routes))
	for _, route := range routes {
		if !seen[route] {
			unique = append(unique, route)
			seen[route] = true
		}
	}
	return unique
}

func relayByID(relays []Relay, id string) (Relay, bool) {
	for _, relay := range relays {
		if relay.ID == id {
			return relay, true
		}
	}
	return Relay{}, false
}

func relayRouteName(relay Relay) string {
	return "中转·" + relay.Name
}

// routeLabel 是单条 route 的显示名：直连 / 中转·名称；中转记录已删除时也给出可读的名称。
func routeLabel(route string, relays []Relay) string {
	if route == routeDirect {
		return "直连"
	}
	if relay, ok := relayByID(relays, route); ok {
		return relayRouteName(relay)
	}
	return "中转（已删除）"
}

func (record cloneRecord) routeLabels(relays []Relay) []string {
	labels := make([]string, 0, len(record.Routes))
	for _, route := range record.Routes {
		labels = append(labels, routeLabel(route, relays))
	}
	return labels
}

// applyRoutes 校验 routes/fallbackDirect/hardened/mode 并写入新克隆记录。
// routes 为空时保持旧行为（全部中转在前、直连兜底在后），此时 fallbackDirect 无意义，不保存。
func (req cloneRequest) applyRoutes(record *cloneRecord, relays []Relay, landing string) error {
	var mode string
	if req.Hardened {
		mode = strings.TrimSpace(req.Mode)
		if mode == "" {
			mode = hardenedModeGlobal
		}
		if mode != hardenedModeGlobal && mode != hardenedModeCNDirect {
			return errors.New("分流模式只能是 global（全局）或 cn-direct（国内直连）")
		}
	}
	routes := uniqueRoutes(req.Routes)
	for _, route := range routes {
		if route == "" {
			return errors.New("线路不能为空")
		}
		if route == routeAll {
			return errors.New("所选中转不存在，请刷新中转列表后重试")
		}
		if route != routeDirect {
			relay, ok := relayByID(relays, route)
			if !ok {
				return errors.New("所选中转不存在，可能已被删除，请刷新中转列表后重试")
			}
			if relay.LandingIP != landing {
				return errors.New("所选中转不属于当前落地机，请刷新中转列表后重试")
			}
		}
	}
	if req.FallbackDirect && len(routes) > 1 {
		routes = slices.DeleteFunc(routes, func(route string) bool { return route == routeDirect })
	}
	record.Routes = routes
	record.FallbackDirect = req.FallbackDirect && len(routes) > 0 && !slices.Contains(routes, routeDirect)
	record.Hardened = req.Hardened
	record.Mode = mode
	return nil
}

// routeLines 只生成 routes 指定的线路（中转用中转机入口端口），fallbackDirect 时在末尾加直连。
func routeLines(c PClient, inbounds []Inbound, serverIP, label string, relays []Relay, routes []string, fallbackDirect bool) ([]lineInfo, error) {
	order := slices.Clone(routes)
	if fallbackDirect && !slices.Contains(order, routeDirect) {
		order = append(order, routeDirect)
	}
	var lines []lineInfo
	used := map[string]bool{}
	for _, route := range order {
		if route == routeDirect {
			direct := label
			if len(order) > 1 {
				direct += " · 直连"
			}
			endpoints := buildEndpointLines(c, inbounds, serverIP, direct, nil)
			if len(endpoints) == 0 {
				return nil, errors.New("原线路没有可用的直连入站")
			}
			lines = append(lines, endpoints...)
			continue
		}
		relay, ok := relayByID(relays, route)
		if !ok || relay.LandingIP != serverIP {
			return nil, errors.New("克隆指定的中转已不存在或不属于当前落地机")
		}
		name := strings.Join(strings.Fields(relay.Flag+" "+relayRouteName(relay)), " ")
		base := name
		for suffix := 2; used[name]; suffix++ {
			name = fmt.Sprintf("%s (%d)", base, suffix)
		}
		used[name] = true
		endpoints := buildEndpointLines(c, inbounds, relay.RelayIP, label+" · "+name, &relay.Ports)
		if len(endpoints) == 0 {
			return nil, errors.New("原线路没有与所选中转匹配的入站")
		}
		lines = append(lines, endpoints...)
	}
	return lines, nil
}

// cloneLabel 与 renderConfigs 的出口名称规则一致。
func cloneLabel(c PClient) (string, bool) {
	china := strings.HasSuffix(c.Comment, "[CN]")
	label := strings.TrimSpace(strings.TrimSuffix(c.Comment, "[CN]"))
	if label == "" {
		label = c.Email
	}
	return withFlag(label), china
}

// cloneLines 返回克隆配置里的线路（已加国旗）：指定了 routes 时只含这些线路，否则与旧格式相同。
func cloneLines(record cloneRecord, c PClient, inbounds []Inbound, serverIP string, relays []Relay) ([]lineInfo, error) {
	label, _ := cloneLabel(c)
	var lines []lineInfo
	if len(record.Routes) > 0 {
		var err error
		if lines, err = routeLines(c, inbounds, serverIP, label, relays, record.Routes, record.FallbackDirect); err != nil {
			return nil, err
		}
	} else {
		lines = BuildLines(c, inbounds, serverIP, label)
	}
	if len(lines) == 0 {
		return nil, errors.New("所选线路在原线路的入站上没有可导出的线路")
	}
	return flagLines(lines, flagEmoji(labelCountry(label))), nil
}

// renderCloneConfig 生成克隆的配置；旧记录（没有 routes、未开防泄露）走原来的 renderConfigs，输出完全不变。
func renderCloneConfig(record cloneRecord, client PClient, inbounds []Inbound, serverIP, outDir string, relays []Relay) (cfgFile, error) {
	if !record.custom() {
		configs := renderConfigs([]PClient{client}, inbounds, serverIP, outDir)
		if len(configs) != 1 || configs[0].err != nil {
			return cfgFile{}, errors.New("克隆没有可导出的线路")
		}
		return configs[0], nil
	}
	lines, err := cloneLines(record, client, inbounds, serverIP, relays)
	if err != nil {
		return cfgFile{}, err
	}
	label, china := cloneLabel(client)
	uris := make([]string, 0, len(lines))
	for _, line := range lines {
		uris = append(uris, line.URI)
	}
	var content string
	if record.Hardened {
		content = BuildClashHardened(label, lines, record.Mode, china)
	} else {
		content = BuildClash(label, lines, china)
	}
	if err := checkCloneClash(content, lines, record); err != nil {
		return cfgFile{}, err
	}
	return cfgFile{label: label, clashYAML: content, uriText: strings.Join(uris, "\n") + "\n", lineCount: len(lines)}, nil
}

func checkCloneClash(content string, lines []lineInfo, record cloneRecord) error {
	var config struct {
		IPv6            *bool  `yaml:"ipv6"`
		FindProcessMode string `yaml:"find-process-mode"`
		Sniffer         struct {
			Enable bool `yaml:"enable"`
		} `yaml:"sniffer"`
		Tun struct {
			Enable              bool     `yaml:"enable"`
			Stack               string   `yaml:"stack"`
			AutoRoute           bool     `yaml:"auto-route"`
			StrictRoute         bool     `yaml:"strict-route"`
			AutoDetectInterface bool     `yaml:"auto-detect-interface"`
			DNSHijack           []string `yaml:"dns-hijack"`
		} `yaml:"tun"`
		DNS struct {
			Enable            bool           `yaml:"enable"`
			IPv6              *bool          `yaml:"ipv6"`
			EnhancedMode      string         `yaml:"enhanced-mode"`
			RespectRules      bool           `yaml:"respect-rules"`
			DefaultNameserver []string       `yaml:"default-nameserver"`
			ProxyServerNS     []string       `yaml:"proxy-server-nameserver"`
			Nameserver        []string       `yaml:"nameserver"`
			Fallback          []string       `yaml:"fallback"`
			NameserverPolicy  map[string]any `yaml:"nameserver-policy"`
		} `yaml:"dns"`
		Proxies []struct {
			Name        string         `yaml:"name"`
			Server      string         `yaml:"server"`
			Port        int            `yaml:"port"`
			Type        string         `yaml:"type"`
			RealityOpts map[string]any `yaml:"reality-opts"`
		} `yaml:"proxies"`
		ProxyGroups []struct {
			Name    string   `yaml:"name"`
			Type    string   `yaml:"type"`
			Proxies []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
		Rules []string `yaml:"rules"`
	}
	bad := func(what string) error { return errors.New("克隆配置校验失败：" + what) }
	if err := yaml.Unmarshal([]byte(content), &config); err != nil {
		return bad("无法解析 YAML")
	}
	if len(config.Proxies) == 0 || len(config.Proxies) != len(lines) {
		return bad("线路数量与所选线路不一致")
	}
	names := make([]string, 0, len(lines))
	seen := map[string]bool{}
	for index, proxy := range config.Proxies {
		line := lines[index]
		endpoint, err := url.Parse(line.URI)
		if err != nil || proxy.Name != line.Name || seen[proxy.Name] || proxy.Type != endpoint.Scheme ||
			proxy.Server != endpoint.Hostname() || strconv.Itoa(proxy.Port) != endpoint.Port() {
			return bad("节点与所选线路不一致或名称重复")
		}
		seen[proxy.Name] = true
		names = append(names, proxy.Name)
		if proxy.Type == "vless" && proxy.RealityOpts["support-x25519mlkem768"] != true {
			return bad("Reality 节点缺少 support-x25519mlkem768")
		}
	}
	if !record.Hardened {
		return nil
	}
	tun := config.Tun
	if !tun.Enable || tun.Stack != "mixed" || !tun.AutoRoute || !tun.StrictRoute || !tun.AutoDetectInterface ||
		!slices.Equal(tun.DNSHijack, []string{"any:53", "tcp://any:53"}) {
		return bad("虚拟网卡设置不完整")
	}
	if config.IPv6 == nil || !*config.IPv6 || config.DNS.IPv6 == nil || *config.DNS.IPv6 {
		return bad("须启用 IPv6 接管并关闭 DNS 的 IPv6 解析")
	}
	if !config.Sniffer.Enable || config.FindProcessMode != "off" {
		return bad("嗅探或进程匹配设置不正确")
	}
	dns := config.DNS
	if !dns.Enable || dns.EnhancedMode != "fake-ip" || !dns.RespectRules || len(dns.Nameserver) == 0 ||
		len(dns.ProxyServerNS) == 0 || len(dns.DefaultNameserver) == 0 || len(dns.Fallback) != 0 {
		return bad("DNS 设置不完整")
	}
	if len(dns.NameserverPolicy) != 2 || dns.NameserverPolicy["+.lan"] != "system" || dns.NameserverPolicy["+.local"] != "system" {
		return bad("只有局域网域名可以走本机 DNS")
	}
	for _, server := range append(slices.Clone(dns.Nameserver), dns.ProxyServerNS...) {
		endpoint, err := url.Parse(server)
		if err != nil || endpoint.Scheme != "https" || !relayIPv4(endpoint.Hostname()) || endpoint.Path != "/dns-query" || endpoint.Fragment != "" {
			return bad("DNS 只能使用 DoH")
		}
	}
	for _, server := range dns.DefaultNameserver {
		if !relayIPv4(server) {
			return bad("default-nameserver 只能填 IP")
		}
	}
	groups := config.ProxyGroups
	if len(groups) != 2 || groups[0].Name != "PROXY" || groups[0].Type != "select" ||
		groups[1].Type != "fallback" || isReservedClashGroup(groups[1].Name) || !slices.Equal(groups[1].Proxies, names) ||
		!slices.Equal(groups[0].Proxies, append([]string{groups[1].Name}, names...)) {
		return bad("代理分组与所选线路不一致")
	}
	if !slices.Equal(config.Rules, hardenedRules(record.Mode)) {
		return bad("规则不正确")
	}
	return nil
}
