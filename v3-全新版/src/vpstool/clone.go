package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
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
}

type cloneRequest struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	BaseLine       string   `json:"baseLine"`
	TotalGB        *float64 `json:"totalGB"`
	Days           *int     `json:"days"`
	Enable         *bool    `json:"enable"`
	ConfirmRestart bool     `json:"confirmRestart"`
}

type cloneFile struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

type cloneView struct {
	cloneRecord
	Up      int64       `json:"up"`
	Down    int64       `json:"down"`
	Enable  bool        `json:"enable"`
	Missing bool        `json:"missing,omitempty"`
	Files   []cloneFile `json:"files"`
}

var outputRootDir = func() string { return filepath.Join(exeDir(), "输出") }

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
	stripped := stripFlag(record.Name)
	return cloneIDPattern.MatchString(record.ID) && record.BaseLine != "" && record.Name != "" && len(record.Name) <= 100 &&
		record.Name != "." && record.Name != ".." && stripped != "." && stripped != ".." &&
		!strings.ContainsAny(record.Name, `\/:*?"<>|`) && !strings.HasSuffix(record.Name, "[CN]") && strings.IndexFunc(record.Name, unicode.IsControl) < 0 &&
		record.Email == record.email() && record.Email != record.BaseLine
}

func (record cloneRecord) paths(dir string) []string {
	base := filepath.Join(dir, sanitize(stripFlag(record.Name))+"_"+record.Email)
	return []string{base + ".yaml", base + "_分享链接.txt"}
}

func (record cloneRecord) view(client PClient, dir string) cloneView {
	if client.Email != "" {
		record.TotalGB, record.ExpiryTime = client.TotalGB, client.ExpiryTime
	}
	result := cloneView{cloneRecord: record, Up: client.Up, Down: client.Down, Enable: client.Enable, Missing: client.Email == "", Files: []cloneFile{}}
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

func addClone(panel *Panel, sess *session, record cloneRecord, base PClient, change *cloneRouteChange) (cloneView, bool, error) {
	var empty cloneView
	inbounds, err := panel.Inbounds()
	if err != nil {
		return empty, false, err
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
		return empty, false, errors.New("无法确认原线路关联的入站")
	}
	if _, err := loadRelays(); err != nil {
		return empty, false, err
	}
	comment := record.Name
	if strings.HasSuffix(base.Comment, "[CN]") {
		comment += "[CN]"
	}
	payload := map[string]any{"client": map[string]any{"email": record.Email, "enable": true, "comment": comment, "flow": base.Flow, "limitIp": 0, "totalGB": record.TotalGB, "expiryTime": record.ExpiryTime}, "inboundIds": base.InboundIDs}
	if err := os.MkdirAll(sess.outDir, 0700); err != nil {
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
	configs := renderConfigs([]PClient{client}, inbounds, sess.info.IP, sess.outDir)
	if len(configs) != 1 || configs[0].err != nil {
		return empty, true, errors.New("克隆没有可导出的线路")
	}
	paths := record.paths(sess.outDir)
	for index, content := range []string{configs[0].clashYAML, configs[0].uriText} {
		if err := writePrivateFile(paths[index], []byte(content)); err != nil {
			return empty, true, errors.New("无法保存克隆配置文件")
		}
	}
	return record.view(client, sess.outDir), true, nil
}

func (app *App) cloneHandler(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, request *http.Request) {
		var body cloneRequest
		if request.Method != http.MethodPost || decode(request, &body) != nil {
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
		result, err := runClone(panel, sess, action, body, filepath.Join(exeDir(), "克隆.json"))
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, result)
	}
}

func runClone(panel *Panel, sess *session, action string, req cloneRequest, path string) (map[string]any, error) {
	all := map[string][]cloneRecord{}
	data, err := os.ReadFile(path)
	if !errors.Is(err, os.ErrNotExist) && (err != nil || json.Unmarshal(data, &all) != nil || all == nil) {
		return nil, errors.New("无法读取克隆.json，已停止操作")
	}
	landing := sess.info.IP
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
	for index, record := range records {
		if !record.valid() {
			return nil, errors.New("克隆记录无效，已停止操作")
		}
		views = append(views, record.view(clients[record.Email], sess.outDir))
		if record.ID == req.ID {
			selected = index
		}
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
		record := cloneRecord{ID: randHex(10), Name: strings.TrimSpace(req.Name), BaseLine: base.Email}
		record.Email = record.email()
		if !record.valid() || strings.Contains(record.Name, "~") || clients[record.Email].Email != "" {
			return nil, errors.New("克隆名称为空、过长或含非法字符")
		}
		record.TotalGB, _ = fields["totalGB"].(int64)
		record.ExpiryTime, _ = fields["expiryTime"].(int64)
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
		view, attempted, err := addClone(panel, sess, record, base, change)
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
		for _, file := range record.paths(sess.outDir) {
			if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("清理克隆配置失败：%s", filepath.Base(file))
			}
		}
		return result, save(slices.Delete(records, selected, selected+1))
	default:
		return nil, errors.New("未知的克隆操作")
	}
}
