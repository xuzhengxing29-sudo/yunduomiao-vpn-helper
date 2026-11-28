package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
)

type Settings struct {
	BBR                     bool `json:"bbr"`
	Swap                    bool `json:"swap"`
	AutoReconnect           bool `json:"autoReconnect"`
	RememberPasswordDefault bool `json:"rememberPasswordDefault"`
	DisconnectNotice        bool `json:"disconnectNotice"`
	DebugLog                bool `json:"debugLog"`
	AIAssistant             bool `json:"aiAssistant"`
	AutoDoctorAfterDeploy   bool `json:"autoDoctorAfterDeploy"`
}

func defaultSettings() Settings {
	return Settings{
		BBR:              true,
		Swap:             true,
		AutoReconnect:    true,
		DisconnectNotice: true,
		AIAssistant:      true,
	}
}

type settingsStore struct {
	mu   sync.Mutex
	path string
}

var appSettings = settingsStore{path: filepath.Join(exeDir(), "设置.json")}

func applySettings(s Settings) {
	// TODO: 合并 T1 后，将 s.AutoReconnect 同步到 remote.go 的 autoReconnect。
}

func mergeSettings(s *Settings, data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' {
		return errors.New("设置必须是 JSON 对象")
	}
	return json.Unmarshal(data, s)
}

func (store *settingsStore) readLocked() Settings {
	s := defaultSettings()
	data, err := os.ReadFile(store.path)
	if err != nil || mergeSettings(&s, data) != nil {
		return defaultSettings()
	}
	return s
}

func (store *settingsStore) load() Settings {
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.readLocked()
}

func (store *settingsStore) update(patch []byte) (Settings, error) {
	store.mu.Lock()
	defer store.mu.Unlock()

	s := store.readLocked()
	if err := mergeSettings(&s, patch); err != nil {
		return Settings{}, fmt.Errorf("设置格式无效：%w", err)
	}
	if err := store.writeLocked(s); err != nil {
		return Settings{}, fmt.Errorf("保存设置失败：%w", err)
	}
	applySettings(s)
	return s, nil
}

func (store *settingsStore) writeLocked(s Settings) error {
	f, err := os.CreateTemp(filepath.Dir(store.path), ".设置-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	encoder := json.NewEncoder(f)
	encoder.SetIndent("", "  ")
	err = encoder.Encode(s)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), store.path)
}

func (a *App) settingsSession(w http.ResponseWriter) *session {
	sess, err := a.session()
	if err != nil {
		fail(w, errors.New("请先登录服务器"))
		return nil
	}
	return sess
}

func (a *App) registerSettingsRoutes(reg func(string, http.HandlerFunc)) {
	applySettings(appSettings.load())
	reg("/api/settings", a.apiSettings)
	reg("/api/tune/status", a.apiTuneStatus)
	reg("/api/tune/bbr", a.apiTuneSwitch(setBBR))
	reg("/api/tune/swap", a.apiTuneSwitch(setSwap))
}

func (a *App) apiSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a.settingsSession(w) == nil {
		return
	}
	var s Settings
	if r.Method == http.MethodGet {
		s = appSettings.load()
	} else {
		patch, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if err != nil {
			fail(w, err)
			return
		}
		s, err = appSettings.update(patch)
		if err != nil {
			fail(w, err)
			return
		}
	}
	writeJSON(w, map[string]any{"ok": true, "settings": s})
}
