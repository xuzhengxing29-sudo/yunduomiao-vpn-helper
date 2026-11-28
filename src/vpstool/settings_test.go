package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestSettingsDefaultsAndCorruptFile(t *testing.T) {
	store := settingsStore{path: filepath.Join(t.TempDir(), "设置.json")}
	want := Settings{
		BBR: true, Swap: true, AutoReconnect: true, RememberPasswordDefault: false,
		DisconnectNotice: true, DebugLog: false, AIAssistant: true, AutoDoctorAfterDeploy: false,
	}
	if got := store.load(); got != want {
		t.Fatalf("missing file = %+v, want %+v", got, want)
	}
	for _, contents := range []string{`{"bbr":false,`, `{"bbr":false,"swap":"wrong type"}`, `null`, `[]`} {
		if err := os.WriteFile(store.path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		if got := store.load(); got != want {
			t.Errorf("corrupt %s = %+v, want %+v", contents, got, want)
		}
	}
	if err := os.WriteFile(store.path, []byte(`{"bbr":false}`), 0600); err != nil {
		t.Fatal(err)
	}
	want.BBR = false
	if got := store.load(); got != want {
		t.Errorf("partial stored settings = %+v, want %+v", got, want)
	}
}

func TestSettingsConcurrentPartialUpdates(t *testing.T) {
	useTestSettings(t)
	store := &appSettings
	path := store.path
	patches := []string{`{"bbr":false}`, `{"swap":false}`, `{"debugLog":true}`, `{"rememberPasswordDefault":true}`}
	var wg sync.WaitGroup
	for _, patch := range patches {
		wg.Add(1)
		go func(patch string) {
			defer wg.Done()
			if _, err := store.update([]byte(patch)); err != nil {
				t.Errorf("update failed: %v", err)
			}
			store.load()
		}(patch)
	}
	wg.Wait()

	want := defaultSettings()
	want.BBR, want.Swap, want.DebugLog, want.RememberPasswordDefault = false, false, true, true
	reopened := settingsStore{path: path}
	if got := reopened.load(); got != want {
		t.Fatalf("reloaded = %+v, want %+v", got, want)
	}
	if _, err := store.update([]byte(`{"bbr":true,"debugLog":3}`)); err == nil {
		t.Fatal("invalid patch succeeded")
	}
	if got := reopened.load(); got != want {
		t.Errorf("invalid patch changed storage: %+v", got)
	}
}

func useTestSettings(t *testing.T) {
	t.Helper()
	previousPath := appSettings.path
	previousReconnect := autoReconnect.Load()
	previousDebugLog := debugLogEnabled.Load()
	appSettings.path = filepath.Join(t.TempDir(), "设置.json")
	t.Cleanup(func() {
		appSettings.path = previousPath
		autoReconnect.Store(previousReconnect)
		debugLogEnabled.Store(previousDebugLog)
	})
}

func TestSettingsAPIWithoutServerSession(t *testing.T) {
	useTestSettings(t)
	if err := os.WriteFile(appSettings.path, []byte(`{"autoReconnect":false}`), 0600); err != nil {
		t.Fatal(err)
	}
	autoReconnect.Store(true)
	app := &App{}
	mux := http.NewServeMux()
	app.registerSettingsRoutes(func(path string, handler http.HandlerFunc) { mux.Handle(path, handler) })
	want := defaultSettings()
	want.AutoReconnect = false
	for _, request := range []struct {
		method    string
		body      string
		reconnect bool
	}{
		{http.MethodGet, "", false},
		{http.MethodPost, `{"bbr":false,"autoDoctorAfterDeploy":true,"autoReconnect":true}`, true},
		{http.MethodGet, "", true},
		{http.MethodPost, `{"autoReconnect":false}`, false},
		{http.MethodGet, "", false},
	} {
		if request.method == http.MethodPost {
			want.BBR, want.AutoDoctorAfterDeploy = false, true
		}
		want.AutoReconnect = request.reconnect
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(request.method, "/api/settings", strings.NewReader(request.body)))
		var response struct {
			OK       bool     `json:"ok"`
			Settings Settings `json:"settings"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || !response.OK || response.Settings != want {
			t.Fatalf("%s settings: %s, decode error: %v", request.method, w.Body, err)
		}
		if got := autoReconnect.Load(); got != request.reconnect {
			t.Errorf("%s settings: autoReconnect is %t, want %t", request.method, got, request.reconnect)
		}
		for _, key := range []string{"bbr", "swap", "autoReconnect", "rememberPasswordDefault", "disconnectNotice", "debugLog", "aiAssistant", "autoDoctorAfterDeploy"} {
			if !strings.Contains(w.Body.String(), `"`+key+`":`) {
				t.Errorf("response missing %q: %s", key, w.Body)
			}
		}
	}
}
