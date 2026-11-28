package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDebugLogRecordsOnlySafeRequestMetadata(t *testing.T) {
	useTestSettings(t)
	previousPath := debugLogPath
	debugLogPath = filepath.Join(t.TempDir(), "输出", "调试日志.txt")
	t.Cleanup(func() { debugLogPath = previousPath })

	const token = "test-token-secret"
	const password = "test-password-secret"
	const privateKey = "test-private-key-secret"
	const query = "test-query-secret"
	const failurePath = "/api/license/test"
	app := &App{token: token}
	routes := app.routes()
	failing := app.guard(failurePath, func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Password string `json:"password"`
			KeyPEM   string `json:"keyPEM"`
		}
		if err := decode(r, &body); err != nil {
			t.Fatal(err)
		}
		fail(w, errors.New(body.Password+" "+body.KeyPEM))
	})

	send := func(handler http.Handler, path, auth, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("X-Token", auth)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	setDebug := func(patch string) {
		t.Helper()
		w := send(http.HandlerFunc(app.apiSettings), "/api/settings", token, patch)
		if !strings.Contains(w.Body.String(), `"ok":true`) {
			t.Fatalf("setting debugLog: %s", w.Body)
		}
	}

	send(routes, "/api/ping", token, "")
	if _, err := os.Stat(debugLogPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("disabled logging created a file: %v", err)
	}
	setDebug(`{"debugLog":true}`)
	send(routes, "/api/ping?secret="+query, token, "")
	w := send(failing, failurePath, token, `{"password":"`+password+`","keyPEM":"`+privateKey+`"}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), password) || !strings.Contains(w.Body.String(), privateKey) {
		t.Fatalf("test response did not contain both credentials: %s", w.Body)
	}
	if w := send(routes, "/api/ping", "wrong-token", ""); w.Code != http.StatusForbidden {
		t.Fatalf("guard returned %d for forbidden request", w.Code)
	}
	data, err := os.ReadFile(debugLogPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{password, privateKey, token, query, "wrong-token"} {
		if strings.Contains(string(data), secret) {
			t.Error("debug log contains request or response secrets")
		}
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	want := []struct{ path, outcome string }{
		{"/api/ping", "ok"},
		{failurePath, "err"},
		{"/api/ping", "err"},
	}
	if len(lines) != len(want) {
		t.Fatalf("got %d log entries, want %d", len(lines), len(want))
	}
	for i, line := range lines {
		fields := strings.Fields(line)
		if len(fields) != 4 || fields[1] != want[i].path || fields[3] != want[i].outcome {
			t.Errorf("unexpected log entry %d: %q", i, line)
			continue
		}
		if _, err := time.ParseDuration(fields[2]); err != nil {
			t.Errorf("invalid elapsed time in entry %d: %v", i, err)
		}
	}
	setDebug(`{"debugLog":false}`)
	send(routes, "/api/ping", token, "")
	unchanged, err := os.ReadFile(debugLogPath)
	if err != nil || string(unchanged) != string(data) {
		t.Fatalf("logging continued after disabling: %v", err)
	}
}
