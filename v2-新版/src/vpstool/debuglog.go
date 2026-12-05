package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

var (
	debugLogEnabled atomic.Bool
	debugLogMu      sync.Mutex
	debugLogPath    = filepath.Join(exeDir(), "输出", "调试日志.txt")
)

func withDebugLog(path string, fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !debugLogEnabled.Load() {
			fn(w, r)
			return
		}
		start := time.Now()
		response := &debugResponse{ResponseWriter: w}
		defer func() {
			result := "err"
			if response.ok && response.status < http.StatusBadRequest {
				result = "ok"
			}
			appendDebugLog(path, time.Since(start), result)
		}()
		fn(response, r)
	}
}

type debugResponse struct {
	http.ResponseWriter
	status int
	ok     bool
}

func (w *debugResponse) WriteHeader(status int) {
	if w.status == 0 && status >= http.StatusOK {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *debugResponse) Write(data []byte) (int, error) {
	n, err := w.ResponseWriter.Write(data)
	if w.status == 0 {
		w.status = http.StatusOK
	}
	// writeJSON sends one JSON object. Only extract its success flag.
	var response struct {
		OK bool `json:"ok"`
	}
	w.ok = err == nil && json.Unmarshal(data, &response) == nil && response.OK
	return n, err
}

func appendDebugLog(path string, elapsed time.Duration, result string) {
	debugLogMu.Lock()
	defer debugLogMu.Unlock()
	if !debugLogEnabled.Load() {
		return
	}
	if err := os.MkdirAll(filepath.Dir(debugLogPath), 0755); err != nil {
		return
	}
	f, err := os.OpenFile(debugLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	// The path comes from route registration, never from the request URL.
	_, _ = fmt.Fprintf(f, "%s %s %s %s\n", time.Now().Format(time.RFC3339), path, elapsed, result)
}
