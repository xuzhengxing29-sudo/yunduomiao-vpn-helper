package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

var (
	crashLogMu   sync.Mutex
	crashLogPath = func() string { return filepath.Join(exeDir(), "输出", "崩溃日志.txt") }
)

// crashLogDisplay 是给用户看的崩溃日志位置。
const crashLogDisplay = "输出/崩溃日志.txt"

// writeCrashLog 把 panic 的原因和堆栈追加到 输出/崩溃日志.txt，返回给用户看的文件位置。
// 写入前隐藏所有已知的密码和令牌（堆栈本身只有函数名和地址，不含字符串内容）。
func writeCrashLog(path string, rec any, stack []byte) string {
	crashLogMu.Lock()
	defer crashLogMu.Unlock()
	file := crashLogPath()
	if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
		return crashLogDisplay
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return crashLogDisplay
	}
	defer f.Close()
	text := fmt.Sprintf("===== %s 版本 %s 接口 %s =====\n原因：%v\n%s\n",
		time.Now().Format("2006-01-02 15:04:05"), version, path, rec, stack)
	_, _ = f.WriteString(redactText(text, allKnownSecrets()))
	return crashLogDisplay
}
