//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// 窗口标题（web/index.html 的 <title>），用来找到已经打开的窗口。
const appWindowTitle = "云朵喵 · VPN 搭建助手"

var (
	procFindWindowW         = user32.NewProc("FindWindowW")
	procSetForegroundWindow = user32.NewProc("SetForegroundWindow")
	procShowWindow          = user32.NewProc("ShowWindow")
	procIsIconic            = user32.NewProc("IsIconic")

	// 程序运行期间一直持有，进程退出时系统自动释放。
	instanceMutex windows.Handle
)

// instanceMutexName 按 exe 所在目录生成互斥量名字：同一个文件夹里的程序只允许开一个，
// 不同文件夹（不同的数据目录）互不影响。
func instanceMutexName(dir string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(dir)))
	return `Local\yunduomiao-vpstool-` + hex.EncodeToString(sum[:8])
}

// acquireInstanceLock 创建命名互斥量。already=true 表示已经有实例持有它。
func acquireInstanceLock(name string) (h windows.Handle, already bool, err error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, false, err
	}
	h, err = windows.CreateMutex(nil, false, p)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		if h != 0 {
			_ = windows.CloseHandle(h)
		}
		return 0, true, nil
	}
	if err != nil {
		return 0, false, err
	}
	return h, false, nil
}

// ensureSingleInstance 检查是否已经有实例在运行。返回 false 时调用方应直接退出。
// 多开会让每个实例都去重新生成面板 API 令牌，互相把对方的令牌作废。
func ensureSingleInstance() bool {
	h, already, err := acquireInstanceLock(instanceMutexName(exeDir()))
	if err != nil {
		// 创建互斥量失败（极少见）就不拦，照常启动。
		return true
	}
	if !already {
		instanceMutex = h
		return true
	}
	if bringExistingWindowToFront() {
		return false
	}
	// 窗口已经关了但程序还在后台（关窗后会保留一段时间以免丢失登录）：
	// 直接用已有实例的地址重新打开窗口，登录状态还在。
	if b, err := os.ReadFile(instanceURLPath()); err == nil {
		if url := strings.TrimSpace(string(b)); url != "" && openAppWindow(url) == nil {
			return false
		}
	}
	fatalBox("程序已经在运行", "程序已经在运行了，请在任务栏里找到已经打开的窗口。\n（调试模式下请看 界面地址.txt）")
	return false
}

// instanceURLPath 是当前实例界面地址的保存位置（在当前 Windows 用户的 AppData 里，别人读不到）。
func instanceURLPath() string {
	name := strings.TrimPrefix(instanceMutexName(exeDir()), `Local\`)
	return filepath.Join(os.Getenv("LocalAppData"), "yunduomiao", name+".url")
}

// saveInstanceURL 记下本实例的界面地址，第二次双击时用它重新打开窗口。
func saveInstanceURL(url string) {
	p := instanceURLPath()
	if err := os.MkdirAll(filepath.Dir(p), 0700); err == nil {
		_ = os.WriteFile(p, []byte(url), 0600)
	}
}

// bringExistingWindowToFront 把已经打开的窗口带到前台，找到返回 true。
func bringExistingWindowToFront() bool {
	title, err := windows.UTF16PtrFromString(appWindowTitle)
	if err != nil {
		return false
	}
	hwnd, _, _ := procFindWindowW.Call(0, uintptr(unsafe.Pointer(title)))
	if hwnd == 0 {
		return false
	}
	const swRestore = 9
	if iconic, _, _ := procIsIconic.Call(hwnd); iconic != 0 {
		_, _, _ = procShowWindow.Call(hwnd, swRestore)
	}
	_, _, _ = procSetForegroundWindow.Call(hwnd)
	return true
}
