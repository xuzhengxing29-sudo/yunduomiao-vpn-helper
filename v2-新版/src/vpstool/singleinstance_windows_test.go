//go:build windows

package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestInstanceMutexName(t *testing.T) {
	a := instanceMutexName(`C:\Tools\VPS`)
	b := instanceMutexName(`c:\tools\vps`)
	c := instanceMutexName(`D:\Other`)
	if a != b {
		t.Fatal("name should ignore case of the directory")
	}
	if a == c {
		t.Fatal("different directories must use different names")
	}
	if !strings.HasPrefix(a, `Local\`) || strings.ContainsAny(a[len(`Local\`):], `\/`) {
		t.Fatalf("bad mutex name %q", a)
	}
}

func TestAcquireInstanceLock(t *testing.T) {
	name := fmt.Sprintf(`Local\vpstool-test-%d`, time.Now().UnixNano())
	h, already, err := acquireInstanceLock(name)
	if err != nil || already || h == 0 {
		t.Fatalf("first: h=%v already=%v err=%v", h, already, err)
	}
	_, already2, err := acquireInstanceLock(name)
	if err != nil || !already2 {
		t.Fatalf("second should see existing instance: already=%v err=%v", already2, err)
	}
	_ = windows.CloseHandle(h)
	h3, already3, err := acquireInstanceLock(name)
	if err != nil || already3 {
		t.Fatalf("after release: already=%v err=%v", already3, err)
	}
	_ = windows.CloseHandle(h3)
}
