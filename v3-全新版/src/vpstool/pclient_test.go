package main

import (
	"encoding/json"
	"testing"
)

func TestPClientOldAndNewFormats(t *testing.T) {
	// 旧版 3x-ui：id 就是 UUID 字符串
	oldJSON := `[{"id":"11111111-2222-3333-4444-555555555555","email":"a","password":"hy2pass","inboundIds":[1,2]}]`
	// 新版 3x-ui：id 是数字，UUID 单独在 uuid 字段，Hysteria2 密码在 auth 字段
	newJSON := `[{"id":7,"uuid":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","auth":"hy2auth","email":"b","inboundIds":[3]}]`

	var oldList, newList []PClient
	if err := json.Unmarshal([]byte(oldJSON), &oldList); err != nil {
		t.Fatalf("旧格式解析失败：%v", err)
	}
	if err := json.Unmarshal([]byte(newJSON), &newList); err != nil {
		t.Fatalf("新格式解析失败：%v", err)
	}
	if got := oldList[0].VlessUUID(); got != "11111111-2222-3333-4444-555555555555" {
		t.Errorf("旧格式 UUID = %q", got)
	}
	if got := oldList[0].Hy2Password(); got != "hy2pass" {
		t.Errorf("旧格式 Hysteria2 密码 = %q", got)
	}
	if string(newList[0].ID) != "7" {
		t.Errorf("新格式 id = %q", newList[0].ID)
	}
	if got := newList[0].VlessUUID(); got != "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" {
		t.Errorf("新格式 UUID = %q（不能把数字 id 当 UUID）", got)
	}
	if got := newList[0].Hy2Password(); got != "hy2auth" {
		t.Errorf("新格式 Hysteria2 密码 = %q", got)
	}
}
