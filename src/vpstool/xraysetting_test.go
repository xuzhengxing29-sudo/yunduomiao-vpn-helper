package main

import (
	"encoding/json"
	"testing"
)

func TestParseXraySettingOldAndNew(t *testing.T) {
	// 和 3x-ui 3.12 实际返回的一样
	cfg := `{"outbounds":[{"protocol":"freedom","settings":{},"tag":"direct"},{"protocol":"blackhole","settings":{},"tag":"blocked"}],"routing":{"rules":[{"inboundTag":["api"],"outboundTag":"api","type":"field"},{"ip":["geoip:private"],"outboundTag":"blocked","type":"field"},{"outboundTag":"blocked","protocol":["bittorrent"],"type":"field"}]}}`
	// 旧版：obj 是对象，xraySetting 是字符串
	oldObj, _ := json.Marshal(map[string]any{"xraySetting": cfg, "outboundTestUrl": "https://t/204"})
	// 新版 3.x：obj 本身是字符串，里面的 xraySetting 是对象
	inner := `{"outboundTestUrl":"https://t/204","xraySetting":` + cfg + `}`
	newObj, _ := json.Marshal(inner)

	for name, raw := range map[string][]byte{"old": oldObj, "new": newObj} {
		xray, testURL, err := parseXraySetting(raw)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if testURL != "https://t/204" {
			t.Errorf("%s: testURL = %q", name, testURL)
		}
		if _, broken := routingBroken(xray); broken {
			t.Errorf("%s: 正常的路由被误判为不完整", name)
		}
	}

	if _, _, err := parseXraySetting(json.RawMessage(`{"xraySetting":""}`)); err == nil {
		t.Error("空配置应该报错，不能拿空配置去覆盖服务器")
	}
}
