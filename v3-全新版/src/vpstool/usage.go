package main

// usageClone 是 /api/relay/usage 里一份配置（克隆客户端）的流量。
type usageClone struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Up             int64  `json:"up"`
	Down           int64  `json:"down"`
	TotalGB        int64  `json:"totalGB"`
	ExpiryTime     int64  `json:"expiryTime"`
	Enable         bool   `json:"enable"`
	Missing        bool   `json:"missing"`
	Shared         bool   `json:"shared"`
	FallbackDirect bool   `json:"fallbackDirect"`
}

// usageMachine 是一台机子（某台中转、直连落地机，或旧克隆的「全部线路」）下的配置和合计。
// sumUp/sumDown 只统计只走这一台机子的配置；同时走多台机子的配置（shared）在每台下都列出，
// 流量只计入 sharedUp/sharedDown，避免重复计算。
type usageMachine struct {
	Key        string       `json:"key"`
	Label      string       `json:"label"`
	Flag       string       `json:"flag"`
	Clones     []usageClone `json:"clones"`
	SumUp      int64        `json:"sumUp"`
	SumDown    int64        `json:"sumDown"`
	SharedUp   int64        `json:"sharedUp"`
	SharedDown int64        `json:"sharedDown"`
}

func (machine *usageMachine) add(item usageClone) {
	machine.Clones = append(machine.Clones, item)
	if item.Shared {
		machine.SharedUp += item.Up
		machine.SharedDown += item.Down
	} else {
		machine.SumUp += item.Up
		machine.SumDown += item.Down
	}
}

// buildRelayUsage 按 routes 把克隆归到机子下。机子顺序：当前落地机的中转（按 中转.json 顺序）、直连、
// 已删除的中转、未指定（全部线路）。中转和直连即使没有配置也列出，方便界面显示空状态。
func buildRelayUsage(records []cloneRecord, clients map[string]PClient, relays []Relay, landing string) []usageMachine {
	machines := []*usageMachine{}
	index := map[string]*usageMachine{}
	ensure := func(key, label, flag string) *usageMachine {
		if machine, ok := index[key]; ok {
			return machine
		}
		machine := &usageMachine{Key: key, Label: label, Flag: flag, Clones: []usageClone{}}
		index[key] = machine
		machines = append(machines, machine)
		return machine
	}
	for _, relay := range landingRelays(relays, landing, "") {
		ensure(relay.ID, relayRouteName(relay), relay.Flag)
	}
	ensure(routeDirect, "直连", "")
	var legacy []usageClone
	for _, record := range records {
		client := clients[record.Email]
		item := usageClone{ID: record.ID, Name: record.Name, TotalGB: record.TotalGB, ExpiryTime: record.ExpiryTime,
			Missing: client.Email == "", FallbackDirect: record.FallbackDirect}
		if client.Email != "" {
			item.Up, item.Down, item.Enable = client.Up, client.Down, client.Enable
			item.TotalGB, item.ExpiryTime = client.TotalGB, client.ExpiryTime
		}
		if len(record.Routes) == 0 {
			legacy = append(legacy, item)
			continue
		}
		routes := uniqueRoutes(record.Routes)
		item.Shared = len(routes) > 1
		for _, route := range routes {
			ensure(route, "中转（已删除）", "").add(item)
		}
	}
	if len(legacy) > 0 {
		all := ensure(routeAll, "未指定（全部线路）", "")
		for _, item := range legacy {
			all.add(item)
		}
	}
	result := make([]usageMachine, 0, len(machines))
	for _, machine := range machines {
		result = append(result, *machine)
	}
	return result
}
