package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
)

// Keep the doctor's original repair scripts, sharing their commands with the toggles.
const (
	writeBBRConfig = `printf 'net.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n' >> /etc/sysctl.conf`
	reloadSysctl   = `sysctl -p >/dev/null 2>&1 || true`
	bbrKernelError = `echo "这台 VPS 的内核不支持 BBR（OpenVZ 架构常见）" >&2; exit 1`
	verifyBBR      = `[ "$(sysctl -n net.ipv4.tcp_congestion_control)" = bbr ] || { ` + bbrKernelError + `; }`
	allocateSwap   = `fallocate -l 1G /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count=1024 status=none`
	activateSwap   = `chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile`
	swapFstabEntry = `/swapfile none swap sw 0 0`

	doctorEnableBBRScript = `grep -q 'tcp_congestion_control *= *bbr' /etc/sysctl.conf || ` + writeBBRConfig + `
` + reloadSysctl + `
` + verifyBBR

	doctorEnableSwapScript = `if [ "$(awk '/^SwapTotal/{print $2}' /proc/meminfo)" = 0 ]; then
  ` + allocateSwap + `
  ` + activateSwap + ` || { rm -f /swapfile; echo "这台 VPS 不支持添加虚拟内存" >&2; exit 1; }
  grep -q '^/swapfile' /etc/fstab || echo '` + swapFstabEntry + `' >> /etc/fstab
fi
echo SWAP_OK`
)

const openVZCheck = `is_openvz() {
  { [ -d /proc/vz ] && [ ! -d /proc/bc ]; } || [ "$(systemd-detect-virt -c 2>/dev/null)" = openvz ]
}
`

const bbrAvailableCheck = `bbr_available() {
  sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr
}
`

const ensureTrailingNewline = `ensure_trailing_newline() {
  if [ -s "$1" ] && [ -n "$(tail -c 1 "$1")" ]; then
    printf '\n' >> "$1" || exit 1
  fi
}
`

const removeBBRConfig = `if [ -e /etc/sysctl.conf ]; then
  sed -Ei --follow-symlinks '/^[[:space:]]*net\.core\.default_qdisc[[:space:]]*=[[:space:]]*fq([[:space:]]*[#;].*|[[:space:]]*)$/d; /^[[:space:]]*net\.ipv4\.tcp_congestion_control[[:space:]]*=[[:space:]]*bbr([[:space:]]*[#;].*|[[:space:]]*)$/d' /etc/sysctl.conf || exit 1
fi
`

const enableBBRScript = openVZCheck + bbrAvailableCheck + ensureTrailingNewline + `
if ! bbr_available; then
  if is_openvz; then ` + bbrKernelError + `; fi
  modprobe tcp_bbr 2>/dev/null || true
  bbr_available || { ` + bbrKernelError + `; }
fi
` + removeBBRConfig + `ensure_trailing_newline /etc/sysctl.conf
` + writeBBRConfig + ` || exit 1
` + reloadSysctl + `
` + verifyBBR + `
[ "$(sysctl -n net.core.default_qdisc 2>/dev/null)" = fq ] || { echo "无法将服务器的默认队列设为 fq" >&2; exit 1; }`

const disableBBRScript = `if [ "$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)" != cubic ]; then
  sysctl -w net.ipv4.tcp_congestion_control=cubic >/dev/null || { echo "这台 VPS 无法恢复 cubic 拥塞控制" >&2; exit 1; }
fi
` + removeBBRConfig

const swapActiveCheck = `swapfile_active() {
  awk '$1 == "/swapfile" { found=1 } END { exit !found }' /proc/swaps
}
`

const swapTotalQuery = `awk '/^SwapTotal:/ { print $2; exit }' /proc/meminfo`

const swapFstabPattern = `^[[:space:]]*/swapfile[[:space:]]+[^[:space:]]+[[:space:]]+swap([[:space:]]|$)`

const enableSwapScript = openVZCheck + swapActiveCheck + ensureTrailingNewline + `
if ! swapfile_active; then
  swap_kb=$(` + swapTotalQuery + `)
  if [ "${swap_kb:-0}" -gt 0 ]; then
    echo "已有其他虚拟内存"
    exit 0
  fi
  if is_openvz; then echo "OpenVZ 容器的内核不支持添加 Swap 虚拟内存" >&2; exit 1; fi
  if [ -e /swapfile ] || [ -L /swapfile ]; then
    if [ -L /swapfile ] || [ ! -f /swapfile ] || ! swapon /swapfile; then
      echo "无法启用已有的 /swapfile，请检查文件格式和内核是否支持 Swap" >&2
      exit 1
    fi
  else
    umask 077
    if ! { ` + allocateSwap + `; } || ! { ` + activateSwap + `; }; then
      rm -f /swapfile
      echo "这台 VPS 无法添加 Swap 虚拟内存，请检查磁盘空间和内核支持" >&2
      exit 1
    fi
  fi
fi
if ! grep -qE '` + swapFstabPattern + `' /etc/fstab; then
  ensure_trailing_newline /etc/fstab
  printf '%s\n' '` + swapFstabEntry + `' >> /etc/fstab || exit 1
fi
echo SWAP_OK`

const disableSwapScript = swapActiveCheck + `
if swapfile_active; then
  swapoff /swapfile || { echo "无法关闭 Swap，服务器可用内存可能不足" >&2; exit 1; }
fi
if [ -e /etc/fstab ]; then
  sed -Ei --follow-symlinks '\@` + swapFstabPattern + `@d' /etc/fstab || exit 1
fi
rm -f /swapfile`

const tuneStatusScript = openVZCheck + bbrAvailableCheck + swapActiveCheck + `
cc=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)
printf 'TUNE_CC=%s\n' "$cc"
if [ "$cc" = bbr ] || { ! is_openvz && { bbr_available || modprobe -n tcp_bbr >/dev/null 2>&1; }; }; then
  echo TUNE_BBR_SUPPORTED=yes
else
  echo TUNE_BBR_SUPPORTED=no
fi
swap_kb=$(` + swapTotalQuery + `)
printf 'TUNE_SWAP_KB=%s\n' "${swap_kb:-0}"
if [ "${swap_kb:-0}" -gt 0 ]; then
  if swapfile_active; then
    echo TUNE_SWAP_SOURCE=swapfile
  else
    echo TUNE_SWAP_SOURCE=other
  fi
fi`

type tuneRunner interface {
	RunStdin(stdinData, script string) (string, error)
}

// Serialize tuning across HTTP requests, deployment, and doctor repairs.
var tuneMu sync.Mutex

func runTuneScript(remote tuneRunner, script string) (string, error) {
	tuneMu.Lock()
	defer tuneMu.Unlock()
	return remote.RunStdin("", script)
}

func setBBR(remote tuneRunner, on bool) error {
	script := disableBBRScript
	if on {
		script = enableBBRScript
	}
	_, err := runTuneScript(remote, script)
	return err
}

func setSwap(remote tuneRunner, on bool) error {
	script := disableSwapScript
	if on {
		script = enableSwapScript
	}
	_, err := runTuneScript(remote, script)
	return err
}

type bbrStatus struct {
	On        bool   `json:"on"`
	CC        string `json:"cc"`
	Supported bool   `json:"supported"`
}

type swapStatus struct {
	On     bool   `json:"on"`
	SizeMB int    `json:"sizeMB"`
	Source string `json:"source"`
}

func readTuneStatus(remote tuneRunner) (bbrStatus, swapStatus, error) {
	out, err := runTuneScript(remote, tuneStatusScript)
	if err != nil {
		return bbrStatus{}, swapStatus{}, fmt.Errorf("读取服务器调优状态失败：%w", err)
	}
	env := parseEnvFile(out)
	cc := env["TUNE_CC"]
	swapKB := num(env["TUNE_SWAP_KB"])
	return bbrStatus{On: cc == "bbr", CC: cc, Supported: env["TUNE_BBR_SUPPORTED"] == "yes"},
		swapStatus{On: swapKB > 0, SizeMB: (swapKB + 512) / 1024, Source: env["TUNE_SWAP_SOURCE"]}, nil
}

func (a *App) tuneSession(w http.ResponseWriter) *session {
	sess, err := a.session()
	if err != nil {
		fail(w, errors.New("请先登录服务器"))
		return nil
	}
	return sess
}

func (a *App) apiTuneStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sess := a.tuneSession(w)
	if sess == nil {
		return
	}
	bbr, swap, err := readTuneStatus(sess.remote)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "bbr": bbr, "swap": swap})
}

func (a *App) apiTuneSwitch(set func(tuneRunner, bool) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		sess := a.tuneSession(w)
		if sess == nil {
			return
		}
		var req struct {
			On *bool `json:"on"`
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if err != nil || json.Unmarshal(data, &req) != nil || req.On == nil {
			fail(w, errors.New("请提供布尔值 on"))
			return
		}
		if err := set(sess.remote, *req.On); err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	}
}
