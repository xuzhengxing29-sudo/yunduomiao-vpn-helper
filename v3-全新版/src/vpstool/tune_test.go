package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type tuneRecorder struct {
	scripts []string
	run     func(string) (string, error)
}

func (r *tuneRecorder) RunStdin(_ string, script string) (string, error) {
	r.scripts = append(r.scripts, script)
	return r.run(script)
}

func TestTuneScriptsAndStatus(t *testing.T) {
	r := &tuneRecorder{run: func(script string) (string, error) {
		if script == tuneStatusScript {
			return "TUNE_CC=bbr\nTUNE_BBR_SUPPORTED=yes\nTUNE_SWAP_KB=1048572\nTUNE_SWAP_SOURCE=swapfile\n", nil
		}
		return "", nil
	}}
	for _, step := range []struct {
		set  func(tuneRunner, bool) error
		on   bool
		want []string
	}{
		{setBBR, true, []string{"modprobe tcp_bbr", "net.core.default_qdisc = fq", "net.ipv4.tcp_congestion_control = bbr", "sysctl -p"}},
		{setBBR, false, []string{"sysctl -w net.ipv4.tcp_congestion_control=cubic", "sed -Ei"}},
		{setSwap, true, []string{"fallocate -l 1G /swapfile", "count=1024", "mkswap /swapfile", "swapon /swapfile", "/swapfile none swap sw 0 0"}},
		{setSwap, false, []string{"swapoff /swapfile", "/etc/fstab", "rm -f /swapfile"}},
	} {
		if err := step.set(r, step.on); err != nil {
			t.Fatal(err)
		}
		script := r.scripts[len(r.scripts)-1]
		for _, part := range step.want {
			if !strings.Contains(script, part) {
				t.Errorf("expected %q in script:\n%s", part, script)
			}
		}
	}
	bbr, swap, err := readTuneStatus(r)
	if err != nil || bbr != (bbrStatus{On: true, CC: "bbr", Supported: true}) || swap != (swapStatus{On: true, SizeMB: 1024, Source: "swapfile"}) {
		t.Fatalf("status: BBR %+v, Swap %+v, error %v", bbr, swap, err)
	}
}

func TestDeploymentTuningSettings(t *testing.T) {
	for _, tc := range []struct {
		name       string
		bbr        bool
		swap       bool
		baseResult string
		wantExtras []string
		wantSkip   bool
	}{
		{"both disabled", false, false, "BASE_SKIP", nil, false},
		{"only BBR", true, false, "BASE_OK", []string{enableBBRScript}, false},
		{"only Swap", false, true, "BASE_OK", []string{enableSwapScript}, false},
		{"both enabled", true, true, "BASE_OK", []string{enableBBRScript, enableSwapScript}, false},
		{"BBR already active", true, true, "BASE_SKIP", []string{enableSwapScript}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &tuneRecorder{run: func(script string) (string, error) {
				if strings.Contains(script, "timedatectl set-ntp true") {
					return tc.baseResult, nil
				}
				return "", errors.New("OpenVZ 内核不支持")
			}}
			var log bytes.Buffer
			skipped, err := installBase(r, Settings{BBR: tc.bbr, Swap: tc.swap}, &log)
			if err != nil || skipped != tc.wantSkip || len(r.scripts) != 1+len(tc.wantExtras) {
				t.Fatalf("deployment: %d scripts, skipped=%v, error=%v", len(r.scripts), skipped, err)
			}
			if !strings.Contains(r.scripts[0], "apt-get update -qq") || !strings.Contains(r.scripts[0], "fuser /var/lib/dpkg/lock-frontend") {
				t.Error("base package installation commands missing")
			}
			if !tc.bbr && strings.Contains(r.scripts[0], "tcp_congestion_control") {
				t.Error("base installation accessed BBR with its setting disabled")
			}
			for i, want := range tc.wantExtras {
				if r.scripts[i+1] != want {
					t.Errorf("unexpected optimization script: %s", r.scripts[i+1])
				}
			}
			if strings.Contains(log.String(), "BBR 加速：按设置跳过") == tc.bbr || strings.Contains(log.String(), "Swap 虚拟内存：按设置跳过") == tc.swap {
				t.Errorf("skip messages do not match settings: %s", &log)
			}
			if len(tc.wantExtras) > 0 && !strings.Contains(log.String(), "OpenVZ 内核不支持") {
				t.Errorf("nonfatal optimization error missing from log: %s", &log)
			}
		})
	}
}

func TestSettingsAndTuneRoutesAuthorization(t *testing.T) {
	useTestSettings(t)
	app := &App{token: "test-token"}
	mux := http.NewServeMux()
	app.registerSettingsRoutes(func(path string, handler http.HandlerFunc) { mux.Handle(path, handler) })
	guarded := app.routes()
	for _, request := range []struct{ method, path string }{
		{http.MethodGet, "/api/settings"}, {http.MethodPost, "/api/settings"},
		{http.MethodGet, "/api/tune/status"}, {http.MethodPost, "/api/tune/bbr"}, {http.MethodPost, "/api/tune/swap"},
	} {
		req := httptest.NewRequest(request.method, request.path, nil)
		w := httptest.NewRecorder()
		guarded.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s %s without token: status %d", request.method, request.path, w.Code)
		}
		if request.path == "/api/settings" {
			continue
		}
		w = httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		var response struct {
			OK  bool   `json:"ok"`
			Err string `json:"err"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || response.OK || response.Err != "请先登录服务器" {
			t.Errorf("%s %s without session: %s", request.method, request.path, w.Body)
		}
	}
}

func TestTuneSwitchRequiresBoolean(t *testing.T) {
	app := &App{sess: &session{remote: &Remote{}}}
	var calls int
	handler := app.apiTuneSwitch(func(_ tuneRunner, on bool) error {
		calls++
		if on {
			t.Error("on=true, want false")
		}
		return errors.New("OpenVZ 内核不支持")
	})
	for _, body := range []string{`{}`, `{"on":null}`, `{"on":"false"}`, `{"on":false} {}`} {
		w := httptest.NewRecorder()
		handler(w, httptest.NewRequest(http.MethodPost, "/api/tune/bbr", strings.NewReader(body)))
		if !strings.Contains(w.Body.String(), "请提供布尔值 on") {
			t.Errorf("body %q gave %s", body, w.Body)
		}
	}
	w := httptest.NewRecorder()
	handler(w, httptest.NewRequest(http.MethodPost, "/api/tune/bbr", strings.NewReader(`{"on":false}`)))
	if calls != 1 || !strings.Contains(w.Body.String(), "OpenVZ 内核不支持") {
		t.Errorf("valid toggle invoked %d times, response %s", calls, w.Body)
	}
}

// Execute the recorded scripts against a fake sysctl, swap tools, and temporary files.
const tuneShellStubs = `
PATH=/usr/bin:$PATH
awk 'NR > 1 { total += $3 } END { printf "SwapTotal: %d kB\n", total }' fixture/swaps > fixture/meminfo
systemd-detect-virt() {
  if [ -e fixture/openvz ]; then echo openvz; else echo none; return 1; fi
}
modprobe() { return 1; }
sysctl() {
  case "$*" in
    '-n net.ipv4.tcp_available_congestion_control') cat fixture/algorithms ;;
    '-n net.ipv4.tcp_congestion_control') cat fixture/cc ;;
    '-n net.core.default_qdisc') cat fixture/qdisc ;;
    '-w net.ipv4.tcp_congestion_control=cubic') echo cubic > fixture/cc ;;
    '-p')
      awk -F ' = ' '/^net.ipv4.tcp_congestion_control = /{v=$2} END {print v}' fixture/sysctl.conf > fixture/cc
      awk -F ' = ' '/^net.core.default_qdisc = /{v=$2} END {print v}' fixture/sysctl.conf > fixture/qdisc ;;
    *) return 1 ;;
  esac
}
fallocate() { echo "$*" >> fixture/allocations; : > "$3"; }
dd() { return 1; }
mkswap() { printf 'swap signature\n' > "$1"; }
swapon() {
  [ "$(cat "$1")" = 'swap signature' ] || return 1
  printf '%s file 1048572 0 -2\n' "$1" >> fixture/swaps
}
swapoff() {
  [ ! -e fixture/swapoff-fails ] || return 1
  sed -i '/^fixture\/swapfile /d' fixture/swaps
}
`

func TestTuneScriptsAreIdempotent(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if runtime.GOOS == "windows" {
		git, gitErr := exec.LookPath("git")
		if gitErr == nil {
			gitBash := filepath.Join(filepath.Dir(filepath.Dir(git)), "bin", "bash.exe")
			if _, statErr := os.Stat(gitBash); statErr == nil {
				bash, err = gitBash, nil
			}
		}
	}
	if err != nil {
		t.Skip("Bash is required for the script simulation")
	}
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "fixture"), 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, "fixture", name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(root, "fixture", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	const sysctl = "vm.swappiness = 15\nnet.core.default_qdisc = pfifo_fast"
	const fstab = "/dev/vdb none swap sw 0 0"
	const swapHeader = "Filename Type Size Used Priority\n"
	const otherSwap = "/dev/vdb partition 524288 0 -1\n"
	write("sysctl.conf", sysctl)
	write("fstab", fstab)
	write("swaps", swapHeader+otherSwap)
	write("cc", "cubic\n")
	write("algorithms", "reno cubic bbr\n")
	paths := strings.NewReplacer("/etc/sysctl.conf", "fixture/sysctl.conf", "/etc/fstab", "fixture/fstab", "/swapfile", "fixture/swapfile", "/proc/swaps", "fixture/swaps", "/proc/meminfo", "fixture/meminfo", "/proc/vz", "fixture/vz", "/proc/bc", "fixture/bc")
	var lastOutput string
	r := &tuneRecorder{run: func(script string) (string, error) {
		cmd := exec.Command(bash, "--noprofile", "--norc", "-s")
		cmd.Dir = root
		cmd.Stdin = strings.NewReader(tuneShellStubs + paths.Replace(script) + "\n")
		out, err := cmd.CombinedOutput()
		lastOutput = string(out)
		if err != nil {
			return string(out), errors.New(strings.TrimSpace(string(out)) + ": " + err.Error())
		}
		return string(out), nil
	}}
	toggle := func(set func(tuneRunner, bool) error, on bool) {
		t.Helper()
		if err := set(r, on); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("skips existing other swap", func(t *testing.T) {
		if err := setSwap(r, true); err != nil || strings.TrimSpace(lastOutput) != "已有其他虚拟内存" {
			t.Fatalf("enable with existing swap: %q, error=%v", lastOutput, err)
		}
		for _, name := range []string{"swapfile", "allocations"} {
			if _, err := os.Stat(filepath.Join(root, "fixture", name)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("unexpected %s after skip: %v", name, err)
			}
		}
		if read("fstab") != fstab || read("swaps") != swapHeader+otherSwap {
			t.Error("skip changed the existing swap configuration")
		}
		_, swap, err := readTuneStatus(r)
		if err != nil || swap != (swapStatus{On: true, SizeMB: 512, Source: "other"}) {
			t.Fatalf("status with existing swap: %+v, error=%v", swap, err)
		}
	})
	write("swaps", swapHeader)
	for i := 0; i < 2; i++ {
		toggle(setBBR, true)
		toggle(setSwap, true)
	}
	if got := read("sysctl.conf"); got != sysctl+"\nnet.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n" {
		t.Errorf("duplicate or incorrect sysctl settings: %q", got)
	}
	if got := read("fstab"); got != fstab+"\nfixture/swapfile none swap sw 0 0\n" {
		t.Errorf("duplicate or incorrect Swap entries: %q", got)
	}
	if got := read("allocations"); got != "-l 1G fixture/swapfile\n" {
		t.Errorf("Swap allocation should run once at 1 GB, got %q", got)
	}
	bbr, swap, err := readTuneStatus(r)
	if err != nil || !bbr.On || !bbr.Supported || bbr.CC != "bbr" || swap != (swapStatus{On: true, SizeMB: 1024, Source: "swapfile"}) {
		t.Fatalf("enabled status: BBR=%+v Swap=%+v error=%v", bbr, swap, err)
	}
	write("swaps", read("swaps")+otherSwap)
	_, swap, err = readTuneStatus(r)
	if err != nil || swap != (swapStatus{On: true, SizeMB: 1536, Source: "swapfile"}) {
		t.Fatalf("status with both swap sources: %+v, error=%v", swap, err)
	}
	write("swapoff-fails", "1")
	if err := setSwap(r, false); err == nil || !strings.Contains(err.Error(), "无法关闭 Swap") {
		t.Fatalf("swapoff error: %v", err)
	}
	if !strings.Contains(read("fstab"), "fixture/swapfile") || read("swapfile") != "swap signature\n" {
		t.Fatal("failed swapoff must preserve the file and fstab entry")
	}
	if err := os.Remove(filepath.Join(root, "fixture", "swapoff-fails")); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		toggle(setBBR, false)
		toggle(setSwap, false)
	}
	if read("sysctl.conf") != sysctl+"\n" || read("fstab") != fstab+"\n" || read("swaps") != swapHeader+otherSwap {
		t.Fatal("disabling tuning changed unrelated configuration")
	}
	if _, err := os.Stat(filepath.Join(root, "fixture", "swapfile")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("swapfile remains after disabling: %v", err)
	}
	write("openvz", "1")
	write("algorithms", "reno cubic\n")
	write("swaps", swapHeader)
	for _, set := range []func(tuneRunner, bool) error{setBBR, setSwap} {
		if err := set(r, true); err == nil || !strings.Contains(err.Error(), "内核不支持") || !strings.Contains(err.Error(), "OpenVZ") {
			t.Errorf("opening on OpenVZ: %v", err)
		}
	}
	bbr, swap, err = readTuneStatus(r)
	if err != nil || bbr.On || bbr.Supported || bbr.CC != "cubic" || swap != (swapStatus{}) {
		t.Fatalf("unsupported status: BBR=%+v Swap=%+v error=%v", bbr, swap, err)
	}
	if read("sysctl.conf") != sysctl+"\n" || read("fstab") != fstab+"\n" {
		t.Fatal("unsupported requests changed configuration")
	}
}
