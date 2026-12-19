// Package guard 勒索诱饵防护引擎（docs/05 §2）。
// 双触发：① 诱饵篡改（高置信，60s 健康检查） ② 加密速率行为（10s 快照对比）。
// 本地响应链：归因 → kill → 隔离（放行管控通道）→ 取证 → 事件上报。
// Agent 离线时全链路本地执行，事件入离线队列补传。
package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/alinksec/alinksec-agent/internal/config"
	"github.com/alinksec/alinksec-agent/internal/filetrace"
	"github.com/alinksec/alinksec-agent/internal/filewatch"
	"github.com/alinksec/alinksec-agent/internal/isolation"
	"github.com/alinksec/alinksec-agent/internal/linuxtrace"
	"github.com/alinksec/alinksec-agent/internal/proctrace"
	"github.com/alinksec/alinksec-agent/internal/proto"
)

const (
	healthInterval = 60 * time.Second // 诱饵健康检查周期
	ruleDecoyID    = "PR-0010"        // docs/03 内置规则：诱饵防护
	ruleDecoyName  = "勒索诱饵防护"
	ruleRateID     = "PR-0011" // 内置规则：加密行为分析
	ruleRateName   = "加密行为分析"
)

// ReportFunc 安全事件上报回调（comm 注入，负责在线直发/离线入队）
type ReportFunc func(ev *proto.RptSecurityEvent)

// Guard 引擎实例
type Guard struct {
	cfg     *config.DecoyConfig // 受 mu 保护；策略热更新（PolicySync）原指针替换
	workDir string
	log     *slog.Logger
	report  ReportFunc

	mu                sync.Mutex
	isolated          bool // 当前隔离状态（marker 持久化）
	processRules      []config.ProcessRule
	compiledProcRules []compiledProcessRule
	processSeen       map[int32]int64 // pid -> create time; prevents PID reuse from being missed
	watchDirs         []string
	deployedDecoys    int
	serverAddrVal     string         // gRPC 连接地址（comm 注入，隔离放行解析用）
	virusCheck        VirusCheckFunc // 实时防护检查回调（comm 注入，virusmon.go）
	virusTrees        []string
	virusEnabled      func() bool
	files             *fileMonitor
	login             *loginMonitor
	fileTrace         *filetrace.Monitor
	linuxTrace        *linuxtrace.Monitor
	procTrace         *proctrace.Monitor
	procMu            sync.Mutex
	procStats         ProcessMonitorStats
	healthSince       time.Time
	rateSince      time.Time
	traceStatus    string
	watcher        *filewatch.Monitor
	eventPending   []string // Run goroutine only; unprocessed work survives read budgets
	virusRecovery  *filewatch.Sweep
	virusRescan    bool
	virusRunning   bool
	virusScope     []string
	watchMu        sync.Mutex // recovery status is also read by heartbeat
	watchRecovery  bool
	watchIssue     string
	watchLastSweep int64

	rateMu      sync.Mutex
	ratePrev    map[string]treeSnapshot // 各监测树上一快照
	rateHistory []rateWindowSlot        // 慢速跨窗历史
	rateStats   RansomBehaviorStats     // 纯数值诊断统计

	isolateFn           func(reason string) error
	attribFn            func(ruleID string, files []string, since time.Time, detail map[string]any) (*suspectProc, func() error)
	procIdentityCheck   processIdentityCheckFn
	procCaptureMaxBytes int64
}

// New 构建引擎并完成初始投放
func New(cfg *config.DecoyConfig, processRules []config.ProcessRule, workDir string, log *slog.Logger, report ReportFunc) *Guard {
	g := &Guard{
		cfg:               cfg,
		workDir:           workDir,
		log:               log,
		report:            report,
		processRules:      append([]config.ProcessRule(nil), processRules...),
		compiledProcRules: compileProcessRules(processRules),
		processSeen:       map[int32]int64{},
		ratePrev:          map[string]treeSnapshot{},
	}
	g.files = newFileMonitor(workDir, log)
	g.login = newLoginMonitor(workDir, log, g.applyLoginBlock)
	g.login.reset = ClearLoginFirewall
	g.fileTrace = filetrace.New(workDir)
	g.linuxTrace = linuxtrace.New(workDir)
	g.procTrace = proctrace.New(workDir)
	g.watcher = filewatch.New()
	g.recoverIsolationMarker()
	if cfg == nil || cfg.DecoyEnabled() {
		g.deployedDecoys = len(newDecoyManager(cfg, workDir).knownDecoys())
	}
	return g
}

func (g *Guard) UpdateProtection(files []config.FileRule, logins []config.LoginRule) {
	g.files.update(files)
	g.login.update(logins)
}

// ObserveLoginSourceStatus records live log source readiness from logcollect
// so Linux login protection does not report ready when all log sources fail.
func (g *Guard) ObserveLoginSourceStatus(source, path, status string) {
	if source != "secure" && source != "auth.log" {
		return
	}
	g.login.observeSourceStatus(path, status)
}

func (g *Guard) ObserveLoginLogs(source string, lines []*proto.LogLine) {
	for _, event := range g.login.observe(source, lines) {
		if g.report != nil {
			g.report(event)
		}
	}
}

func (g *Guard) applyLoginBlock(block loginBlock, enabled bool) error {
	if enabled {
		ip, err := netip.ParseAddr(block.IP)
		if err != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			return fmt.Errorf("拒绝封禁特殊或无效来源 IP")
		}
		g.mu.Lock()
		address := g.serverAddrVal
		g.mu.Unlock()
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("无法核验管理服务器地址，拒绝封禁")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		management, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return fmt.Errorf("无法解析管理服务器地址，拒绝封禁")
		}
		for _, peer := range management {
			if peer.Unmap() == ip.Unmap() {
				return fmt.Errorf("拒绝封禁管理服务器 IP")
			}
		}
	}
	return loginBlockPlatform(block, enabled)
}

// cur 当前配置快照（值拷贝；多 goroutine 读安全）
func (g *Guard) cur() config.DecoyConfig {
	g.mu.Lock()
	defer g.mu.Unlock()
	return *g.cfg
}

// UpdatePolicy 平台策略热更新（PolicySync）：替换配置 → 新目录补投 → 速率基线重置
func (g *Guard) UpdatePolicy(cfg *config.DecoyConfig, processRules []config.ProcessRule) {
	if cfg == nil {
		return
	}
	cfg.Normalize()
	g.mu.Lock()
	g.cfg = cfg
	g.processRules = append([]config.ProcessRule(nil), processRules...)
	g.compiledProcRules = compileProcessRules(processRules)
	// Rules apply to future execs. Re-baselining prevents retroactive actions
	// against already-running business processes after a policy edit.
	g.processSeen = map[int32]int64{}
	g.mu.Unlock()

	g.rateMu.Lock()
	g.ratePrev = map[string]treeSnapshot{}
	g.rateHistory = nil
	g.rateMu.Unlock()

	if cfg.DecoyEnabled() {
		dirs := g.deployDirs()
		dm := newDecoyManager(cfg, g.workDir)
		created := dm.ensureDeployed(dirs)
		count := len(dm.knownDecoys())
		g.mu.Lock()
		g.watchDirs = dirs
		g.deployedDecoys = count
		g.mu.Unlock()
		g.log.Info("策略热更新生效：诱饵防护已启用", "dirs", len(dirs), "补投", created,
			"response", cfg.DecoyResponse())
	} else {
		g.mu.Lock()
		g.watchDirs = nil
		g.deployedDecoys = 0
		g.mu.Unlock()
		g.log.Info("策略热更新生效：诱饵防护已关闭")
	}
	g.log.Info("策略热更新生效：加密行为监测", "enabled", cfg.BehaviorEnabled(),
		"response", cfg.BehaviorResponse(), "window_sec", cfg.RateWindowSec)
	g.seedProcessBaseline()
	g.configureAttribution()
}

// Run 主循环：初始投放 → 并行跑健康检查（60s）与速率监测（窗口周期）
func (g *Guard) Run(ctx context.Context) {
	g.configureAttribution()
	stopAttribution := g.runAttribution(ctx)
	defer stopAttribution()
	g.initialDeploy()
	g.updateFileWatches()
	watchCtx, stopWatch := context.WithCancel(ctx)
	watchDone := make(chan struct{})
	go func() { defer close(watchDone); g.watcher.Run(watchCtx) }()
	defer func() {
		stopWatch()
		<-watchDone
		if g.virusRecovery != nil {
			g.virusRecovery.Close()
		}
	}()

	healthTick := time.NewTicker(healthInterval)
	rateWindow := time.Duration(g.cur().RateWindowSec) * time.Second
	rateTick := time.NewTicker(rateWindow)
	defer healthTick.Stop()
	defer rateTick.Stop()
	g.seedProcessBaseline()
	procCtx, stopProc := context.WithCancel(ctx)
	procDone := make(chan struct{})
	go func() { defer close(procDone); g.procTrace.Run(procCtx) }()
	defer func() {
		stopProc()
		<-procDone
	}()
	processTick := time.NewTicker(processScanInterval)
	defer processTick.Stop()
	fileTick := time.NewTicker(5 * time.Second)
	loginTick := time.NewTicker(5 * time.Second)
	virusTick := time.NewTicker(60 * time.Second)
	eventTick := time.NewTicker(250 * time.Millisecond)
	defer eventTick.Stop()
	defer virusTick.Stop()
	defer fileTick.Stop()
	defer loginTick.Stop()
	g.fileLoop()
	g.login.tick()

	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-g.procTrace.Events():
			g.handleProcessEvent(ev)
		case <-g.procTrace.Rescan():
			g.processLoop()
		case <-healthTick.C:
			g.healthLoop()
		case <-rateTick.C:
			g.rateLoop()
		case <-virusTick.C:
			g.virusRescan = true
		case <-eventTick.C:
			g.updateFileWatches()
			g.fileEventLoop()
		case <-processTick.C:
			g.processLoop()
			g.reportAttributionStatus()
		case <-fileTick.C:
			g.fileLoop()
		case <-loginTick.C:
			g.login.tick()
		}
		// 策略热更新可能改变监测窗口：不一致则重建 ticker
		if w := time.Duration(g.cur().RateWindowSec) * time.Second; w != rateWindow && w > 0 {
			rateWindow = w
			rateTick.Reset(w)
			g.log.Info("速率监测窗口已调整", "window", w.String())
		}
	}
}

func (g *Guard) fileLoop() {
	for _, event := range g.files.check() {
		if g.report != nil {
			g.report(event)
		}
	}
}

// initialDeploy 启动投放（未启用则跳过；enabled 由热下发开启的场景由 UpdatePolicy 补投）
func (g *Guard) initialDeploy() {
	c := g.cur()
	if !c.DecoyEnabled() {
		g.mu.Lock()
		g.watchDirs = nil
		g.deployedDecoys = 0
		g.mu.Unlock()
		g.log.Info("诱饵防护未启用（本地配置关闭，等待平台策略开启）")
		return
	}
	dirs := g.deployDirs()
	dm := newDecoyManager(&c, g.workDir)
	created := dm.ensureDeployed(dirs)
	count := len(dm.knownDecoys())
	g.mu.Lock()
	g.watchDirs = dirs
	g.deployedDecoys = count
	g.mu.Unlock()
	g.log.Info("诱饵投放完成", "dirs", len(dirs), "decoys", created)
}

// healthLoop 诱饵健康检查：篡改 → 响应链（decoy_tamper）；丢失 → 低危事件 + 补投
func (g *Guard) healthLoop() {
	c := g.cur()
	if !c.DecoyEnabled() {
		return
	}
	g.mu.Lock()
	since := g.healthSince
	g.healthSince = time.Now()
	g.mu.Unlock()
	dm := newDecoyManager(&c, g.workDir)
	res := dm.healthCheck()
	g.mu.Lock()
	g.deployedDecoys = len(dm.knownDecoys())
	g.mu.Unlock()

	if len(res.Tampered) > 0 {
		g.log.Error("诱饵篡改，触发本地响应", "count", len(res.Tampered), "paths", res.Tampered)
		ev := g.respondSince("decoy_tampered", ruleDecoyID, ruleDecoyName, res.Tampered, res.Tampered, since)
		if g.report != nil {
			g.report(ev)
		}
		return // 响应链内已取证
	}

	if len(res.Missing) > 0 {
		// 丢失多为正常清理/重装：低危观察事件，不触发响应
		g.log.Warn("诱饵丢失，补投并低危上报", "count", len(res.Missing))
		if g.report != nil {
			g.report(&proto.RptSecurityEvent{
				RuleId:   ruleDecoyID,
				RuleName: ruleDecoyName,
				Type:     "decoy_tamper",
				Severity: proto.Severity_SEV_INFO,
				Detail:   mustJSON(map[string]any{"trigger": "decoy_missing", "paths": res.Missing}),
				EventTs:  time.Now().UnixMilli(),
			})
		}
		g.mu.Lock()
		dirs := append([]string(nil), g.watchDirs...)
		g.mu.Unlock()
		dm.ensureDeployed(dirs)
		g.mu.Lock()
		g.deployedDecoys = len(dm.knownDecoys())
		g.mu.Unlock()
	}
}

// RansomBehaviorStats returns pure-numeric behavior monitoring counters for diagnostics.
func (g *Guard) RansomBehaviorStats() RansomBehaviorStats {
	g.rateMu.Lock()
	defer g.rateMu.Unlock()
	return g.rateStats
}

// rateLoop 多路径加密行为监测：快照对比 + 熵值/格式头检测 + 跨滑窗累积 → 响应链（ransom_behavior）
func (g *Guard) rateLoop() {
	c := g.cur()
	if !c.BehaviorEnabled() {
		return
	}
	// 监测树 = 配置 WatchTrees 或投放目录（热更新后实时生效）
	trees := c.WatchTrees
	if len(trees) == 0 {
		trees = g.deployDirs()
	}

	g.rateMu.Lock()
	now := time.Now()
	g.mu.Lock()
	since := g.rateSince
	g.rateSince = now
	g.mu.Unlock()
	if since.IsZero() {
		since = now
	}

	var merged *rateResult
	for _, t := range trees {
		cur, truncated := snapshotTreeBounded(t)
		prev, ok := g.ratePrev[t]
		g.ratePrev[t] = cur
		if ok {
			r := diffSnapshotWithOptions(prev, cur, truncated)
			if merged == nil {
				merged = r
			} else {
				merged.merge(r)
			}
		}
	}
	if merged == nil {
		g.rateMu.Unlock()
		return
	}

	windowDur := time.Duration(c.RateWindowSec) * time.Second
	decision := evaluateRateResult(merged, &g.rateHistory, c.RateThreshold, c.ExtChangeRatio, since, now, windowDur, &g.rateStats)
	if !decision.Triggered {
		g.rateMu.Unlock()
		return
	}
	// 触发后重置基线与滑窗历史，避免持续告警风暴
	g.ratePrev = map[string]treeSnapshot{}
	g.rateHistory = nil
	g.rateMu.Unlock()

	g.log.Error("加密行为触发本地响应",
		"path", decision.Path,
		"windows", decision.WindowCount,
		"suspicious", decision.SuspiciousCount,
		"ratio", decision.SuspiciousRatio)
	ev := g.respondWithDetails(
		"ransom_rate",
		ruleRateID,
		ruleRateName,
		nil,
		decision.TriggerFiles,
		decision.AttributionFiles,
		decision.Since,
		map[string]any{"behavior": decision.Detail},
	)
	if g.report != nil {
		g.report(ev)
	}
}

/* ---- 隔离 / 恢复 ---- */

// isolateMarker 隔离标记内容
type isolateMarker struct {
	Since  time.Time `json:"since"`
	Reason string    `json:"reason"`
}

// IsolateHost starts a local-response lease. The authenticated communication
// loop confirms it exactly like a remotely requested isolation. Offline local
// responses are automatically withdrawn after the original ten-second window.
func (g *Guard) IsolateHost(reason string) error {
	if g.isolateFn != nil {
		return g.isolateFn(reason)
	}
	id, err := isolation.NewNonce()
	if err != nil {
		return err
	}
	return isolation.Begin(g.workDir, g.serverAddr(), "local-"+id, reason)
}
func (g *Guard) RestoreIsolation() error {
	if _, err := isolation.Current(g.workDir); err == nil {
		return isolation.Restore(g.workDir, "")
	} else if !os.IsNotExist(err) {
		return err
	}
	// Compatibility cleanup requires an actual legacy marker. Do not change any
	// firewall policy during ordinary non-isolated RESTORE commands.
	if _, err := os.Lstat(filepath.Join(g.workDir, "isolated.json")); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	if err := restorePlatform(); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(g.workDir, "isolated.json")); err != nil {
		return err
	}
	g.mu.Lock()
	g.isolated = false
	g.mu.Unlock()
	return nil
}
func (g *Guard) Isolated() bool {
	if l, err := isolation.Current(g.workDir); err == nil {
		return l.Phase != "finished" && l.Phase != "prepared"
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.isolated
}
func (g *Guard) recoverIsolationMarker() {
	if _, err := os.Lstat(filepath.Join(g.workDir, "isolated.json")); err != nil {
		return
	}
	g.mu.Lock()
	g.isolated = true
	g.mu.Unlock()
	if err := g.RestoreIsolation(); err != nil {
		g.log.Error("旧版隔离标记恢复失败，需核对原有防火墙策略", "err", err)
	} else {
		g.log.Warn("已撤销旧版无期限主机隔离")
	}
}

// serverAddr 从全局配置读连接地址（由 comm 启动时通过 SetServerAddr 注入，避免 guard 依赖完整 Config）
func (g *Guard) serverAddr() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.serverAddrVal
}

// SetServerAddr comm 启动时注入 gRPC 连接地址
func (g *Guard) SetServerAddr(addr string) {
	g.mu.Lock()
	g.serverAddrVal = addr
	g.mu.Unlock()
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
