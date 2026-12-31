package comm

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	gproto "google.golang.org/protobuf/proto"

	"github.com/alinksec/alinksec-agent/internal/baseline"
	"github.com/alinksec/alinksec-agent/internal/clamav"
	"github.com/alinksec/alinksec-agent/internal/collector"
	"github.com/alinksec/alinksec-agent/internal/config"
	"github.com/alinksec/alinksec-agent/internal/configguard"
	"github.com/alinksec/alinksec-agent/internal/fixer"
	"github.com/alinksec/alinksec-agent/internal/guard"
	"github.com/alinksec/alinksec-agent/internal/identity"
	"github.com/alinksec/alinksec-agent/internal/isolation"
	"github.com/alinksec/alinksec-agent/internal/logcollect"
	pb "github.com/alinksec/alinksec-agent/internal/proto"
	"github.com/alinksec/alinksec-agent/internal/resources"
	"github.com/alinksec/alinksec-agent/internal/scan"
	"github.com/alinksec/alinksec-agent/internal/scap"
	"github.com/alinksec/alinksec-agent/internal/sysmetrics"
	"github.com/alinksec/alinksec-agent/internal/upgrade"
	"github.com/alinksec/alinksec-agent/internal/virusscan"
	"github.com/alinksec/alinksec-agent/internal/windowslogin"
	"github.com/alinksec/alinksec-agent/internal/windowsupdate"
	"github.com/alinksec/alinksec-agent/internal/yara"
)

var (
	exitProcess         = os.Exit
	restartExitDelay    = 2 * time.Second
	currentAgentPID     = func() int32 { return int32(os.Getpid()) }
	killProcessByPID    = guard.KillProcess
	killProcessInstance = guard.KillProcessInstance
	killProcessByPath   = guard.KillByPath
	nowUnixMilli        = func() int64 { return time.Now().UnixMilli() }
	runVulnFix          = fixer.Run
)

// Client Agent 通信客户端：注册 + 主通道双向流
type Client struct {
	receiptsSupported atomic.Bool
	cfg               *config.Config
	workDir           string
	state             *State
	queue             *OfflineQueue
	dedup             *cmdDedup
	log               *slog.Logger
	configStore       *configguard.Store
	resources         *resources.Governor
	clamav            *clamav.Client
	yara              *yara.Client
	scap              *scap.Client
	scapJournalMu     sync.Mutex
	evidenceMu        sync.Mutex
	bulkBusy          atomic.Bool

	// 资产采集：collectTrigger 收集采集请求（空切片 = 全部），
	// pendingReports 承接在线采集产物；断线期间业务上报直接落盘。
	collectTrigger              chan []string
	pendingReports              chan *pb.Report
	lastCollectAt               atomic.Int64
	reportMu                    sync.Mutex
	channelActive               bool
	channelSession              uint64
	channelSend, channelReceive time.Time

	// 基线核查单飞：同一时刻仅允许一个核查任务执行（串行执行避免检测命令并发放大负载）
	baselineBusy atomic.Bool
	// 采集暂停标志：CmdAgentControl.PAUSE/RESUME 切换（资源冲突时让路，防护不暂停）
	collectPaused atomic.Bool
	// 安全扫描单飞：弱口令字典比对 CPU 密集，拒绝并发扫描
	scanBusy atomic.Bool
	// 病毒扫描单飞：全盘遍历 IO 密集，拒绝并发扫描
	virusBusy atomic.Bool
	// 特征库更新单飞：下载安装互斥（避免并发替换 db 目录）
	sigBusy atomic.Bool
	// 配置修复单飞：文件写入互斥（避免并发改同一配置文件）
	fixBusy                  atomic.Bool
	workdirBudget            *workdirBudget
	metricsDropped           atomic.Uint64
	windowsUpdateBusy        atomic.Bool
	windowsUpdateReconcileAt atomic.Int64
	upgradeBusy              atomic.Bool
	upgradeContract          uint32
	isolationContract        uint32
	isolationMu              sync.Mutex
	isolationChallenge       isolationChallenge

	// 勒索诱饵防护引擎（本地响应，事件经 reportSecurityEvent 上报）
	grd                 *guard.Guard
	windowsLogin        *windowslogin.Engine
	manualIPMu          sync.Mutex
	manualIPBlocker     *guard.ManualIPBlocker
	quarantineReconcile virusscan.ReconcileReport

	policyMu           sync.Mutex
	policyApplyState   string
	policyApplyVersion string
	policyApplyError   string
	policyApplyAt      int64

	renewCertFn    func(ctx context.Context, req *pb.RenewCertRequest) (*pb.RenewCertResponse, error)
	reconnectMu    sync.Mutex
	reconnectFn    func()
	rotateCertLock sync.Mutex
	receiptAckMu   sync.Mutex
	receiptAcked   map[string]struct{}
}

// New 创建通信客户端（加载本地状态与离线队列）
func New(cfg *config.Config, workDir string, log *slog.Logger) (*Client, error) {
	return NewProtected(cfg, workDir, log, nil)
}

// NewProtected binds the production client to the pinned configuration store.
// New remains available for in-memory protocol/unit fixtures.
func NewProtected(cfg *config.Config, workDir string, log *slog.Logger, store *configguard.Store) (*Client, error) {
	st, err := LoadState(workDir)
	if err != nil {
		return nil, fmt.Errorf("加载本地状态: %w", err)
	}
	q, err := NewOfflineQueue(workDir)
	if err != nil {
		return nil, fmt.Errorf("初始化离线队列: %w", err)
	}
	dedup, err := newPersistentCmdDedup(workDir, defaultGeneralDedupCap, defaultProtectedDedupCap)
	if err != nil {
		return nil, fmt.Errorf("初始化指令持久去重: %w", err)
	}
	rctx, rcancel := context.WithTimeout(context.Background(), 15*time.Second)
	report, rerr := virusscan.NewQuarantine(workDir).Reconcile(rctx)
	rcancel()
	if log != nil {
		if rerr != nil {
			log.Warn("quarantine reconcile failed on startup", "err", rerr)
		} else if report.ReviewRequired > 0 || report.CorruptMeta > 0 {
			log.Warn("quarantine reconcile found items requiring review",
				"scanned", report.ScannedObjects, "active", report.ActiveObjects,
				"promoted", report.PromotedActive, "rolled_back", report.RolledBackPrepared,
				"completed_deletes", report.CompletedDeletes,
				"cleaned_temp", report.CleanedOrphanTemp, "cleaned_stage", report.CleanedStageDirs,
				"review_required", report.ReviewRequired, "corrupt_meta", report.CorruptMeta)
		} else if report.PromotedActive > 0 || report.RolledBackPrepared > 0 || report.CompletedDeletes > 0 || report.CleanedOrphanTemp > 0 || report.CleanedTerminalBody > 0 || report.CleanedStageDirs > 0 {
			log.Info("quarantine reconcile completed startup recovery",
				"scanned", report.ScannedObjects, "active", report.ActiveObjects,
				"promoted", report.PromotedActive, "rolled_back", report.RolledBackPrepared,
				"completed_deletes", report.CompletedDeletes,
				"cleaned_temp", report.CleanedOrphanTemp, "cleaned_body", report.CleanedTerminalBody,
				"cleaned_stage", report.CleanedStageDirs)
		}
	}
	budget := newWorkdirBudget(workDir)
	if reclaimedBytes, reclaimedFiles := budget.Reclaim(); reclaimedFiles > 0 && log != nil {
		log.Info("启动阶段清理工作目录安全冗余文件", "files", reclaimedFiles, "bytes", reclaimedBytes)
	}
	q.SetBudget(budget)
	c := &Client{
		cfg:                 cfg,
		configStore:         store,
		resources:           resources.New(cfg.Resources),
		clamav:              clamav.New(cfg.ClamAV),
		yara:                yara.New(cfg.YARA, configguard.ReadFile),
		scap:                scap.New(cfg.SCAP, workDir),
		workDir:             workDir,
		state:               st,
		queue:               q,
		workdirBudget:       budget,
		dedup:               dedup,
		upgradeContract:     upgrade.ExecutionContract(),
		quarantineReconcile: report,
		log:                 log,
		collectTrigger:      make(chan []string, 2),
		pendingReports:      make(chan *pb.Report, 4),
		policyApplyState:    "default",
	}
	// 平台热下发策略优先于本地 agent.yml（重启后仍生效，直至下次同步覆盖）
	if err := c.loadPersistedPolicy(cfg); err != nil {
		return nil, err
	}
	c.grd = guard.New(&cfg.Decoy, cfg.ProcessRules, workDir, log, c.reportSecurityEvent)
	c.grd.SetServerAddr(cfg.ServerAddr)
	c.isolationContract = isolation.ExecutionContract()
	if _, err := os.Lstat(filepath.Join(workDir, "isolated.json")); err == nil {
		c.isolationContract = 0
	}
	if c.isolationContract == 1 {
		if err := isolation.Recover(workDir); err != nil && log != nil {
			log.Error("recover independent isolation watchdog", "err", err)
		}
	}
	c.grd.UpdateProtection(cfg.FileRules, cfg.LoginRules)
	c.windowsLogin = windowslogin.New(workDir, cfg.ServerAddr, log)
	if c.windowsLogin != nil {
		c.windowsLogin.SetRawSink(func(lines []*pb.LogLine) bool { return c.queueLogBatch("windows-security", lines) })
		c.windowsLogin.Update(cfg.LoginRules)
	}
	// 常驻 L1 引擎：原生文件事件触发，丢失/溢出由有界恢复遍历补查。
	vEngine := c.newVirusEngine()
	c.grd.SetVirusEngine(func(path string) *pb.VirusFinding {
		return vEngine.CheckRealtime(path, workDir)
	})
	c.grd.SetVirusRoots(virusscan.RealtimeRoots(), func() bool { enabled, _ := vEngine.RealtimePolicy(workDir); return enabled })
	return c, nil
}

// loadPersistedPolicy 读工作目录 policy.json（最近一次 PolicySync 全量快照）覆盖 decoy 配置段
func (c *Client) loadPersistedPolicy(cfg *config.Config) error {
	if c.configStore != nil {
		b, version, ready := c.configStore.Policy()
		if ready {
			if len(b) > 0 {
				if err := c.applyPolicyJson(string(b), false); err != nil {
					return err
				}
			}
			c.state.PolicyVersion = version
			if version != "" {
				c.policyMu.Lock()
				c.policyApplyState = "applied"
				c.policyApplyVersion = version
				c.policyApplyError = ""
				c.policyMu.Unlock()
			}
			return nil
		}
		// One-time legacy migration, before the first protected process starts.
		b, err := configguard.ReadFile(filepath.Join(c.workDir, "policy.json"), configguard.MaxPolicyBytes)
		if err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("cannot migrate policy snapshot: %w", err)
		}
		if len(b) > 0 {
			if err := c.applyPolicyJson(string(b), false); err != nil {
				return err
			}
		}
		return c.configStore.SetPolicy(b, c.state.PolicyVersion)
	}
	b, err := os.ReadFile(filepath.Join(c.workDir, "policy.json"))
	if err == nil {
		_ = c.applyPolicyJson(string(b), false)
	}
	return nil
}

// applyPolicyJson applies a complete policy snapshot. It validates and persists
// the snapshot before changing the running configuration, so a failed sync does
// not replace the last known-good local policy.
func (c *Client) applyPolicyJson(js string, hot bool, version ...string) error {
	if len(js) > configguard.MaxPolicyBytes {
		return fmt.Errorf("policy exceeds 1 MiB")
	}
	var p struct {
		Decoy        *config.DecoyConfig   `json:"decoy"`
		ProcessRules *[]config.ProcessRule `json:"process_rules"`
		FileRules    *[]config.FileRule    `json:"file_rules"`
		LoginRules   *[]config.LoginRule   `json:"login_rules"`
		Virus        *struct {
			Enabled bool   `json:"enabled"`
			Action  string `json:"action"`
		} `json:"virus_realtime"`
	}
	if err := json.Unmarshal([]byte(js), &p); err != nil {
		return fmt.Errorf("解析 policy_json: %w", err)
	}
	if len(js) > 1<<20 || p.Virus != nil && p.Virus.Action != "alert_only" && p.Virus.Action != "quarantine" {
		return fmt.Errorf("周期病毒检测策略无效或过大")
	}
	files, logins := c.cfg.FileRules, c.cfg.LoginRules
	if p.FileRules != nil {
		files = *p.FileRules
	}
	if p.LoginRules != nil {
		logins = *p.LoginRules
	}
	if err := config.ValidateProtection(files, logins); err != nil {
		return err
	}
	if hot { // 快照落盘，重启后仍生效直至下次同步
		if c.configStore != nil {
			v := c.state.PolicyVersion
			if len(version) > 0 {
				v = version[0]
			}
			if err := c.configStore.SetPolicy([]byte(js), v); err != nil {
				return err
			}
		} else {
			path := filepath.Join(c.workDir, "policy.json")
			if err := os.WriteFile(path+".tmp", []byte(js), 0600); err != nil {
				return fmt.Errorf("持久化 policy_json: %w", err)
			}
			if err := os.Rename(path+".tmp", path); err != nil {
				return fmt.Errorf("替换 policy_json: %w", err)
			}
		}
	}
	if p.Decoy != nil {
		c.cfg.Decoy = *p.Decoy
		c.cfg.Decoy.Normalize()
	}
	c.cfg.FileRules, c.cfg.LoginRules = files, logins
	if c.grd != nil {
		c.grd.UpdateProtection(files, logins)
	}
	if c.windowsLogin != nil {
		c.windowsLogin.Update(logins)
	}
	if p.ProcessRules != nil {
		c.cfg.ProcessRules = append([]config.ProcessRule(nil), (*p.ProcessRules)...)
	}
	if hot && c.grd != nil {
		d := c.cfg.Decoy
		c.grd.UpdatePolicy(&d, c.cfg.ProcessRules)
	}
	return nil
}

// AgentID 返回注册身份（未注册为空）
func (c *Client) AgentID() string { return c.state.AgentID }

/* ==================== 注册 ==================== */

// EnsureEnrolled 未注册时执行 Enroll（首次信任由一次性 token + 持久化 nonce 保证，协议设计 §6）
func (c *Client) EnsureEnrolled(ctx context.Context) error {
	if CertsExist(c.workDir) && c.state.AgentID != "" {
		return nil
	}
	if c.cfg.EnrollToken == "" {
		return errors.New("未注册且配置缺少 enroll_token")
	}
	if c.cfg.EnrollCAFile == "" {
		return errors.New("首次注册必须配置 enroll_ca_file")
	}
	nonce, err := loadPendingEnrollNonce(c.workDir)
	if err != nil {
		return fmt.Errorf("读取待确认注册随机数: %w", err)
	}
	if nonce == "" {
		nonce = identity.Nonce()
		if err := savePendingEnrollNonce(c.workDir, nonce); err != nil {
			return fmt.Errorf("持久化注册防重放随机数: %w", err)
		}
	}
	resp, err := c.performEnroll(ctx, c.cfg.EnrollToken, c.cfg.EnrollCAFile, nonce)
	if err != nil {
		return err
	}
	if err := saveCertsAtomic(c.workDir, resp.GetClientCert(), resp.GetClientKey(), []byte(resp.GetCaCert())); err != nil {
		return fmt.Errorf("持久化证书: %w", err)
	}
	c.state.AgentID = resp.GetAgentId()
	if err := c.state.Save(c.workDir); err != nil {
		return err
	}
	clearPendingEnrollNonce(c.workDir)
	c.log.Info("注册成功", "agent_id", c.state.AgentID)
	return nil
}

// ReEnroll 使用平台签发的单机恢复注册码在原工作目录替换证书并保留 agent_id。
func (c *Client) ReEnroll(ctx context.Context, token, caFile string) error {
	if strings.TrimSpace(token) == "" {
		return errors.New("恢复注册码不能为空")
	}
	resolvedCA := strings.TrimSpace(caFile)
	if resolvedCA == "" {
		_, _, existingCA := certPaths(c.workDir)
		if _, err := os.Stat(existingCA); err == nil {
			resolvedCA = existingCA
		} else {
			resolvedCA = c.cfg.EnrollCAFile
		}
	}
	if resolvedCA == "" {
		return errors.New("缺少可用的 CA 证书路径")
	}
	resp, err := c.performEnroll(ctx, strings.TrimSpace(token), resolvedCA, identity.Nonce())
	if err != nil {
		return err
	}
	if err := saveCertsAtomic(c.workDir, resp.GetClientCert(), resp.GetClientKey(), []byte(resp.GetCaCert())); err != nil {
		return fmt.Errorf("持久化恢复证书: %w", err)
	}
	c.state.AgentID = resp.GetAgentId()
	if err := c.state.Save(c.workDir); err != nil {
		return err
	}
	clearPendingEnrollNonce(c.workDir)
	c.log.Info("主机身份恢复注册成功", "agent_id", c.state.AgentID)
	return nil
}

func (c *Client) performEnroll(ctx context.Context, token, caFile, nonce string) (*pb.EnrollResponse, error) {
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("读取注册 CA 文件: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("注册 CA 文件不包含有效 PEM 证书")
	}
	serverName := c.cfg.ServerNameOverride
	if serverName == "" {
		serverName, _, err = net.SplitHostPort(c.cfg.ServerAddr)
		if err != nil {
			return nil, fmt.Errorf("解析服务端地址: %w", err)
		}
	}
	conn, err := grpc.NewClient(c.cfg.ServerAddr,
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			RootCAs: pool, ServerName: serverName, MinVersion: tls.VersionTLS12,
		})))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	resp, err := pb.NewEnrollServiceClient(conn).Enroll(ctx, &pb.EnrollRequest{
		EnrollToken: token,
		Host:        identity.HostInfo(),
		Nonce:       nonce,
	})
	if err != nil {
		return nil, fmt.Errorf("Enroll RPC: %w", err)
	}
	return resp, nil
}

/* ==================== 主通道 ==================== */

// Run 主循环：建流 → 收发 → 断线指数退避重连（协议设计 §5）
func (c *Client) Run(ctx context.Context) error {
	runCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	ctx = runCtx
	go c.clamav.Run(ctx)
	go c.yara.Run(ctx)
	go c.scapProbeLoop(ctx)
	if c.windowsLogin != nil {
		go func() {
			if err := c.windowsLogin.Run(ctx); err != nil {
				cancel(err)
			}
		}()
	}
	go c.resourceLoop(ctx)
	if c.configStore != nil {
		go c.watchConfiguration(ctx)
	}
	if c.grd != nil {
		done := make(chan struct{})
		go func() { c.grd.Run(ctx); close(done) }()
		if runtime.GOOS == "windows" {
			defer func() {
				cancel(nil)
				select {
				case <-done:
				case <-time.After(7 * time.Second):
					c.log.Warn("Windows 防护退出清理未及时完成，后续启动将核验恢复记录")
				}
			}()
		}
	}
	go c.collectLoop(ctx)
	go c.metricsLoop(ctx)
	go c.logLoop(ctx)
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		err := c.runChannelOnce(ctx)
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		c.log.Warn("主通道断开，退避重连", "err", err, "backoff", backoff)
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-time.After(jitter(backoff)):
		}
		backoff *= 2
		if backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
	}
}

// runChannelOnce 建立一次双向流会话，返回错误即触发重连
func (c *Client) runChannelOnce(ctx context.Context) error {
	tlsCfg, err := c.mtlsConfig()
	if err != nil {
		return fmt.Errorf("加载 mTLS 材料: %w", err)
	}
	conn, err := grpc.NewClient(c.cfg.ServerAddr,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	if err != nil {
		return err
	}
	defer conn.Close()

	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c.setReconnect(cancel)
	defer c.setReconnect(nil)

	stream, err := pb.NewAgentChannelClient(conn).Channel(sctx)
	if err != nil {
		return fmt.Errorf("建立 Channel 流: %w", err)
	}
	c.setChannelActive(true)
	defer c.setChannelActive(false)
	generation := c.channelObservation().Session
	defer func() {
		if err := upgrade.Disconnected(c.workDir, generation); err != nil {
			c.log.Error("clear upgrade channel confirmation", "err", err)
		}
	}()

	sendCh := make(chan *pb.Report, 256)
	sendErr := c.startReportSender(sctx, stream, sendCh, generation)

	c.log.Info("主通道已建立", "agent_id", c.state.AgentID)

	// 主动上报上一进程中途崩溃/退出导致的未终态破坏性指令（如专用事务建立前的升级中断）
	c.reconcileInterruptedCommands()

	// 连接建立后触发一次资产采集（受最小间隔约束，防止连接抖动重复采集）
	c.triggerCollect(nil)

	// 接收协程在当前 goroutine：处理下行指令
	recvErr := make(chan error, 1)
	go func() {
		for {
			cmd, err := stream.Recv()
			if err != nil {
				recvErr <- err
				return
			}
			c.noteChannelActivity(generation, false)
			if receipt := cmd.GetReportReceipt(); receipt != nil {
				c.receiptsSupported.Store(true)
				if receipt.GetReportId() != "" {
					c.queue.Receipt(receipt.GetReportId())
					c.noteReportReceipt(receipt.GetReportId())
				}
				continue
			}
			if receipt := cmd.GetWindowsUpdateReceipt(); receipt != nil {
				windowsupdate.Receipt(c.workDir, receipt.GetRecords())
				continue
			}
			if receipt := cmd.GetEvidenceReceipt(); receipt != nil {
				if err := c.evidenceReceipt(receipt); err != nil {
					c.log.Error("evidence receipt persistence failed", "err", err)
				}
				continue
			}
			if receipt := cmd.GetWindowsLoginReceipt(); receipt != nil {
				if c.windowsLogin != nil {
					if err := c.windowsLogin.Receipt(receipt.GetEventIds()); err != nil {
						c.log.Error("Windows login receipt persistence", "err", err)
					}
				}
				continue
			}
			if echo := cmd.GetIsolationConfirm(); echo != nil {
				c.confirmIsolation(echo, generation)
				continue
			}
			if acks := c.handleCommand(cmd, sendCh, sctx); len(acks) > 0 {
				for _, a := range acks {
					select {
					case sendCh <- c.wrapAck(a):
					case <-sctx.Done():
						return
					}
				}
			}
		}
	}()

	select {
	case err := <-recvErr:
		cancel()
		<-sendErr
		return fmt.Errorf("接收中断: %w", err)
	case err := <-sendErr:
		cancel()
		return fmt.Errorf("发送中断: %w", err)
	case <-ctx.Done():
		cancel()
		<-sendErr
		return ctx.Err()
	}
}

func (c *Client) startReportSender(ctx context.Context, stream pb.AgentChannel_ChannelClient, reports <-chan *pb.Report, generation uint64) <-chan error {
	finished := make(chan error, 1)
	go func() {
		defer close(finished)
		// Command handlers may still be finishing when transport or SCM stops.
		// This consumer does not own their channel and must never close it.
		finished <- c.sendLoop(ctx, stream, reports, generation)
	}()
	return finished
}

// sendLoop 发送协程：心跳定时、离线队列补传、sendCh 消费
func (c *Client) sendLoop(ctx context.Context, stream pb.AgentChannel_ChannelClient, sendCh <-chan *pb.Report, generation uint64) error {
	receiptDeadline := time.Now().Add(10 * time.Second)
	// The authenticated first report establishes this connection's capabilities
	// before the server delivers queued upgrades. Backlog and result replay must
	// never win a select race against this heartbeat.
	if err := c.sendReport(stream, c.buildHeartbeat(), generation); err != nil {
		return fmt.Errorf("发送初始心跳: %w", err)
	}
	ticker := time.NewTicker(c.cfg.HeartbeatInterval)
	defer ticker.Stop()
	upgradeTick := time.NewTicker(time.Second)
	defer upgradeTick.Stop()
	upgradeResults := map[string]string{}
	isolationResults := map[string]string{}
	configResults := map[string]bool{}
	windowsLoginResults := map[string]time.Time{}
	evidenceResults := map[string]time.Time{}
	lastEvidenceReplay := time.Time{}
	isolationState := ""
	nextDrain := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-upgradeTick.C:
			if !c.receiptsSupported.Load() && time.Now().After(receiptDeadline) {
				return fmt.Errorf("server lacks durable report receipt contract; business backlog retained, upgrade server first")
			}
			if time.Since(lastEvidenceReplay) >= 15*time.Second {
				if err := c.sendEvidenceResults(stream, generation, evidenceResults); err != nil {
					return err
				}
				lastEvidenceReplay = time.Now()
			}
			if err := c.sendWindowsLoginEvents(stream, generation, windowsLoginResults); err != nil {
				return err
			}
			if err := c.sendConfigEvents(stream, generation, configResults); err != nil {
				return err
			}
			if err := c.sendIsolationState(stream, generation, &isolationState); err != nil {
				return err
			}
			if err := c.sendIsolationResults(stream, generation, isolationResults); err != nil {
				return err
			}
			if upgrade.CandidatePending(c.workDir) {
				if err := c.sendReport(stream, c.buildHeartbeat(), generation); err != nil {
					return err
				}
			}
			if err := c.sendUpgradeResults(stream, generation, upgradeResults); err != nil {
				return err
			}
		case <-ticker.C:
			if err := c.sendReport(stream, c.buildHeartbeat(), generation); err != nil {
				return fmt.Errorf("发送心跳: %w", err)
			}
		case r, ok := <-sendCh:
			if !ok {
				return nil
			}
			if !isTransient(r) && r.GetMetrics() == nil {
				c.persistReport(r)
				continue
			}
			if err := c.sendReport(stream, r, generation); err != nil {
				// Durable business reports remain on disk; transient reports can be rebuilt.
				if !isTransient(r) && !r.Reliable {
					if qerr := c.queue.Push(r); qerr != nil {
						c.log.Error("离线队列写入失败", "err", qerr)
					}
				}
				return fmt.Errorf("发送 Report: %w", err)
			}
		case r := <-c.pendingReports:
			if !isTransient(r) && r.GetMetrics() == nil {
				c.persistReport(r)
				continue
			}
			// Only transient control state bypasses the durable FIFO.
			if err := c.sendReport(stream, r, generation); err != nil {
				if !r.Reliable && !isTransient(r) {
					if qerr := c.queue.Push(r); qerr != nil {
						c.log.Error("离线队列写入失败", "err", qerr)
					}
				}
				return fmt.Errorf("发送 Report: %w", err)
			}
		default:
			// One queued report per turn; control timers run between records.
			if !time.Now().Before(nextDrain) {
				sent, err := c.drainQueue(stream, generation)
				if err != nil {
					return err
				}
				delay := time.Second
				if sent {
					delay = time.Second / time.Duration(max(1, c.cfg.DrainRatePerSec))
				}
				nextDrain = time.Now().Add(delay)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
}

// sendReport 发送单条 Report
func (c *Client) sendReport(stream pb.AgentChannel_ChannelClient, r *pb.Report, generation uint64) error {
	err := stream.Send(r)
	if err == nil {
		c.noteChannelActivity(generation, true)
		if r.GetHeartbeat() != nil && c.receiptsSupported.Load() {
			if readyErr := upgrade.MarkReady(c.workDir, identity.AgentVersion, generation); readyErr != nil {
				c.log.Error("upgrade startup confirmation failed", "err", readyErr)
			}
		}
	}
	return err
}

// drainQueue sends one record, retaining failed sends on disk.
func (c *Client) drainQueue(stream pb.AgentChannel_ChannelClient, generation uint64) (bool, error) {
	if !c.receiptsSupported.Load() {
		return false, nil
	}
	r, err := c.queue.Peek()
	if err != nil {
		c.log.Error("读取离线队列失败", "err", err)
		return false, nil
	}
	if r == nil {
		return false, nil
	}
	if !c.queue.ShouldSend(r.ReportId) {
		return false, nil
	}
	if !isTransient(r) && r.GetMetrics() == nil {
		r.Reliable = true
	}
	if err := c.sendReport(stream, r, generation); err != nil {
		c.queue.Release()
		return false, err
	}
	if !r.Reliable {
		c.queue.TryAck()
	}

	return true, nil
}

// buildHeartbeat 构造心跳 Report
func (c *Client) buildHeartbeat() *pb.Report {
	c.reconcileWindowsUpdates()
	s := identity.Sample()
	guardStatus := "normal"
	var fileWatchContract uint32
	var fileWatchStatus string
	if c.grd != nil {
		fileWatchContract = 1
		fileWatchStatus = c.grd.FileWatchStatus()
	}
	if c.grd != nil && c.grd.Isolated() {
		guardStatus = "isolated"
	}
	return &pb.Report{
		AgentId:  c.state.AgentID,
		ReportId: newUUID(),
		Ts:       time.Now().UnixMilli(),
		Payload: &pb.Report_Heartbeat{Heartbeat: &pb.RptHeartbeat{
			ReportReceiptContract:    1,
			RetryReferenceContract:   1,
			AgentVersion:             identity.AgentVersion,
			CpuUsage:                 s.CpuUsage,
			MemUsage:                 s.MemUsage,
			ProcessCount:             s.ProcessCount,
			UptimeSec:                s.UptimeSec,
			PolicyVersion:            c.currentPolicyVersion(),
			GuardStatus:              guardStatus,
			VirusExecutionContract:   2,
			ClamavContract:           1,
			ClamavStatus:             c.clamav.StatusJSON(),
			YaraContract:             yara.Contract(),
			YaraStatus:               c.yara.StatusJSON(),
			ScapContract:             scap.Contract(),
			ScapStatus:               c.scap.StatusJSON(),
			EvidenceContract:         evidenceContract(),
			WeakPasswordContract:     scan.WeakPasswordContract(),
			WindowsLoginContract:     windowslogin.ExecutionContract(),
			WindowsLoginStatus:       c.windowsLoginStatus(),
			FileWatchContract:        fileWatchContract,
			FileWatchStatus:          fileWatchStatus,
			WindowsUpdateContract:    windowsupdate.ExecutionContract(),
			UpgradeContract:          c.upgradeContract,
			IsolationContract:        c.isolationContract,
			DbVersion:                virusscan.LocalVersion(c.workDir), // 落后即触发 CmdSignatureUpdate
			SignatureUpdateContract:  1,
			ProtectionStatusContract: 1,
			ProtectionStatus:         c.protectionStatusJSON(),
			ProcessActionContract:    1,
			IdentityContract:         1,
		}},
	}
}

// wrapAck 将 RptAck 包装为 Report
func (c *Client) wrapAck(a *pb.RptAck) *pb.Report {
	return &pb.Report{
		AgentId:  c.state.AgentID,
		ReportId: newUUID(),
		Ts:       time.Now().UnixMilli(),
		Payload:  &pb.Report_Ack{Ack: a},
	}
}

func (c *Client) noteReportReceipt(reportID string) {
	// Ordinary queue receipts are handled by queue.Receipt. They must not
	// evict confirmations for persistent upgrade outcomes on a busy host.
	if !strings.HasSuffix(reportID, upgradeAckSuffix) && !strings.HasSuffix(reportID, upgradeEventSuffix) {
		return
	}
	c.receiptAckMu.Lock()
	defer c.receiptAckMu.Unlock()
	if c.receiptAcked == nil {
		c.receiptAcked = make(map[string]struct{})
	}
	if len(c.receiptAcked) >= 4096 {
		clear(c.receiptAcked)
	}
	c.receiptAcked[reportID] = struct{}{}
}

func (c *Client) hasReportReceipt(reportID string) bool {
	if reportID == "" {
		return false
	}
	c.receiptAckMu.Lock()
	defer c.receiptAckMu.Unlock()
	_, ok := c.receiptAcked[reportID]
	return ok
}

func (c *Client) reconcileInterruptedCommands() {
	if c.dedup == nil {
		return
	}
	acks, err := c.dedup.ReconcileInterrupted(func(cmdID, kind string) bool {
		if kind == "agent_upgrade" {
			result, pending, err := upgrade.CommandState(c.workDir, cmdID)
			if err != nil || result != nil || pending {
				return true
			}
		}
		if kind == "protect_isolate_host" || kind == "protect_restore_isolation" {
			previous, err := isolation.CommandState(c.workDir, cmdID)
			if err != nil || previous != nil {
				return true
			}
		}
		return false
	}, func(digest string) string {
		if r, ok := virusscan.InstalledReceipt(c.workDir, digest); ok {
			return signatureMessage(r)
		}
		return ""
	})
	if err != nil {
		if c.log != nil {
			c.log.Error("核对中断的破坏性指令失败", "err", err)
		}
		return
	}
	for _, ack := range acks {
		r := c.wrapAck(ack)
		r.ReportId = "interrupted-" + ack.GetCmdId()
		c.persistReport(r)
	}
}

// handleCommand 指令处理：幂等去重（§3.2 + BKL-025 持久防重放）→ 执行 → 产出并持久保存 ACK
func (c *Client) handleCommand(cmd *pb.Command, sendCh chan<- *pb.Report, sctx context.Context) []*pb.RptAck {
	if cmd.GetCmdId() == "" {
		return nil
	}
	if len(cmd.GetCmdId()) > maxDedupCmdIDLen {
		return []*pb.RptAck{{CmdId: cmd.GetCmdId(), Stage: pb.RptAck_FAILED, Code: 1, Message: "invalid command id"}}
	}
	if action := cmd.GetProtectAction(); action != nil && (action.GetAction() == pb.CmdProtectAction_ISOLATE_HOST || action.GetAction() == pb.CmdProtectAction_RESTORE_ISOLATION) {
		previous, err := isolation.CommandState(c.workDir, cmd.GetCmdId())
		if err != nil {
			return []*pb.RptAck{{CmdId: cmd.GetCmdId(), Stage: pb.RptAck_FAILED, Code: 1, Message: err.Error()}}
		}
		if previous != nil {
			return []*pb.RptAck{isolationAck(*previous, cmd.GetCmdId())}
		}
	}
	if cmd.GetAgentUpgrade() != nil {
		result, pending, err := upgrade.CommandState(c.workDir, cmd.GetCmdId())
		if err != nil {
			return []*pb.RptAck{{CmdId: cmd.GetCmdId(), Stage: pb.RptAck_FAILED, Code: 1, Message: err.Error()}}
		}
		if result != nil {
			return []*pb.RptAck{upgradeAck(*result)}
		}
		if pending {
			return []*pb.RptAck{{CmdId: cmd.GetCmdId(), Stage: pb.RptAck_RECEIVED, Message: "upgrade startup or rollback pending"}}
		}
	}
	// 幂等：已处理过的指令直接重发上次 ACK
	if cmd.GetScapScan() != nil {
		previous, err := c.scapFinal(cmd.GetCmdId(), cmd.GetScapScan(), nil)
		if err != nil {
			return []*pb.RptAck{{CmdId: cmd.GetCmdId(), Stage: pb.RptAck_FAILED, Code: 1, Message: "SCAP 指令记录不可用或内容身份冲突"}}
		}
		if previous != nil {
			return []*pb.RptAck{previous}
		}
	}
	cls := classifyCommand(cmd)
	digest, err := commandDigest(cmd)
	if err != nil {
		return []*pb.RptAck{{CmdId: cmd.GetCmdId(), Stage: pb.RptAck_FAILED, Code: 1, Message: "invalid command payload"}}
	}
	legacyDigest, _ := legacyCommandDigest(cmd)
	referenceDigest, referenceCanonicalDigest := "", ""
	if rawReference := cmd.GetRetryReference(); len(rawReference) > 0 {
		reference := &pb.Command{}
		referenceErr := gproto.Unmarshal(rawReference, reference)
		if referenceErr != nil || reference.GetCmdId() != cmd.GetCmdId() ||
			!isVolatileLegacyKind(cls.kind) || classifyCommand(reference).kind != cls.kind || len(reference.GetRetryReference()) > 0 {
			return []*pb.RptAck{{CmdId: cmd.GetCmdId(), Stage: pb.RptAck_FAILED, Code: 1, Message: "invalid retry reference"}}
		}
		referenceDigest, _ = legacyCommandDigest(reference)
		referenceCanonicalDigest, _ = commandDigest(reference)
		// Keep the original credentials out of the execution path.
		cmd = gproto.Clone(cmd).(*pb.Command)
		cmd.RetryReference = nil
	}
	if prev, err := c.dedup.CheckOrBeginWithLegacy(cmd.GetCmdId(), cls, digest, legacyDigest, referenceDigest, referenceCanonicalDigest); err != nil {
		msg := "command_dedup_persistence_failed"
		if errors.Is(err, errCommandPayloadConflict) {
			msg = "command_id_payload_conflict"
		} else if errors.Is(err, errDedupCapacityExhausted) {
			msg = "command_dedup_capacity_exhausted"
		}
		if c.log != nil {
			c.log.Warn("指令去重检查拒绝执行", "cmd_id", cmd.GetCmdId(), "kind", cls.kind, "err", err)
		}
		return []*pb.RptAck{{CmdId: cmd.GetCmdId(), Stage: pb.RptAck_FAILED, Code: 1, Message: msg}}
	} else if prev != nil {
		return []*pb.RptAck{prev}
	}
	acks := c.executeCommand(cmd, sendCh, sctx)
	for _, a := range acks {
		if err := c.dedup.PutDurable(cmd.GetCmdId(), a); err != nil && c.log != nil {
			c.log.Error("持久化指令去重结果失败", "cmd_id", cmd.GetCmdId(), "stage", a.GetStage(), "err", err)
		}
	}
	return acks
}

// executeCommand 指令执行：proto Command 全部 11 种 payload 均真实处理，
// default 分支仅为 proto 未来扩展的防御性兜底
func (c *Client) executeCommand(cmd *pb.Command, sendCh chan<- *pb.Report, sctx context.Context) []*pb.RptAck {
	received := &pb.RptAck{CmdId: cmd.GetCmdId(), Stage: pb.RptAck_RECEIVED, Code: 0}
	switch p := cmd.GetPayload().(type) {
	case *pb.Command_PolicySync:
		targetVersion := p.PolicySync.GetPolicyVersion()
		if policy := p.PolicySync.GetPolicyJson(); policy != "" {
			if err := c.applyPolicyJson(policy, true, targetVersion); err != nil {
				c.log.Error("策略同步失败", "policy_version", targetVersion, "err", err)
				c.recordPolicyFailure(targetVersion, err)
				return []*pb.RptAck{received, {CmdId: cmd.GetCmdId(), Stage: pb.RptAck_FAILED, Code: 1,
					Message: "apply policy: " + err.Error()}}
			}
		}
		if p.PolicySync.GetPolicyJson() == "" && c.configStore != nil {
			data, _, _ := c.configStore.Policy()
			if err := c.configStore.SetPolicy(data, targetVersion); err != nil {
				c.recordPolicyFailure(targetVersion, err)
				return []*pb.RptAck{received, {CmdId: cmd.GetCmdId(), Stage: pb.RptAck_FAILED, Code: 1, Message: "persist policy version failed"}}
			}
		}
		c.recordPolicyApplied(targetVersion)
		if err := c.state.Save(c.workDir); err != nil {
			c.log.Error("策略版本持久化失败", "err", err)
		}
		c.log.Info("策略已同步", "policy_version", c.currentPolicyVersion())
		return []*pb.RptAck{received, {CmdId: cmd.GetCmdId(), Stage: pb.RptAck_DONE, Code: 0,
			Message: "policy version " + c.currentPolicyVersion()}}
	case *pb.Command_CollectNow:
		if !collector.ValidNames(p.CollectNow.GetCollectorNames()) {
			return []*pb.RptAck{received, {CmdId: cmd.GetCmdId(), Stage: pb.RptAck_FAILED, Code: 1, Message: "unsupported collector names"}}
		}
		if !c.beginBulk() {
			return c.resourceBusy(received)
		}
		names := append([]string(nil), p.CollectNow.GetCollectorNames()...)
		go func() {
			defer c.bulkBusy.Store(false)
			start := time.Now()
			sequence, err := reserveAssetSequence(c.workDir, c.state.AgentID)
			if err != nil {
				c.bulkBusy.Store(false)
				c.log.Error("资产顺序持久化失败，跳过采集", "err", err)
				ack := &pb.RptAck{CmdId: cmd.GetCmdId(), Stage: pb.RptAck_FAILED, Code: 1, Message: "asset sequence persistence failed"}
				c.dedup.Put(cmd.GetCmdId(), ack)
				c.pushReport(c.wrapAck(ack))
				return
			}
			snap := collector.SnapshotWithKubernetesNode(names, c.log, c.cfg.KubernetesNodeName)
			snap.Sequence = sequence
			c.lastCollectAt.Store(start.UnixNano())
			c.pushReport(&pb.Report{AgentId: c.state.AgentID, ReportId: newUUID(), Ts: time.Now().UnixMilli(), Payload: &pb.Report_Asset{Asset: snap}})
			ack := &pb.RptAck{CmdId: cmd.GetCmdId(), Stage: pb.RptAck_DONE, Message: fmt.Sprintf("collected sw=%d ports=%d accounts=%d disks=%d in %s", len(snap.GetSoftware()), len(snap.GetPorts()), len(snap.GetAccounts()), len(snap.GetDisks()), time.Since(start).Round(time.Millisecond))}
			c.dedup.Put(cmd.GetCmdId(), ack)
			c.pushReport(c.wrapAck(ack))
		}()
		return []*pb.RptAck{received, {CmdId: cmd.GetCmdId(), Stage: pb.RptAck_RUNNING, Message: "asset collection running"}}
	case *pb.Command_BaselineCheck:
		return c.executeBaselineCheck(p.BaselineCheck, received)
	case *pb.Command_ScapScan:
		return c.executeScapScan(sctx, p.ScapScan, received)
	case *pb.Command_EvidenceCollect:
		return c.executeEvidence(p.EvidenceCollect, received)
	case *pb.Command_VulnScan:
		return c.executeVulnScan(p.VulnScan, received)
	case *pb.Command_VirusScan:
		return c.executeVirusScan(p.VirusScan, received)
	case *pb.Command_VirusAction:
		return c.executeVirusAction(p.VirusAction, received, cmd.GetIssuedAt())
	case *pb.Command_SignatureUpdate:
		digest, err := commandDigest(cmd)
		if err != nil {
			return []*pb.RptAck{{CmdId: cmd.CmdId, Stage: pb.RptAck_FAILED, Code: 1, Message: "invalid signature command"}}
		}
		return c.executeSignatureUpdate(p.SignatureUpdate, received, sctx, digest)
	case *pb.Command_VulnFix:
		return c.executeVulnFix(p.VulnFix, received)
	case *pb.Command_WindowsUpdateScan:
		return c.executeWindowsUpdateScan(p.WindowsUpdateScan, received)
	case *pb.Command_ProtectAction:
		return c.executeProtectAction(p.ProtectAction, received)
	case *pb.Command_AgentUpgrade:
		if p.AgentUpgrade.GetExecutionContract() != 1 || c.upgradeContract != 1 {
			return []*pb.RptAck{received, {CmdId: cmd.GetCmdId(), Stage: pb.RptAck_FAILED, Code: 1, Message: "native upgrade watchdog contract 1 is required"}}
		}
		if !c.upgradeBusy.CompareAndSwap(false, true) {
			return []*pb.RptAck{received, {CmdId: cmd.GetCmdId(), Stage: pb.RptAck_FAILED, Code: 1, Message: "another upgrade is being prepared"}}
		}
		go func() {
			defer c.upgradeBusy.Store(false)
			message, err := upgrade.Apply(c.workDir, p.AgentUpgrade.GetDownloadUrl(), p.AgentUpgrade.GetSha256(), p.AgentUpgrade.GetVersion(), cmd.GetCmdId())
			ack := &pb.RptAck{CmdId: cmd.GetCmdId(), Stage: pb.RptAck_RECEIVED, Message: message}
			if err != nil {
				ack.Stage = pb.RptAck_FAILED
				ack.Code = 1
				ack.Message = err.Error()
			}
			c.dedup.Put(cmd.GetCmdId(), ack)
			c.pushReport(c.wrapAck(ack))
		}()
		return []*pb.RptAck{received}
	case *pb.Command_AgentControl:
		acks := []*pb.RptAck{received}
		done := func(msg string) *pb.RptAck {
			return &pb.RptAck{CmdId: cmd.GetCmdId(), Stage: pb.RptAck_DONE, Message: msg}
		}
		fail := func(msg string) *pb.RptAck {
			return &pb.RptAck{CmdId: cmd.GetCmdId(), Stage: pb.RptAck_FAILED, Code: 1, Message: msg}
		}
		switch p.AgentControl.GetAction() {
		case pb.CmdAgentControl_RESTART:
			if c.upgradeBusy.Load() || upgrade.Pending(c.workDir) {
				return []*pb.RptAck{received, fail("upgrade or rollback pending; restart is deferred until completion")}
			}
			doneAck := done("restarting")
			if err := c.dedup.PutDurable(cmd.GetCmdId(), doneAck); err != nil {
				return []*pb.RptAck{received, fail("persist restart deduplication failed")}
			}
			// ACK 与持久去重先落盘，再延迟自退出由 systemd/SCM 拉起（避免失联重推无限重启）
			go func() {
				time.Sleep(restartExitDelay)
				if c.log != nil {
					c.log.Info("收到 RESTART 指令，进程退出待服务管理器拉起")
				}
				exitProcess(0)
			}()
			acks = append(acks, doneAck)
		case pb.CmdAgentControl_PAUSE_COLLECT:
			c.collectPaused.Store(true)
			st := c.resources.State()
			st.At = time.Now()
			c.reportResourceState(st, "manual_pause_changed")
			c.pushMetrics(resourceMetricsWithPause(st, true))
			acks = append(acks, done("collect paused"))
		case pb.CmdAgentControl_RESUME_COLLECT:
			c.collectPaused.Store(false)
			st := c.resources.State()
			st.At = time.Now()
			c.reportResourceState(st, "manual_pause_changed")
			c.pushMetrics(resourceMetricsWithPause(st, false))
			acks = append(acks, done("collect resumed"))
		case pb.CmdAgentControl_ARM_UNINSTALL:
			tok := p.AgentControl.GetUninstallToken()
			if len(tok) < 8 {
				acks = append(acks, fail("invalid uninstall token"))
				break
			}
			c.state.UninstallToken = tok
			c.state.UninstallExpire = time.Now().Add(15 * time.Minute).Unix()
			if err := c.state.Save(c.workDir); err != nil {
				acks = append(acks, fail("persist token: "+err.Error()))
				break
			}
			c.log.Warn("卸载口令已布防（15 分钟内有效，一次性）")
			acks = append(acks, done("uninstall token armed, valid 15m"))
		case pb.CmdAgentControl_ROTATE_CERT:
			ack := c.executeRotateCert(sctx, cmd.GetCmdId(), p.AgentControl)
			acks = append(acks, ack)
		default:
			acks = append(acks, fail("unknown agent control action"))
		}
		return acks
	default:
		return []*pb.RptAck{received, {CmdId: cmd.GetCmdId(), Stage: pb.RptAck_FAILED, Code: 1,
			Message: fmt.Sprintf("cmd %T not implemented in M1", cmd.GetPayload())}}
	}
}

/* ==================== 勒索诱饵防护 ==================== */

// reportSecurityEvent persists guard events before delivery and waits for durable receipts.
func (c *Client) reportSecurityEvent(ev *pb.RptSecurityEvent) {
	c.pushReport(&pb.Report{
		AgentId:  c.state.AgentID,
		ReportId: newUUID(),
		Ts:       time.Now().UnixMilli(),
		Payload:  &pb.Report_SecurityEvent{SecurityEvent: ev},
	})
}

// executeProtectAction 安全处置指令：KILL_PROCESS（PID/路径）/ ISOLATE_HOST / RESTORE_ISOLATION
func (c *Client) executeProtectAction(pa *pb.CmdProtectAction, received *pb.RptAck) []*pb.RptAck {
	cmdID := received.GetCmdId()
	switch pa.GetAction() {
	case pb.CmdProtectAction_KILL_PROCESS:
		if pa.GetProcessActionContract() != 1 {
			return []*pb.RptAck{received, {CmdId: cmdID, Stage: pb.RptAck_FAILED, Code: 1,
				Message: "process_action_contract_required: contract 1 is required for manual process termination"}}
		}
		if pa.GetDispatchDeadlineUnixMs() <= 0 || nowUnixMilli() >= pa.GetDispatchDeadlineUnixMs() {
			return []*pb.RptAck{received, {CmdId: cmdID, Stage: pb.RptAck_FAILED, Code: 1,
				Message: "kill_command_expired: dispatch deadline passed before execution"}}
		}
		target := pa.GetTarget()
		var done bool
		var msg string
		pid, exePath, err := guard.ParseKillTarget(target)
		if err != nil {
			msg = err.Error()
		} else if pid > 0 {
			if pid == currentAgentPID() {
				msg = fmt.Sprintf("refusing to terminate current agent process pid %d", pid)
			} else if pa.GetProcessCreateTimeMs() <= 0 {
				msg = "process_instance_binding_required: process_create_time_ms must be positive"
			} else if err := killProcessInstance(pid, pa.GetProcessCreateTimeMs(), pa.GetProcessExe()); err != nil {
				msg = err.Error()
			} else {
				done = true
				msg = fmt.Sprintf("kill pid %d (create_time_ms=%d): true", pid, pa.GetProcessCreateTimeMs())
			}
		} else {
			if strings.TrimSpace(pa.GetProcessExe()) != "" && !guard.SameExecutablePath(pa.GetProcessExe(), exePath) {
				msg = fmt.Sprintf("process_exe_mismatch: target %q differs from bound %q", exePath, pa.GetProcessExe())
			} else {
				n := killProcessByPath(exePath)
				done = n > 0
				msg = fmt.Sprintf("kill by path %s: %d killed", exePath, n)
			}
		}
		stage, code := pb.RptAck_DONE, int32(0)
		if !done {
			stage, code = pb.RptAck_FAILED, 1
		}
		return []*pb.RptAck{received, {CmdId: cmdID, Stage: stage, Code: code, Message: msg}}
	case pb.CmdProtectAction_BLOCK_IP:
		if pa.GetDispatchDeadlineUnixMs() > 0 && nowUnixMilli() >= pa.GetDispatchDeadlineUnixMs() {
			return []*pb.RptAck{received, {CmdId: cmdID, Stage: pb.RptAck_FAILED, Code: 1,
				Message: "ip_block_command_expired: dispatch deadline passed before execution"}}
		}
		durSec := pa.GetDurationSec()
		if durSec == 0 {
			durSec = int64(guard.DefaultManualBlockDuration.Seconds())
		}
		ip, expires, err := c.getManualIPBlocker().Block(pa.GetTarget(), time.Duration(durSec)*time.Second, c.protectedManagementIPs())
		if err != nil {
			return []*pb.RptAck{received, {CmdId: cmdID, Stage: pb.RptAck_FAILED, Code: 1, Message: err.Error()}}
		}
		c.reportSecurityEvent(&pb.RptSecurityEvent{
			Type:        "manual_action",
			RuleId:      "manual-ip-block",
			RuleName:    "人工封禁 IP",
			Severity:    pb.Severity_SEV_INFO,
			ActionTaken: "blocked",
			Detail:      fmt.Sprintf(`{"cmd_id":%q,"ip":%q,"duration_sec":%d,"expires_at":%q,"reason":%q}`, cmdID, ip.String(), durSec, expires.UTC().Format(time.RFC3339), pa.GetReason()),
			EventTs:     nowUnixMilli(),
		})
		return []*pb.RptAck{received, {CmdId: cmdID, Stage: pb.RptAck_DONE,
			Message: fmt.Sprintf("blocked ip %s for %ds (until %s)", ip.String(), durSec, expires.UTC().Format(time.RFC3339))}}
	case pb.CmdProtectAction_UNBLOCK_IP:
		if pa.GetDispatchDeadlineUnixMs() > 0 && nowUnixMilli() >= pa.GetDispatchDeadlineUnixMs() {
			return []*pb.RptAck{received, {CmdId: cmdID, Stage: pb.RptAck_FAILED, Code: 1,
				Message: "ip_block_command_expired: dispatch deadline passed before execution"}}
		}
		ip, existed, err := c.getManualIPBlocker().Unblock(pa.GetTarget(), c.protectedManagementIPs())
		if err != nil {
			return []*pb.RptAck{received, {CmdId: cmdID, Stage: pb.RptAck_FAILED, Code: 1, Message: err.Error()}}
		}
		c.reportSecurityEvent(&pb.RptSecurityEvent{
			Type:        "manual_action",
			RuleId:      "manual-ip-block",
			RuleName:    "人工解封 IP",
			Severity:    pb.Severity_SEV_INFO,
			ActionTaken: "unblocked",
			Detail:      fmt.Sprintf(`{"cmd_id":%q,"ip":%q,"was_active":%t,"reason":%q}`, cmdID, ip.String(), existed, pa.GetReason()),
			EventTs:     nowUnixMilli(),
		})
		msg := fmt.Sprintf("unblocked ip %s", ip.String())
		if !existed {
			msg = fmt.Sprintf("ip %s was not actively blocked; cleanup verified", ip.String())
		}
		return []*pb.RptAck{received, {CmdId: cmdID, Stage: pb.RptAck_DONE, Message: msg}}
	case pb.CmdProtectAction_ISOLATE_HOST:
		if c.isolationContract != 1 || pa.GetIsolationContract() != 1 {
			return []*pb.RptAck{received, {CmdId: cmdID, Stage: pb.RptAck_FAILED, Code: 1, Message: "native isolation lease contract 1 is required"}}
		}
		if err := isolation.Begin(c.workDir, c.cfg.ServerAddr, cmdID, pa.GetReason()); err != nil {
			return []*pb.RptAck{received, {CmdId: cmdID, Stage: pb.RptAck_FAILED, Code: 1, Message: err.Error()}}
		}
		return []*pb.RptAck{received}
	case pb.CmdProtectAction_RESTORE_ISOLATION:
		if _, err := isolation.Current(c.workDir); err == nil {
			if err := isolation.Restore(c.workDir, cmdID); err != nil {
				return []*pb.RptAck{received, {CmdId: cmdID, Stage: pb.RptAck_FAILED, Code: 1, Message: err.Error()}}
			}
			l, err := isolation.Current(c.workDir)
			if err == nil && l.Phase != "finished" {
				return []*pb.RptAck{received}
			}
		} else if err := c.grd.RestoreIsolation(); err != nil {
			return []*pb.RptAck{received, {CmdId: cmdID, Stage: pb.RptAck_FAILED, Code: 1, Message: err.Error()}}
		}
		return []*pb.RptAck{received, {CmdId: cmdID, Stage: pb.RptAck_DONE, Message: "isolation withdrawn"}}
	default:
		return []*pb.RptAck{received, {CmdId: cmdID, Stage: pb.RptAck_FAILED, Code: 1,
			Message: fmt.Sprintf("protect action %v not implemented", pa.GetAction())}}
	}
}

func (c *Client) getManualIPBlocker() *guard.ManualIPBlocker {
	c.manualIPMu.Lock()
	defer c.manualIPMu.Unlock()
	if c.manualIPBlocker == nil {
		c.manualIPBlocker = guard.NewManualIPBlocker()
	}
	return c.manualIPBlocker
}

func (c *Client) protectedManagementIPs() []netip.Addr {
	if c.cfg == nil || strings.TrimSpace(c.cfg.ServerAddr) == "" {
		return nil
	}
	host := strings.TrimSpace(c.cfg.ServerAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr.Unmap()}
	}
	return nil
}

/* ==================== 基线核查 ==================== */

// executeBaselineCheck 基线核查指令：核查耗时可能达分钟级（cmd_output 逐项执行），
// 不能阻塞指令接收循环 —— 立即回 RECEIVED+RUNNING，goroutine 执行完成后经
// pendingReports 上报结果与终态 ACK（断线期间阻塞缓冲，重连后补发）。
func (c *Client) executeBaselineCheck(bc *pb.CmdBaselineCheck, received *pb.RptAck) []*pb.RptAck {
	cmdID := received.GetCmdId()
	if !c.beginBulk() {
		return c.resourceBusy(received)
	}
	if !c.baselineBusy.CompareAndSwap(false, true) {
		c.bulkBusy.Store(false)
		return []*pb.RptAck{received, {CmdId: cmdID, Stage: pb.RptAck_FAILED, Code: 2,
			Message: "已有基线核查任务执行中，请稍后重试"}}
	}
	running := &pb.RptAck{CmdId: cmdID, Stage: pb.RptAck_RUNNING, Code: 0,
		Message: fmt.Sprintf("baseline task %s running, %d items", bc.GetTaskId(), len(bc.GetItems()))}
	go func() {
		defer c.baselineBusy.Store(false)
		defer c.bulkBusy.Store(false)
		start := time.Now()
		result := baseline.RunWithRuntime(bc.GetTaskId(), bc.GetItems(), c.log, c.baselineRuntime())
		failed := 0
		for _, it := range result.GetItems() {
			if !it.GetPassed() {
				failed++
			}
		}
		stage, code, msg := pb.RptAck_DONE, int32(0),
			fmt.Sprintf("baseline task %s: %d items, %d failed, in %s",
				bc.GetTaskId(), len(result.GetItems()), failed, time.Since(start).Round(time.Millisecond))
		if len(result.GetItems()) == 0 {
			stage, code, msg = pb.RptAck_FAILED, int32(1), "baseline task "+bc.GetTaskId()+": no items"
		}
		finalAck := &pb.RptAck{CmdId: cmdID, Stage: stage, Code: code, Message: msg}
		// 终态 ACK 先落 dedup：若期间服务端重推指令可直接回终态，不重复执行
		c.dedup.Put(cmdID, finalAck)
		c.pushReport(&pb.Report{
			AgentId:  c.state.AgentID,
			ReportId: newUUID(),
			Ts:       time.Now().UnixMilli(),
			Payload:  &pb.Report_BaselineResult{BaselineResult: result},
		})
		c.pushReport(c.wrapAck(finalAck))
		c.log.Info("基线核查完成", "task", bc.GetTaskId(), "failed", failed)
	}()
	return []*pb.RptAck{received, running}
}

/* ==================== 安全扫描（弱口令/端口服务） ==================== */

// executeVulnScan 安全扫描指令：弱口令字典比对为 CPU 密集（shadow × top100），
// 与基线核查同模式异步执行 —— 立即回 RECEIVED+RUNNING，完成后上报结果与终态 ACK。
func (c *Client) executeVulnScan(vs *pb.CmdVulnScan, received *pb.RptAck) []*pb.RptAck {
	cmdID := received.GetCmdId()
	if vs.GetExecutionContract() != 1 || vs.GetIncludeWeakPassword() && vs.GetWeakDictionaryVersion() != scan.DictionaryVersion {
		return []*pb.RptAck{received, {CmdId: cmdID, Stage: pb.RptAck_FAILED, Code: 1, Message: "不支持的安全扫描契约或字典版本，请更新平台和 Agent"}}
	}
	if !c.beginBulk() {
		return c.resourceBusy(received)
	}
	if !c.scanBusy.CompareAndSwap(false, true) {
		c.bulkBusy.Store(false)
		return []*pb.RptAck{received, {CmdId: cmdID, Stage: pb.RptAck_FAILED, Code: 2,
			Message: "已有扫描任务执行中，请稍后重试"}}
	}
	running := &pb.RptAck{CmdId: cmdID, Stage: pb.RptAck_RUNNING, Code: 0,
		Message: fmt.Sprintf("scan task %s running (weak_pwd=%v port_service=%v)",
			vs.GetTaskId(), vs.GetIncludeWeakPassword(), vs.GetIncludePortService())}
	go func() {
		defer c.scanBusy.Store(false)
		defer c.bulkBusy.Store(false)
		start := time.Now()
		defer c.resources.BeginScan()()
		result := scan.RunWithPacer(vs.GetTaskId(), vs.GetIncludeWeakPassword(), vs.GetIncludePortService(), c.log, func(ctx context.Context) error {
			timer := time.NewTimer(c.resources.Interval(20 * time.Millisecond))
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-timer.C:
				return nil
			}
		})
		result.CommandId = cmdID
		finalAck := &pb.RptAck{CmdId: cmdID, Stage: pb.RptAck_DONE, Code: 0,
			Message: fmt.Sprintf("scan task %s: weak_pwd=%d port_service=%d in %s",
				vs.GetTaskId(), len(result.GetWeakPasswords()), len(result.GetPortServices()),
				time.Since(start).Round(time.Millisecond))}
		if status := result.GetWeakPasswordCoverage().GetStatus(); status != "complete" && status != "not_requested" || result.GetPortStatus() == "failed" {
			finalAck.Stage, finalAck.Code, finalAck.Message = pb.RptAck_FAILED, 1, "安全扫描未完整完成，请查看逐主机覆盖结果"
		}
		// 终态 ACK 先落 dedup：服务端重推指令时直接回终态，不重复扫描
		c.dedup.Put(cmdID, finalAck)
		c.pushReport(&pb.Report{
			AgentId:  c.state.AgentID,
			ReportId: newUUID(),
			Ts:       time.Now().UnixMilli(),
			Payload:  &pb.Report_ScanResult{ScanResult: result},
		})
		c.pushReport(c.wrapAck(finalAck))
		c.log.Info("安全扫描完成", "task", vs.GetTaskId(),
			"weak_pwd", len(result.GetWeakPasswords()), "port_service", len(result.GetPortServices()))
	}()
	return []*pb.RptAck{received, running}
}

/* ==================== 病毒查杀 ==================== */

// executeVirusScan 病毒扫描指令：全盘遍历分钟~小时级，异步执行（同基线核查模式）。
// 检出默认隔离（docs/05 §1.4），结果经 pendingReports 上报 + 终态 ACK。
func (c *Client) executeVirusScan(vs *pb.CmdVirusScan, received *pb.RptAck) []*pb.RptAck {
	cmdID := received.GetCmdId()
	if !c.beginBulk() {
		return c.resourceBusy(received)
	}
	if !c.virusBusy.CompareAndSwap(false, true) {
		c.bulkBusy.Store(false)
		return []*pb.RptAck{received, {CmdId: cmdID, Stage: pb.RptAck_FAILED, Code: 2,
			Message: "已有病毒扫描任务执行中，请稍后重试"}}
	}
	running := &pb.RptAck{CmdId: cmdID, Stage: pb.RptAck_RUNNING, Code: 0,
		Message: fmt.Sprintf("virus task %s running (mode=%s paths=%d sigdb=%s)",
			vs.GetTaskId(), vs.GetMode().String(), len(vs.GetPaths()), virusscan.LocalVersion(c.workDir))}
	go func() {
		defer c.virusBusy.Store(false)
		defer c.bulkBusy.Store(false)
		defer c.resources.BeginScan()()
		start := time.Now()
		engine := c.newVirusEngine()
		result := engine.ScanCommand(context.Background(), vs, c.workDir)
		stage, code, msg := pb.RptAck_DONE, int32(0),
			fmt.Sprintf("virus task %s: files=%d findings=%d quarantined=%d in %s",
				vs.GetTaskId(), result.GetFilesScanned(), len(result.GetFindings()),
				countAction(result, "quarantined"), time.Since(start).Round(time.Millisecond))
		if result.GetStatus() != pb.RptVirusResult_COMPLETE {
			stage, code, msg = pb.RptAck_FAILED, int32(1),
				"virus task "+vs.GetTaskId()+": 扫描未完整完成，请查看覆盖和错误证据"
		}
		finalAck := &pb.RptAck{CmdId: cmdID, Stage: stage, Code: code, Message: msg}
		c.dedup.Put(cmdID, finalAck)
		c.pushReport(&pb.Report{
			AgentId:  c.state.AgentID,
			ReportId: newUUID(),
			Ts:       time.Now().UnixMilli(),
			Payload:  &pb.Report_VirusResult{VirusResult: result},
		})
		c.pushReport(c.wrapAck(finalAck))
		c.log.Info("病毒扫描完成", "task", vs.GetTaskId(),
			"files", result.GetFilesScanned(), "findings", len(result.GetFindings()))
	}()
	return []*pb.RptAck{received, running}
}

// executeVirusAction runs a bounded asynchronous batch and reports each target.
func (c *Client) executeVirusAction(va *pb.CmdVirusAction, received *pb.RptAck, issuedAt int64) []*pb.RptAck {
	cmdID := received.GetCmdId()
	if issuedAt < time.Now().Add(-15*time.Minute).UnixMilli() || issuedAt > time.Now().Add(5*time.Minute).UnixMilli() || va.GetExecutionContract() != 2 || len(va.GetTargets()) == 0 || len(va.GetTargets()) > 32 || va.GetAction() == pb.CmdVirusAction_UNKNOWN || va.GetAction() == pb.CmdVirusAction_WHITELIST {
		return []*pb.RptAck{received, {CmdId: cmdID, Stage: pb.RptAck_FAILED, Code: 1, Message: "digest-bound execution contract 2 and 1-32 targets required"}}
	}
	running := &pb.RptAck{CmdId: cmdID, Stage: pb.RptAck_RUNNING}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		q := virusscan.NewQuarantine(c.workDir)
		receipts := make([]map[string]any, 0, len(va.GetTargets()))
		failed := false
		for _, target := range va.GetTargets() {
			var err error
			id := target.GetQuarantineId()
			if target.GetFindingId() == "" {
				err = fmt.Errorf("missing finding identity")
			} else {
				switch va.GetAction() {
				case pb.CmdVirusAction_QUARANTINE:
					id, err = q.QuarantineExpected(ctx, target.GetPath(), target.GetSha256())
				case pb.CmdVirusAction_DELETE:
					id, err = q.DeleteExpectedWithID(ctx, target.GetPath(), id, target.GetSha256())
				case pb.CmdVirusAction_RESTORE:
					err = q.RestoreExpected(ctx, target.GetPath(), id, target.GetSha256())
				default:
					err = fmt.Errorf("unsupported action")
				}
			}
			code := ""
			if err != nil {
				failed = true
				code = virusscan.ActionErrorCode(err)
				if c.log != nil {
					c.log.Warn("病毒处置失败", "path", target.GetPath(), "code", code, "err", err)
				}
			}
			receipts = append(receipts, map[string]any{"finding_id": target.GetFindingId(), "success": err == nil, "quarantine_id": id, "error": code})
		}
		body, _ := json.Marshal(map[string]any{"virus_action_contract": 2, "results": receipts})
		stage, code := pb.RptAck_DONE, int32(0)
		if failed {
			stage, code = pb.RptAck_FAILED, 1
		}
		ack := &pb.RptAck{CmdId: cmdID, Stage: stage, Code: code, Message: string(body)}
		c.dedup.Put(cmdID, ack)
		c.pushReport(c.wrapAck(ack))
	}()
	return []*pb.RptAck{received, running}
}

func signatureMessage(receipt virusscan.UpdateReceipt) string {
	if receipt.Mode == "legacy" {
		return "updated to " + receipt.Version
	}
	encoded, _ := json.Marshal(receipt)
	return string(encoded)
}

// executeSignatureUpdate verifies the installed bytes even for same-version commands.
func (c *Client) executeSignatureUpdate(su *pb.CmdSignatureUpdate, received *pb.RptAck, sctx context.Context, digest string) []*pb.RptAck {
	cmdID := received.GetCmdId()
	if !c.sigBusy.CompareAndSwap(false, true) {
		return []*pb.RptAck{received, {CmdId: cmdID, Stage: pb.RptAck_FAILED, Code: 2,
			Message: "特征库更新进行中"}}
	}
	running := &pb.RptAck{CmdId: cmdID, Stage: pb.RptAck_RUNNING, Code: 0,
		Message: "downloading " + su.GetDbVersion()}
	go func() {
		defer c.sigBusy.Store(false)
		var err error
		var receipt virusscan.UpdateReceipt
		spec := virusscan.UpdateSpec{
			Version: su.GetDbVersion(), URL: su.GetDownloadUrl(), SHA256: su.GetSha256(),
			DeltaURL: su.GetDeltaUrl(), DeltaSHA256: su.GetDeltaSha256(),
			BaseVersion: su.GetBaseVersion(), BaseContent: su.GetBaseContentSha256(),
			Content: su.GetContentSha256(), CommandDigest: digest,
		}
		switch su.GetUpdateContract() {
		case 0:
			receipt, err = virusscan.UpdateLegacy(sctx, c.workDir, spec)
		case 1:
			receipt, err = virusscan.UpdateRelease(sctx, c.workDir, spec)
		default:
			err = fmt.Errorf("unsupported signature update contract")
		}
		stage, code, msg := pb.RptAck_DONE, int32(0), signatureMessage(receipt)
		if su.GetUpdateContract() == 0 && receipt.Mode == "already-current" {
			msg = "already at " + su.GetDbVersion()
		}
		if err != nil {
			stage, code, msg = pb.RptAck_FAILED, int32(1), "update failed: "+err.Error()
			c.log.Error("特征库更新失败", "target", su.GetDbVersion(), "err", err)
		}
		finalAck := &pb.RptAck{CmdId: cmdID, Stage: stage, Code: code, Message: msg}
		c.dedup.Put(cmdID, finalAck)
		c.pushReport(c.wrapAck(finalAck))
	}()
	return []*pb.RptAck{received, running}
}

// countAction 统计指定处置动作的 finding 数
func countAction(r *pb.RptVirusResult, action string) int {
	n := 0
	for _, f := range r.GetFindings() {
		if f.GetActionTaken() == action {
			n++
		}
	}
	return n
}

/* ==================== 配置类一键修复 ==================== */

// executeVulnFix 配置修复指令：文件写入 + 可能的服务操作，异步执行（同基线核查模式），
// 完成后上报 RptFixResult 与终态 ACK。单项失败自动回滚，不影响其余项。
func (c *Client) executeVulnFix(vf *pb.CmdVulnFix, received *pb.RptAck) []*pb.RptAck {
	cmdID := received.GetCmdId()
	if !c.fixBusy.CompareAndSwap(false, true) {
		return []*pb.RptAck{received, {CmdId: cmdID, Stage: pb.RptAck_FAILED, Code: 2,
			Message: "已有修复任务执行中，请稍后重试"}}
	}
	running := &pb.RptAck{CmdId: cmdID, Stage: pb.RptAck_RUNNING, Code: 0,
		Message: fmt.Sprintf("fix task %s running, %d items", vf.GetTaskId(), len(vf.GetFixes()))}
	go func() {
		defer c.fixBusy.Store(false)
		start := time.Now()
		result := runVulnFix(vf.GetTaskId(), vf.GetFixes(), c.workDir, c.log)
		var failed, rolled int
		for _, r := range result.GetResults() {
			if !r.GetSuccess() {
				failed++
				if r.GetRolledBack() {
					rolled++
				}
			}
		}
		stage, code := pb.RptAck_DONE, int32(0)
		if len(result.GetResults()) == 0 {
			stage, code = pb.RptAck_FAILED, int32(1)
		}
		finalAck := &pb.RptAck{CmdId: cmdID, Stage: stage, Code: code,
			Message: fmt.Sprintf("fix task %s: %d items, %d failed (%d rolled back), in %s",
				vf.GetTaskId(), len(result.GetResults()), failed, rolled,
				time.Since(start).Round(time.Millisecond))}
		c.dedup.Put(cmdID, finalAck)
		c.pushReport(&pb.Report{
			AgentId:  c.state.AgentID,
			ReportId: newUUID(),
			Ts:       time.Now().UnixMilli(),
			Payload:  &pb.Report_FixResult{FixResult: result},
		})
		c.pushReport(c.wrapAck(finalAck))
		c.log.Info("配置修复完成", "task", vf.GetTaskId(), "failed", failed, "rolled_back", rolled)
	}()
	return []*pb.RptAck{received, running}
}

func (c *Client) pushReport(r *pb.Report) {
	if r.GetMetrics() == nil && !isTransient(r) {
		if !r.Reliable && !c.persistReport(r) {
			return
		}
		// A terminal ACK must follow the result it completes. Sending it directly
		// could mark a server task failed before its durable result is received.
		return
	}
	c.reportMu.Lock()
	defer c.reportMu.Unlock()
	if c.channelActive {
		select {
		case c.pendingReports <- r:
		default:
		}
	}
}

// Disconnect after the sender stops, then persist anything it did not consume.
func (c *Client) setChannelActive(active bool) {
	if !active && c.queue != nil {
		c.queue.Release()
	}
	c.reportMu.Lock()
	defer c.reportMu.Unlock()
	c.channelActive = active
	if active {
		c.receiptsSupported.Store(false)
		c.channelSession++
		c.channelSend, c.channelReceive = time.Time{}, time.Time{}
	}
	if active {
		return
	}
	for {
		select {
		case r := <-c.pendingReports:
			if r.GetMetrics() == nil && !isTransient(r) {
				c.persistReport(r)
			}
		default:
			return
		}
	}
}

func (c *Client) persistReport(r *pb.Report) bool {
	if r.Reliable {
		return true
	}
	r.Reliable = true
	if err := c.queue.Push(r); err != nil {
		r.Reliable = false
		if c.log != nil {
			stats := c.queue.Stats()
			c.log.Error("业务上报入离线队列失败", "err", err, "queue_bytes", stats.Bytes, "capacity_rejected", stats.CapacityRejected)
		}
		return false
	}
	return true
}

/* ==================== 资产采集 ==================== */

// minCollectGap 两次全量采集的最小间隔（防连接抖动触发重复采集）
const minCollectGap = 10 * time.Minute

// collectLoop 周期采集：定时全量 + triggerCollect 即时触发；产物经 pendingReports 由活跃连接发出
func (c *Client) collectLoop(ctx context.Context) {
	// 启动延迟：给首个连接留出建立时间，避免首采产物在断线期占满缓冲
	initialAt := time.Now().Add(15 * time.Second)
	nextAttempt := initialAt
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if time.Now().Before(nextAttempt) {
				continue
			}
			last := c.lastCollectAt.Load()
			if last == 0 && time.Now().After(initialAt) || last != 0 && time.Since(time.Unix(0, last)) >= c.resources.Interval(c.cfg.CollectInterval) {
				c.triggerCollect(nil)
				nextAttempt = time.Now().Add(time.Minute)
			}
		case names := <-c.collectTrigger:
			if c.collectPaused.Load() {
				c.log.Info("采集已暂停（CmdAgentControl.PAUSE_COLLECT），跳过本轮")
				continue
			}
			if !c.beginBulk() {
				continue
			}
			start := time.Now()
			sequence, err := reserveAssetSequence(c.workDir, c.state.AgentID)
			if err != nil {
				c.bulkBusy.Store(false)
				c.log.Error("资产顺序持久化失败，跳过采集", "err", err)
				continue
			}
			snap := collector.SnapshotWithKubernetesNode(names, c.log, c.cfg.KubernetesNodeName)
			snap.Sequence = sequence
			c.bulkBusy.Store(false)
			c.lastCollectAt.Store(start.UnixNano())
			c.pushReport(&pb.Report{
				AgentId:  c.state.AgentID,
				ReportId: newUUID(),
				Ts:       time.Now().UnixMilli(),
				Payload:  &pb.Report_Asset{Asset: snap},
			})
		}
	}
}

// triggerCollect 非阻塞触发采集（空 names = 全部）；距上次采集不足 minCollectGap 时跳过
func (c *Client) triggerCollect(names []string) {
	if last := c.lastCollectAt.Load(); last != 0 && time.Since(time.Unix(0, last)) < c.resources.Interval(minCollectGap) {
		return
	}
	select {
	case c.collectTrigger <- names:
	default:
	}
}

/* ==================== 指标 / 日志采集 ==================== */

// metricsLoop 指标采集（docs/03 §3.1）：快组 10s / 慢组 60s。
// 指标为可丢弃数据：缓冲满直接丢（不入离线队列，断网期指标不保全，安全事件才保全）。
func (c *Client) metricsLoop(ctx context.Context) {
	fast := time.NewTicker(10 * time.Second)
	slow := time.NewTicker(60 * time.Second)
	defer fast.Stop()
	defer slow.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-fast.C:
			c.pushMetrics(sysmetrics.CollectFast(c.log))
			fast.Reset(c.resources.Interval(10 * time.Second))
		case <-slow.C:
			c.pushMetrics(sysmetrics.CollectSlow(c.log))
			slow.Reset(c.resources.Interval(60 * time.Second))
		}
	}
}

func (c *Client) pushMetrics(samples []*pb.MetricSample) {
	if len(samples) == 0 {
		return
	}
	r := &pb.Report{
		AgentId:  c.state.AgentID,
		ReportId: newUUID(),
		Ts:       time.Now().UnixMilli(),
		Payload:  &pb.Report_Metrics{Metrics: &pb.RptMetricsBatch{Samples: samples}},
	}
	select {
	case c.pendingReports <- r:
	default: // 缓冲满：丢弃本轮指标（可再生的低价值数据），计数可观测
		c.metricsDropped.Add(1)
	}
}

// logLoop 登录/安全日志采集（docs/04 §2）：Agent 侧批量攒行 → RptLogBatch。
// 日志含入侵检测线索，经 pushReport 走离线队列保全路径。
func (c *Client) logLoop(ctx context.Context) {
	lc := logcollect.New(c.workDir, c.log, func(source string, lines []*pb.LogLine) bool {
		if !c.queueLogBatch(source, lines) {
			return false
		}
		// Both fixed Linux authentication sources retain the existing guard input.
		if source == "auth.log" {
			source = "secure"
		}
		c.grd.ObserveLoginLogs(source, lines)
		return true
	})
	lc.SetStatusHandler(func(source, path, status string) {
		if c.grd != nil {
			c.grd.ObserveLoginSourceStatus(source, path, status)
		}
	})
	lc.Run(ctx)
}

// Log cursors advance only after successful local spool admission. Reports are
// removed only after a durable server receipt; queue retention and capacity still apply.
func (c *Client) queueLogBatch(source string, lines []*pb.LogLine) bool {
	if err := c.queue.Push(&pb.Report{AgentId: c.state.AgentID, ReportId: newUUID(), Ts: time.Now().UnixMilli(),
		Payload: &pb.Report_LogBatch{LogBatch: &pb.RptLogBatch{Source: source, Lines: lines}}}); err != nil {
		if c.log != nil {
			stats := c.queue.Stats()
			c.log.Error("raw log spool admission failed", "err", err, "queue_bytes", stats.Bytes, "capacity_rejected", stats.CapacityRejected)
		}
		return false
	}
	return true
}

func (c *Client) setReconnect(fn func()) {
	c.reconnectMu.Lock()
	c.reconnectFn = fn
	c.reconnectMu.Unlock()
}

func (c *Client) triggerReconnect() {
	c.reconnectMu.Lock()
	fn := c.reconnectFn
	c.reconnectMu.Unlock()
	if fn != nil {
		fn()
	}
}

func (c *Client) executeRotateCert(ctx context.Context, cmdID string, ctrl *pb.CmdAgentControl) *pb.RptAck {
	fail := func(msg string) *pb.RptAck {
		return &pb.RptAck{CmdId: cmdID, Stage: pb.RptAck_FAILED, Code: 1, Message: msg}
	}
	rotationID := strings.TrimSpace(ctrl.GetRotationId())
	if rotationID == "" || len(rotationID) > 64 {
		return fail("cert_rotation_invalid: missing rotation_id")
	}
	deadline := ctrl.GetDispatchDeadlineUnixMs()
	if deadline <= 0 || nowUnixMilli() >= deadline {
		return fail("cert_rotation_expired: dispatch deadline passed")
	}
	c.rotateCertLock.Lock()
	defer c.rotateCertLock.Unlock()

	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fail("generate_key_failed: " + err.Error())
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		return fail("encode_key_failed: " + err.Error())
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: c.state.AgentID},
	}, privKey)
	if err != nil {
		return fail("create_csr_failed: " + err.Error())
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})

	renewFn := c.renewCertFn
	if renewFn == nil {
		renewFn = c.callRenewCert
	}
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	resp, err := renewFn(rctx, &pb.RenewCertRequest{
		AgentId:    c.state.AgentID,
		RotationId: rotationID,
		CsrPem:     csrPEM,
		Nonce:      identity.Nonce(),
	})
	if err != nil {
		return fail("renew_cert_rpc_failed: " + err.Error())
	}
	if resp.GetAgentId() != c.state.AgentID {
		return fail("renew_cert_agent_mismatch")
	}
	block, _ := pem.Decode(resp.GetClientCert())
	if block == nil {
		return fail("renew_cert_invalid_pem")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || leaf.Subject.CommonName != c.state.AgentID {
		return fail("renew_cert_subject_mismatch")
	}
	if err := saveCertsAtomic(c.workDir, resp.GetClientCert(), keyPEM, []byte(resp.GetCaCert())); err != nil {
		return fail("persist_rotated_cert_failed: " + err.Error())
	}
	doneAck := &pb.RptAck{
		CmdId:   cmdID,
		Stage:   pb.RptAck_DONE,
		Message: "cert rotated: serial=" + resp.GetCertSerial(),
	}
	if err := c.dedup.PutDurable(cmdID, doneAck); err != nil && c.log != nil {
		c.log.Error("持久化换证结果失败", "cmd_id", cmdID, "err", err)
	}
	if c.log != nil {
		c.log.Info("在线换证已完成，准备以新证书重连", "agent_id", c.state.AgentID, "rotation_id", rotationID, "serial", resp.GetCertSerial())
	}
	go func() {
		time.Sleep(150 * time.Millisecond)
		c.triggerReconnect()
	}()
	return doneAck
}

func (c *Client) callRenewCert(ctx context.Context, req *pb.RenewCertRequest) (*pb.RenewCertResponse, error) {
	tlsCfg, err := c.mtlsConfig()
	if err != nil {
		return nil, fmt.Errorf("加载 mTLS 材料: %w", err)
	}
	conn, err := grpc.NewClient(c.cfg.ServerAddr,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return pb.NewEnrollServiceClient(conn).RenewCert(ctx, req)
}

/* ==================== TLS ==================== */

// mtlsConfig 加载证书构建 mTLS 客户端 TLS 配置（CN=agent_id）
func (c *Client) mtlsConfig() (*tls.Config, error) {
	certPath, keyPath, caPath := certPaths(c.workDir)
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("加载客户端证书: %w", err)
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("加载平台 CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("平台 CA 证书解析失败")
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		ServerName:   c.cfg.ServerNameOverride,
		MinVersion:   tls.VersionTLS12,
	}, nil
}

/* ==================== 工具 ==================== */

// Only live state and intermediate ACKs are transient; terminal ACKs are durable.
func isTransient(r *pb.Report) bool {
	switch r.GetPayload().(type) {
	case *pb.Report_Ack:
		return r.GetAck().GetStage() != pb.RptAck_DONE && r.GetAck().GetStage() != pb.RptAck_FAILED
	case *pb.Report_Heartbeat, *pb.Report_IsolationState:
		return true
	}
	return false
}

// jitter 退避加 ±20% 抖动（协议设计 §5）
func jitter(d time.Duration) time.Duration {
	n, err := rand.Int(rand.Reader, big.NewInt(41)) // 0..40
	if err != nil {
		return d
	}
	delta := time.Duration(float64(d) * 0.2 * (float64(n.Int64()) - 20) / 20)
	return d + delta
}

// newUUID v4
func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func (c *Client) currentPolicyVersion() string {
	c.policyMu.Lock()
	defer c.policyMu.Unlock()
	if c.state == nil {
		return ""
	}
	return c.state.PolicyVersion
}

func (c *Client) recordPolicyApplied(version string) {
	c.policyMu.Lock()
	defer c.policyMu.Unlock()
	if c.state != nil {
		c.state.PolicyVersion = version
	}
	c.policyApplyState = "applied"
	c.policyApplyVersion = version
	c.policyApplyError = ""
	c.policyApplyAt = time.Now().UnixMilli()
}

func (c *Client) recordPolicyFailure(version string, err error) {
	c.policyMu.Lock()
	defer c.policyMu.Unlock()
	c.policyApplyState = "failed"
	c.policyApplyVersion = version
	c.policyApplyError = sanitizePolicyApplyError(err)
	c.policyApplyAt = time.Now().UnixMilli()
}

func sanitizePolicyApplyError(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	var b strings.Builder
	b.Grow(min(len(msg), 128))
	for _, r := range msg {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			b.WriteByte(' ')
		} else if r <= 0x7e {
			b.WriteRune(r)
		} else {
			b.WriteByte('?')
		}
		if b.Len() >= 128 {
			break
		}
	}
	out := strings.TrimSpace(b.String())
	if len(out) > 128 {
		out = out[:128]
	}
	return out
}

func (c *Client) protectionStatus() guard.ProtectionStatusSnapshot {
	var snap guard.ProtectionStatusSnapshot
	if c.grd != nil {
		snap = c.grd.ProtectionStatus()
	} else {
		snap = guard.ProtectionStatusSnapshot{
			ObservedAt: time.Now().UnixMilli(),
			Engines:    map[string]guard.EngineRuntimeReport{},
		}
	}
	c.policyMu.Lock()
	if c.state != nil {
		snap.PolicyVersion = c.state.PolicyVersion
	}
	if c.policyApplyState != "" {
		snap.ApplyState = c.policyApplyState
	} else {
		snap.ApplyState = "default"
	}
	snap.ApplyVersion = c.policyApplyVersion
	snap.ApplyError = c.policyApplyError
	snap.ApplyAt = c.policyApplyAt
	c.policyMu.Unlock()
	return snap
}

func (c *Client) protectionStatusJSON() string {
	snap := c.protectionStatus()
	raw, err := json.Marshal(snap)
	if err != nil {
		return "{}"
	}
	if len(raw) <= 8192 {
		return string(raw)
	}
	for k, rep := range snap.Engines {
		if len(rep.ActiveRuleIDs) > 8 {
			rep.ActiveRuleIDs = rep.ActiveRuleIDs[:8]
			rep.RuleActions = filterRuleMap(rep.RuleActions, rep.ActiveRuleIDs)
			rep.RuleStates = filterRuleMap(rep.RuleStates, rep.ActiveRuleIDs)
			snap.Engines[k] = rep
		}
	}
	if trimmed, err := json.Marshal(snap); err == nil && len(trimmed) <= 8192 {
		return string(trimmed)
	}
	for k, rep := range snap.Engines {
		rep.ActiveRuleIDs = []string{}
		rep.RuleActions = nil
		rep.RuleStates = nil
		snap.Engines[k] = rep
	}
	if trimmed, err := json.Marshal(snap); err == nil && len(trimmed) <= 8192 {
		return string(trimmed)
	}
	return "{}"
}

func filterRuleMap(src map[string]string, keepIDs []string) map[string]string {
	if len(src) == 0 || len(keepIDs) == 0 {
		return nil
	}
	out := make(map[string]string, len(keepIDs))
	for _, id := range keepIDs {
		if v, ok := src[id]; ok {
			out[id] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
