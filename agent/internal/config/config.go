// Package config 负责 Agent 配置加载（agent.yml）
package config

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/alinksec/alinksec-agent/internal/clamav"
	"github.com/alinksec/alinksec-agent/internal/resources"
	scapconfig "github.com/alinksec/alinksec-agent/internal/scap/config"
	"github.com/alinksec/alinksec-agent/internal/yara"

	"gopkg.in/yaml.v3"
)

// Config Agent 运行配置（工作目录下 agent.yml，可用 --config 覆盖）
type Config struct {
	SCAP      scapconfig.Config `yaml:"scap"`
	YARA      yara.Config       `yaml:"yara"`
	ClamAV    clamav.Config     `yaml:"clamav"`
	Resources resources.Config  `yaml:"resources"`
	// 服务端 gRPC 地址（host:port）
	ServerAddr string `yaml:"server_addr"`
	// 注册码（首次安装使用，注册成功后证书落盘即不再依赖）
	EnrollToken string `yaml:"enroll_token"`
	// 心跳间隔（设计文档：10s）
	HeartbeatInterval time.Duration `yaml:"heartbeat_interval"`
	// TLS ServerName 覆盖（服务端证书 SAN 不含连接地址时使用）
	ServerNameOverride string `yaml:"server_name_override"`
	// EnrollCAFile is the CA PEM used to verify the server during initial enrollment.
	EnrollCAFile string `yaml:"enroll_ca_file"`
	// 离线队列补传限速（条/秒，设计文档：100）
	DrainRatePerSec int `yaml:"drain_rate_per_sec"`
	// 资产快照采集间隔（默认 6h；服务端 CmdCollectNow 可即时触发）
	CollectInterval time.Duration `yaml:"collect_interval"`
	// Kubernetes 节点名覆盖。为空时使用本机 hostname，只采集调度到该节点的工作负载。
	KubernetesNodeName string `yaml:"kubernetes_node_name"`
	// 勒索诱饵防护（docs/05 §2；空值用平台默认，本地响应不依赖服务端在线）
	Decoy DecoyConfig `yaml:"decoy"`
	// ProcessRules 是平台热下发的 EDR 进程行为规则。
	ProcessRules []ProcessRule `yaml:"process_rules"`
	FileRules    []FileRule    `yaml:"file_rules"`
	LoginRules   []LoginRule   `yaml:"login_rules"`
}

// ProcessRule 声明式进程行为规则。仅匹配新出现的进程，避免 Agent 启动或
// 规则热更新时将已运行的正常业务进程重复告警。
type ProcessRule struct {
	ID       string       `yaml:"id" json:"id"`
	Name     string       `yaml:"name" json:"name"`
	Enabled  bool         `yaml:"enabled" json:"enabled"`
	Severity int          `yaml:"severity" json:"severity"`
	Match    ProcessMatch `yaml:"match" json:"match"`
	Actions  []string     `yaml:"actions" json:"actions"`
}

type ProcessMatch struct {
	ExeRegex     string   `yaml:"exe_regex" json:"exe_regex"`
	CmdlineRegex string   `yaml:"cmdline_regex" json:"cmdline_regex"`
	UserExclude  []string `yaml:"user_exclude" json:"user_exclude"`
}

// DecoyConfig 勒索诱饵与加密行为防护配置（json tag 与平台 policy_json.decoy 段同构，热下发用）
type DecoyConfig struct {
	// 诱饵防护开关（PR-0010；缺省开启；显式 enabled: false 关闭）
	Enabled *bool `yaml:"enabled" json:"enabled,omitempty"`
	// 诱饵防护响应级别（PR-0010）：alert_only / kill / kill_and_isolate（默认 kill_and_isolate）
	Response string `yaml:"response" json:"response,omitempty"`
	// 加密行为分析开关（PR-0011；nil 时回退 Enabled 兼容旧配置）
	RateEnabled *bool `yaml:"rate_enabled" json:"rate_enabled,omitempty"`
	// 加密行为分析响应级别（PR-0011；空时回退 Response 兼容旧配置）
	RateResponse string `yaml:"rate_response" json:"rate_response,omitempty"`
	// 投放目录（空 = 平台默认：Linux /home /srv /opt；Windows 公共文档/桌面）
	Dirs []string `yaml:"dirs" json:"dirs,omitempty"`
	// 每目录诱饵数（默认 4）
	CountPerDir int `yaml:"count_per_dir" json:"count_per_dir,omitempty"`
	// 排除进程 exe 路径（备份/杀毒/索引类，误报防护）
	ExcludeExes []string `yaml:"exclude_exes" json:"exclude_exes,omitempty"`
	// 加密速率监测窗口秒（默认 10）
	RateWindowSec int `yaml:"rate_window_sec" json:"rate_window_sec,omitempty"`
	// 窗口内写入/重命名文件数阈值（默认 50）
	RateThreshold int `yaml:"rate_threshold" json:"rate_threshold,omitempty"`
	// 扩展名变化率阈值（默认 0.8）
	ExtChangeRatio float64 `yaml:"ext_change_ratio" json:"ext_change_ratio,omitempty"`
	// 速率监测目录树（空 = 同 Dirs）
	WatchTrees []string `yaml:"watch_trees" json:"watch_trees,omitempty"`
}

func normalizeRansomResponse(v string) string {
	switch v {
	case "alert_only", "kill", "kill_and_isolate":
		return v
	default:
		return "kill_and_isolate"
	}
}

// DecoyEnabled reports whether PR-0010 decoy protection is enabled.
func (d DecoyConfig) DecoyEnabled() bool {
	return d.Enabled == nil || *d.Enabled
}

// BehaviorEnabled reports whether PR-0011 ransomware behavior monitoring is enabled.
func (d DecoyConfig) BehaviorEnabled() bool {
	if d.RateEnabled != nil {
		return *d.RateEnabled
	}
	return d.DecoyEnabled()
}

// AnyEnabled reports whether either PR-0010 or PR-0011 is enabled.
func (d DecoyConfig) AnyEnabled() bool {
	return d.DecoyEnabled() || d.BehaviorEnabled()
}

// DecoyResponse returns the normalized response mode for PR-0010.
func (d DecoyConfig) DecoyResponse() string {
	return normalizeRansomResponse(d.Response)
}

// BehaviorResponse returns the normalized response mode for PR-0011.
func (d DecoyConfig) BehaviorResponse() string {
	if d.RateResponse != "" {
		return normalizeRansomResponse(d.RateResponse)
	}
	return d.DecoyResponse()
}

// RulePolicy returns the independent enable flag and normalized response for ruleID.
func (d DecoyConfig) RulePolicy(ruleID string) (bool, string) {
	if ruleID == "PR-0011" {
		return d.BehaviorEnabled(), d.BehaviorResponse()
	}
	return d.DecoyEnabled(), d.DecoyResponse()
}

// Normalize 填充默认值（本地加载与平台策略热下发共用）
func (d *DecoyConfig) Normalize() {
	if d.Enabled == nil {
		t := true
		d.Enabled = &t
	}
	d.Response = normalizeRansomResponse(d.Response)
	if d.RateEnabled == nil {
		r := *d.Enabled
		d.RateEnabled = &r
	}
	if d.RateResponse == "" {
		d.RateResponse = d.Response
	} else {
		d.RateResponse = normalizeRansomResponse(d.RateResponse)
	}
	if d.CountPerDir <= 0 {
		d.CountPerDir = 4
	}
	if d.RateWindowSec <= 0 {
		d.RateWindowSec = 10
	}
	if d.RateThreshold <= 0 {
		d.RateThreshold = 50
	}
	if d.ExtChangeRatio <= 0 {
		d.ExtChangeRatio = 0.8
	}
}

// Load 从文件加载配置并填充默认值
func Load(path string) (*Config, error) {
	var b []byte
	if path != "" {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("读取配置 %s: %w", path, err)
		}
		defer f.Close()
		b, err = io.ReadAll(io.LimitReader(f, MaxConfigBytes+1))
		if err != nil {
			return nil, fmt.Errorf("读取配置失败")
		}
	}
	return Parse(b)
}

const MaxConfigBytes = 64 << 10

// Parse bounds and validates configuration without including credential values in errors.
func Parse(b []byte) (*Config, error) {
	if len(b) > MaxConfigBytes {
		return nil, fmt.Errorf("配置超过 64 KiB")
	}
	c := &Config{}
	if len(b) != 0 {
		d := yaml.NewDecoder(bytes.NewReader(b))
		d.KnownFields(true)
		if err := d.Decode(c); err != nil {
			return nil, fmt.Errorf("配置 YAML 无效或包含未知字段")
		}
		if err := d.Decode(new(any)); err != io.EOF {
			return nil, fmt.Errorf("配置必须为单份 YAML 文档")
		}
	}
	// 默认值
	if c.ServerAddr == "" {
		c.ServerAddr = "127.0.0.1:9443"
	}
	host, port, err := net.SplitHostPort(c.ServerAddr)
	n, pErr := strconv.Atoi(port)
	if err != nil || host == "" || pErr != nil || n < 1 || n > 65535 {
		return nil, fmt.Errorf("server_addr 必须为有效的 host:port")
	}
	if c.HeartbeatInterval <= 0 {
		c.HeartbeatInterval = 10 * time.Second
	}
	if c.DrainRatePerSec <= 0 {
		c.DrainRatePerSec = 100
	}
	if c.CollectInterval <= 0 {
		c.CollectInterval = 6 * time.Hour
	}
	c.Decoy.Normalize()
	c.Resources = c.Resources.Defaults()
	if err := c.ClamAV.Validate(); err != nil {
		return nil, err
	}
	if err := c.YARA.Validate(); err != nil {
		return nil, err
	}
	if err := c.SCAP.Validate(); err != nil {
		return nil, err
	}
	if err := c.Resources.Validate(); err != nil {
		return nil, err
	}
	if err := ValidateProtection(c.FileRules, c.LoginRules); err != nil {
		return nil, fmt.Errorf("配置中的防护规则无效")
	}
	return c, nil
}
