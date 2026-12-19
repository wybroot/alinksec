// alinksec-agent 入口：run（默认）/ install 两个子命令
//
//	alinksec-agent run    --config <agent.yml> --workdir <dir>
//	alinksec-agent install --server host:port --token ENROLL-xxx --ca-file ca.crt --workdir <dir>
package main

import (
	"context"
	"crypto/subtle"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"time"

	"github.com/alinksec/alinksec-agent/internal/comm"
	"github.com/alinksec/alinksec-agent/internal/config"
	"github.com/alinksec/alinksec-agent/internal/configguard"
	"github.com/alinksec/alinksec-agent/internal/guard"
	"github.com/alinksec/alinksec-agent/internal/identity"
	"github.com/alinksec/alinksec-agent/internal/isolation"
	"github.com/alinksec/alinksec-agent/internal/upgrade"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "run":
		err = cmdRun(os.Args[2:])
	case "install":
		err = cmdInstall(os.Args[2:])
	case "re-enroll":
		err = cmdReEnroll(os.Args[2:])
	case "uninstall":
		err = cmdUninstall(os.Args[2:])
	case "config":
		err = cmdConfig(os.Args[2:])
	case "upgrade-watchdog":
		fs := flag.NewFlagSet("upgrade-watchdog", flag.ContinueOnError)
		workDir := fs.String("workdir", defaultWorkDir(), "pending upgrade work directory")
		if err = fs.Parse(os.Args[2:]); err == nil {
			err = upgrade.RunWatchdog(*workDir)
		}
	case "isolation-watchdog":
		fs := flag.NewFlagSet("isolation-watchdog", flag.ContinueOnError)
		workDir := fs.String("workdir", defaultWorkDir(), "host isolation work directory")
		lease := fs.String("lease", "", "owned isolation lease")
		if err = fs.Parse(os.Args[2:]); err == nil {
			err = isolation.RunWatchdog(*workDir, *lease)
		}
	case "version", "--version":
		fmt.Println("alinksec-agent " + identity.AgentVersion)
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "未知子命令: %s\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Print(`alinksec-agent ` + identity.AgentVersion + `

用法:
  alinksec-agent version                                   显示产品版本
  alinksec-agent run       --config <path>  --workdir <dir>   前台运行（开发/容器）
	  alinksec-agent install   --server <addr> --token <code> --ca-file <ca.pem> [--workdir <dir>]
                                                          写入配置并完成注册
  alinksec-agent re-enroll --token <code> [--ca-file <ca.pem>] [--workdir <dir>] [--config <path>]
                                                          停止服务后使用恢复注册码重新签发证书
  alinksec-agent uninstall --token <口令>  [--workdir <dir>]
                                                          需平台先布防口令（15min 有效一次性）
  alinksec-agent config apply --from <path> [--workdir <dir>] [--config <path>]
                                                          停止服务后提交合法本地配置变更

默认工作目录:
  Linux   /var/lib/alinksec-agent
  Windows C:\ProgramData\alinksec-agent
`)
}

// defaultWorkDir 平台默认工作目录
func defaultWorkDir() string {
	if runtime.GOOS == "windows" {
		return `C:\ProgramData\alinksec-agent`
	}
	return "/var/lib/alinksec-agent"
}

func newLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
}

/* -------------------- run -------------------- */

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("config", "", "配置文件路径（默认 <workdir>/agent.yml）")
	workDir := fs.String("workdir", defaultWorkDir(), "工作目录")
	if err := fs.Parse(args); err != nil {
		return err
	}
	log := newLogger()
	if *cfgPath == "" {
		*cfgPath = *workDir + string(os.PathSeparator) + "agent.yml"
	}
	return runManaged(*workDir, func(ctx context.Context) error {
		store, cfg, err := configguard.Open(*workDir, *cfgPath)
		if err != nil {
			return err
		}
		defer store.Close()
		client, err := comm.NewProtected(cfg, *workDir, log, store)
		if err != nil {
			return err
		}
		if err := client.EnsureEnrolled(ctx); err != nil {
			return fmt.Errorf("注册失败: %w", err)
		}
		if err := store.ClearEnrollToken(); err != nil {
			return fmt.Errorf("清除可信配置注册码: %w", err)
		}
		log.Info("agent 启动", "agent_id", client.AgentID(), "server", cfg.ServerAddr)
		return client.Run(ctx)
	})
}

/* -------------------- install -------------------- */

func cmdInstall(args []string) error {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	server := fs.String("server", "", "服务端地址 host:port（必填）")
	token := fs.String("token", "", "注册码（必填）")
	caFile := fs.String("ca-file", "", "平台 CA PEM 文件（必填）")
	workDir := fs.String("workdir", defaultWorkDir(), "工作目录")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *server == "" || *token == "" || *caFile == "" {
		return fmt.Errorf("--server、--token 与 --ca-file 必填")
	}
	log := newLogger()
	cfgPath := *workDir + string(os.PathSeparator) + "agent.yml"
	store, cfg, err := configguard.Create(*workDir, cfgPath, &config.Config{ServerAddr: *server, EnrollToken: *token, EnrollCAFile: *caFile})
	if err != nil {
		return err
	}
	defer store.Close()
	client, err := comm.NewProtected(cfg, *workDir, log, store)
	if err != nil {
		return err
	}
	if err := client.EnsureEnrolled(context.Background()); err != nil {
		return fmt.Errorf("注册失败: %w", err)
	}
	if err := store.ClearEnrollToken(); err != nil {
		return fmt.Errorf("注册已完成但清除注册码失败，请重试 run: %w", err)
	}
	fmt.Printf("安装完成：agent_id=%s\n配置: %s\n启动服务或运行 alinksec-agent run\n", client.AgentID(), cfgPath)
	return nil
}

func cmdReEnroll(args []string) error {
	fs := flag.NewFlagSet("re-enroll", flag.ExitOnError)
	token := fs.String("token", "", "平台生成的恢复注册码（必填）")
	caFile := fs.String("ca-file", "", "可选：新平台 CA PEM 文件路径")
	workDir := fs.String("workdir", defaultWorkDir(), "工作目录")
	cfgPath := fs.String("config", "", "配置文件路径（默认 <workdir>/agent.yml）")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *token == "" {
		return fmt.Errorf("--token 必填")
	}
	if *cfgPath == "" {
		*cfgPath = *workDir + string(os.PathSeparator) + "agent.yml"
	}
	log := newLogger()
	store, cfg, err := configguard.Open(*workDir, *cfgPath)
	if err != nil {
		return fmt.Errorf("无法锁定配置，请先停止 Agent 服务: %w", err)
	}
	defer store.Close()
	client, err := comm.NewProtected(cfg, *workDir, log, store)
	if err != nil {
		return err
	}
	if err := client.ReEnroll(context.Background(), *token, *caFile); err != nil {
		return fmt.Errorf("恢复注册失败: %w", err)
	}
	fmt.Printf("重新注册完成：agent_id=%s\n请重新启动 Agent 服务\n", client.AgentID())
	return nil
}

func cmdConfig(args []string) error {
	if len(args) == 0 || args[0] != "apply" {
		return fmt.Errorf("用法: config apply --from <新配置> [--workdir <dir>] [--config <原路径>]；先停止 Agent 服务")
	}
	fs := flag.NewFlagSet("config apply", flag.ContinueOnError)
	from := fs.String("from", "", "新配置文件路径")
	work := fs.String("workdir", defaultWorkDir(), "工作目录")
	path := fs.String("config", "", "原配置路径（默认 <workdir>/agent.yml）")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *from == "" || fs.NArg() != 0 {
		return fmt.Errorf("--from 必填，不支持额外参数")
	}
	if *path == "" {
		*path = *work + string(os.PathSeparator) + "agent.yml"
	}
	if _, err := os.Lstat(*work + string(os.PathSeparator) + "config-integrity.enabled"); err != nil {
		return fmt.Errorf("尚未建立可信配置，请先 install 或首次 run")
	}
	data, err := configguard.ReadFile(*from, config.MaxConfigBytes)
	if err != nil {
		return fmt.Errorf("读取候选配置失败: %w", err)
	}
	if _, err := config.Parse(data); err != nil {
		return err
	}
	store, _, err := configguard.Open(*work, *path)
	if err != nil {
		return fmt.Errorf("无法锁定配置，请确认服务已停止且可信记录完整: %w", err)
	}
	defer store.Close()
	if err := store.ReplaceAgent(data); err != nil {
		return err
	}
	fmt.Println("可信配置已提交；启动 Agent 服务后生效。平台策略仍由管理端下发。")
	return nil
}

/* -------------------- uninstall -------------------- */

// cmdUninstall 卸载 Agent（docs/01 §6.1：需平台布防的动态口令，15min 有效，一次性消费）。
// 校验通过后：停服务 → 清理工作目录（证书/队列/状态/特征库）→ 尽力删除自身二进制。
func cmdUninstall(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
	token := fs.String("token", "", "平台布防的卸载口令（必填）")
	workDir := fs.String("workdir", defaultWorkDir(), "工作目录")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *token == "" {
		return fmt.Errorf("--token 必填（由平台生成并下发布防）")
	}
	st, err := comm.LoadState(*workDir)
	if err != nil {
		return fmt.Errorf("读取本地状态: %w", err)
	}
	now := time.Now().Unix()
	switch {
	case st.UninstallToken == "":
		return fmt.Errorf("未布防卸载口令：请先在平台「主机管理」申请卸载口令")
	case subtle.ConstantTimeCompare([]byte(st.UninstallToken), []byte(*token)) != 1:
		return fmt.Errorf("卸载口令不匹配")
	case now > st.UninstallExpire:
		return fmt.Errorf("卸载口令已过期（布防后 15 分钟内有效），请重新申请")
	}
	releaseIsolation, err := isolation.LockForRemoval(*workDir)
	if err != nil {
		return err
	}
	defer releaseIsolation()
	if err := upgrade.CheckRemoval(*workDir); err != nil {
		return err
	}
	// 一次性消费：先清口令再执行，中途失败不可重放
	st.UninstallToken, st.UninstallExpire = "", 0
	_ = st.Save(*workDir)

	if err := stopService(); err != nil {
		return fmt.Errorf("停止 Agent 服务失败，保留恢复记录与工作目录: %w", err)
	}
	releaseIsolation()
	if err := guard.ClearLoginFirewall(); err != nil {
		return fmt.Errorf("清理登录来源封禁失败: %w", err)
	}
	if err := guard.ClearManualIPBlockFirewall(); err != nil {
		return fmt.Errorf("清理人工 IP 封禁失败: %w", err)
	}

	if err := os.RemoveAll(*workDir); err != nil {
		fmt.Fprintf(os.Stderr, "WARN: 工作目录清理不完整: %v\n", err)
	}
	// 尽力删除自身（Windows 运行中占用会失败，提示手动删）
	if err := os.Remove(os.Args[0]); err != nil {
		fmt.Printf("卸载完成（请手动删除残留二进制 %s）\n", os.Args[0])
	} else {
		fmt.Println("卸载完成")
	}
	return nil
}
