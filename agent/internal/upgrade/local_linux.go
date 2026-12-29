package upgrade

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const installedAgent = "/usr/local/bin/alinksec-agent"

// UpdateLocal runs only from the administrator-verified archive. It does not
// enroll, modify configuration or synthesize a remote command acknowledgement.
func UpdateLocal(work, from, to string, identityMatches func() bool) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("请使用 root 执行本机更新")
	}
	candidate, err := os.Executable()
	if err != nil {
		return err
	}
	if candidate == installedAgent || filepath.Base(candidate) != "alinksec-agent" {
		return fmt.Errorf("请从已校验的更新包运行")
	}
	m := nativeManager{}
	tx, err := prepareLocal(work, installedAgent, candidate, from, to, identityMatches, m)
	if err != nil || tx == nil {
		return err
	}
	if err = activate(work, tx, m); err != nil {
		return fmt.Errorf("更新未完成，请检查升级看护服务及本机日志: %w", err)
	}
	fmt.Println("已备份原程序，正在重启并等待新 Agent 的 mTLS 心跳确认…")
	if _, err = systemctl("restart", agentServiceName+".service"); err != nil {
		fmt.Fprintln(os.Stderr, "服务重启异常，正在等待看护服务确认或回退。")
	}
	for time.Now().Before(tx.Deadline.Add(90 * time.Second)) {
		var result Outcome
		if err := readJSON(tx.outcomePath(work), &result); err == nil && result.ID == tx.ID && result.Complete {
			if result.Success {
				fmt.Println("已确认 Agent " + to + " 正常运行。请在控制台核对心跳与硬件快照。")
				return nil
			}
			if result.RolledBack {
				return fmt.Errorf("未通过启动检查，已恢复原程序并请求重启，请核对服务状态")
			}
			return fmt.Errorf("更新失败: %s", result.Message)
		}
		time.Sleep(time.Second)
	}
	return fmt.Errorf("尚未确认更新结果，请检查 alinksec-agent 和 alinksec-agent-upgrade-watchdog 服务，勿重复安装")
}

func trustedPath(path string, dir bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 0 || info.Mode().Perm()&0022 != 0 || (dir && !info.IsDir()) || (!dir && (!info.Mode().IsRegular() || info.Size() == 0)) {
		return fmt.Errorf("文件类型、所有者或权限异常: %s", path)
	}
	return nil
}

func sameContents(a, b string) bool {
	left, err := os.ReadFile(a)
	if err != nil || len(left) == 0 {
		return false
	}
	right, err := os.ReadFile(b)
	return err == nil && bytes.Equal(bytes.TrimSpace(left), bytes.TrimSpace(right))
}

func prepareLocal(work, exe, candidate, from, to string, identityMatches func() bool, m nativeManager) (*transaction, error) {
	if err := trustedPath(work, true); err != nil {
		return nil, err
	}
	if err := trustedPath(filepath.Join(work, "certs"), true); err != nil {
		return nil, err
	}
	if err := trustedPath(filepath.Dir(exe), true); err != nil {
		return nil, err
	}
	release, err := lockUpgrade(work)
	if err != nil {
		return nil, err
	}
	defer release()
	unit := "/etc/systemd/system/" + agentServiceName + ".service"
	for _, path := range []string{exe, candidate, unit, filepath.Join(work, "state.yml"), filepath.Join(work, "agent.yml"), filepath.Join(work, "certs/client.crt"), filepath.Join(work, "certs/client.key"), filepath.Join(work, "certs/ca.crt")} {
		if err := trustedPath(path, false); err != nil {
			return nil, err
		}
	}
	if _, err := os.Lstat(filepath.Join(work, ".install-pending")); !os.IsNotExist(err) {
		return nil, fmt.Errorf("安装未完成，请先检查原安装状态")
	}
	if !identityMatches() || !sameContents(filepath.Join(work, "certs/ca.crt"), filepath.Join(filepath.Dir(candidate), "alinksec-ca.crt")) {
		return nil, fmt.Errorf("主机身份或平台 CA 不匹配，未更新")
	}
	if !sameContents(unit, filepath.Join(filepath.Dir(candidate), agentServiceName+".service")) {
		return nil, fmt.Errorf("只支持标准安装的 systemd 服务，未修改自定义服务")
	}
	current, err := loadTransaction(work)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if current != nil && current.Phase != "finished" {
		return nil, fmt.Errorf("已有升级或回退进行中")
	}
	pid, err := m.pid()
	if err != nil || pid <= 0 {
		return nil, fmt.Errorf("未发现运行中的 systemd Agent 服务，未修改程序")
	}
	running, err := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
	target, e := os.Stat(exe)
	if err != nil || e != nil || !os.SameFile(running, target) {
		return nil, fmt.Errorf("服务进程与安装路径不匹配")
	}
	started, err := processStarted(pid)
	if err != nil {
		return nil, err
	}
	oldHash, err := fileSHA256(exe)
	if err != nil {
		return nil, err
	}
	newHash, err := fileSHA256(candidate)
	if err != nil {
		return nil, err
	}
	if oldHash == newHash {
		fmt.Println("当前程序与更新包相同，未重启服务。")
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	version, err := exec.CommandContext(ctx, exe, "version").Output()
	if err != nil || strings.TrimSpace(string(version)) != "alinksec-agent "+from {
		return nil, fmt.Errorf("已安装版本已变化，请刷新主机详情后重试")
	}
	if current != nil {
		if err := m.remove(helperPath(work, current.ID), work); err != nil {
			return nil, err
		}
	}
	id, err := newID()
	if err != nil {
		return nil, err
	}
	tx := &transaction{ID: id, CommandID: "local-" + id, Executable: exe, OldHash: oldHash, NewHash: newHash, Version: to, OriginalPID: pid, OriginalStarted: started, Phase: "prepared"}
	dir := filepath.Dir(helperPath(work, id))
	if err := privateDir(dir); err != nil {
		return nil, err
	}
	defer func() {
		if tx.Deadline.IsZero() {
			os.RemoveAll(dir)
		}
	}()
	// This copy of the verified updater can handle older systemd releases even
	// when the installed binary cannot start its own recovery service.
	if err := copyHelper(candidate, helperPath(work, id)); err != nil {
		return nil, err
	}
	staged := candidatePath(tx)
	if err := copyHelper(candidate, staged); err != nil {
		return nil, err
	}
	if err := os.Chmod(staged, target.Mode().Perm()); err != nil {
		os.Remove(staged)
		return nil, err
	}
	tx.Deadline = time.Now().Add(startupTimeout)
	if err := writeJSON(statePath(work), tx); err != nil {
		return nil, errors.Join(err, os.Remove(staged))
	}
	return tx, nil
}
