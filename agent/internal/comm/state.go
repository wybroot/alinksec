// Package comm 实现 Agent 与服务端的 gRPC 通信：
// 注册（Enroll）、主通道双向流（Channel）、离线队列、指令幂等去重
package comm

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// State Agent 本地持久化状态（工作目录 state.yml）
type State struct {
	AgentID       string `yaml:"agent_id"`
	PolicyVersion string `yaml:"policy_version"`

	// 卸载口令布防（docs/01 §6.1 防恶意卸载）：
	// 平台经 CmdAgentControl.ARM_UNINSTALL 下发，15 分钟内有效，卸载命令一次性消费
	UninstallToken  string `yaml:"uninstall_token,omitempty"`
	UninstallExpire int64  `yaml:"uninstall_expire,omitempty"` // Unix 秒
}

// LoadState 从工作目录读取状态
func LoadState(workDir string) (*State, error) {
	b, err := os.ReadFile(filepath.Join(workDir, "state.yml"))
	if err != nil {
		if os.IsNotExist(err) {
			return &State{}, nil
		}
		return nil, err
	}
	s := &State{}
	if err := yaml.Unmarshal(b, s); err != nil {
		return nil, fmt.Errorf("解析 state.yml: %w", err)
	}
	return s, nil
}

// Save 原子写回状态文件（先写临时文件再替换，避免断电损坏）
func (s *State) Save(workDir string) error {
	b, err := yaml.Marshal(s)
	if err != nil {
		return err
	}
	tmp := filepath.Join(workDir, "state.yml.tmp")
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(workDir, "state.yml"))
}

// certPaths 证书落盘路径（0600，设计文档 §6 安全机制）
func certPaths(workDir string) (cert, key, ca string) {
	return filepath.Join(workDir, "certs", "client.crt"),
		filepath.Join(workDir, "certs", "client.key"),
		filepath.Join(workDir, "certs", "ca.crt")
}

// CertsExist 判断是否已完成注册（证书齐备）
func CertsExist(workDir string) bool {
	c, k, a := certPaths(workDir)
	for _, f := range []string{c, k, a} {
		if _, err := os.Stat(f); err != nil {
			return false
		}
	}
	return true
}

// saveCerts 注册成功后持久化证书
func saveCerts(workDir string, certPEM, keyPEM, caPEM []byte) error {
	return saveCertsAtomic(workDir, certPEM, keyPEM, caPEM)
}

// saveCertsAtomic 先校验证书/私钥配对与 CA 解析，再以 0600 临时文件原子替换落盘。
func saveCertsAtomic(workDir string, certPEM, keyPEM, caPEM []byte) error {
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return fmt.Errorf("客户端证书与私钥不匹配: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return errors.New("CA 证书 PEM 无效")
	}
	dir := filepath.Join(workDir, "certs")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	c, k, a := certPaths(workDir)
	for f, b := range map[string][]byte{k: keyPEM, c: certPEM, a: caPEM} {
		tmp := f + ".tmp"
		if err := os.WriteFile(tmp, b, 0600); err != nil {
			return err
		}
		if err := os.Rename(tmp, f); err != nil {
			_ = os.Remove(tmp)
			return err
		}
	}
	return nil
}

func pendingEnrollNoncePath(workDir string) string {
	return filepath.Join(workDir, "enroll.nonce")
}

func loadPendingEnrollNonce(workDir string) (string, error) {
	b, err := os.ReadFile(pendingEnrollNoncePath(workDir))
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func savePendingEnrollNonce(workDir, nonce string) error {
	path := pendingEnrollNoncePath(workDir)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(nonce), 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func clearPendingEnrollNonce(workDir string) {
	_ = os.Remove(pendingEnrollNoncePath(workDir))
}
