//go:build !linux

package main

import "fmt"

func cmdLocalUpdate([]string) error {
	return fmt.Errorf("本机更新仅支持 Linux 标准 systemd 服务")
}
