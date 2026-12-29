package main

import (
	"flag"
	"fmt"

	"github.com/alinksec/alinksec-agent/internal/comm"
	"github.com/alinksec/alinksec-agent/internal/identity"
	"github.com/alinksec/alinksec-agent/internal/upgrade"
)

func cmdLocalUpdate(args []string) error {
	fs := flag.NewFlagSet("update-local", flag.ContinueOnError)
	id := fs.String("agent-id", "", "registered Agent ID")
	from := fs.String("from", "", "expected installed version")
	to := fs.String("to", "", "expected package version")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *id == "" || *from == "" || *to != identity.AgentVersion {
		return fmt.Errorf("缺少主机或版本不匹配，请重新复制本机更新命令")
	}
	work := defaultWorkDir()
	return upgrade.UpdateLocal(work, *from, *to, func() bool {
		state, err := comm.LoadState(work)
		return err == nil && state.AgentID == *id && comm.CertsExist(work)
	})
}
