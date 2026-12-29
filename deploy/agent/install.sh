#!/usr/bin/env bash
set +x
set -euo pipefail
umask 077
cd -- "$(dirname -- "$0")"
fail() { echo "$*" >&2; exit 1; }
(( EUID == 0 )) || fail '请在 root 终端运行'
[[ $(uname -s) == Linux && $(uname -m) == "$(cat architecture)" ]] || fail '安装包与系统架构不符'
server=${1:?请指定服务端 host:port}
read -rs ticket || fail '缺少安装凭证，请重新复制完整命令。'
[[ $ticket =~ ^INSTALL-[A-Z2-9]{40}$ ]] || fail '请从控制台重新生成安装命令。'
bin=/usr/local/bin/alinksec-agent
work=/var/lib/alinksec-agent
unit=/etc/systemd/system/alinksec-agent.service
ca=$work/enroll-ca.crt
pending=$work/.install-pending
resume=()
[[ ! -e $unit && ! -L $unit && ! -L $work && ! -L $bin ]] || fail '已有服务或路径异常，未覆盖'
if [[ -d /run/systemd/system ]]; then
  command -v systemctl >/dev/null || fail '缺少 systemctl'
  if systemctl cat alinksec-agent.service &>/dev/null; then fail '已有 Agent 服务，未覆盖'; fi
fi
if [[ -e $work || -e $bin ]]; then
  [[ -f $pending && ! -e $work/state.yml && $(stat -c '%u:%a' "$work") == 0:700 ]] &&
    cmp -s alinksec-agent "$bin" && cmp -s alinksec-ca.crt "$ca" || fail '已存在 Agent 或安装包已变更，未覆盖。请检查原安装目录和服务。'
  if [[ -e $work/agent.yml ]]; then resume=(--resume); fi
fi
if [[ ! -e $work ]]; then
  mkdir -m 700 "$work"
  install -m 0600 alinksec-ca.crt "$ca"
  install -D -m 0755 alinksec-agent "$bin"
  touch "$pending"
fi
if ! printf '%s\n' "$ticket" | "$bin" install --server "$server" --ca-file "$ca" --token-stdin "${resume[@]}"; then
  fail '请检查网络和注册码状态。命令仅限一台主机，超时后请重新生成。'
fi
unset ticket
rm -f -- "$pending"
if [[ -d /run/systemd/system ]]; then
  install -m 0644 alinksec-agent.service "$unit"
  systemctl daemon-reload
  systemctl enable --now alinksec-agent
  systemctl is-active alinksec-agent
else
  echo '当前系统没有 systemd。请以前台方式运行 /usr/local/bin/alinksec-agent run'
fi
