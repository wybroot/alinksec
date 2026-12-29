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
service=alinksec-agent.service
for tool in install stat cmp; do
  command -v "$tool" >/dev/null || fail "缺少安装工具 $tool"
done
for path in alinksec-agent alinksec-ca.crt "$service"; do
  [[ -s $path ]] || fail "安装包缺少 $path"
done
for path in "$unit" "$work" "$bin" "$ca" "$pending"; do
  [[ ! -L $path ]] || fail "安装路径是符号链接，未覆盖 $path"
done
if [[ -d /run/systemd/system ]]; then
  command -v systemctl >/dev/null || fail '缺少 systemctl'
  if [[ ! -e $unit ]] && systemctl cat "$service" &>/dev/null; then
    fail '检测到其他位置的 Agent 服务，未覆盖。'
  fi
fi

if [[ ! -e $work ]]; then
  [[ ! -e $bin && ! -e $unit ]] || fail '已有 Agent 文件或服务，未覆盖。'
  mkdir -m 700 "$work"
  printf '%s\n' "$server" > "$pending"
fi
[[ -d $work && -f $pending && $(stat -c '%u:%a' "$work") == 0:700 ]] ||
  fail '检测到已有安装或工作目录权限异常，未覆盖。'
if command -v flock >/dev/null; then
  exec 9<"$work"
  flock -n 9 || fail '已有安装正在进行，请稍后重试。'
fi
# The original installer left an empty marker before invoking the Agent.
if [[ -s $pending ]]; then
  [[ $(cat "$pending") == "$server" ]] || fail '上次安装的服务端地址不同，未覆盖。'
else
  [[ -f $bin && -f $ca && ! -e $work/state.yml ]] || fail '无法确认上次安装的状态，未覆盖。'
fi
if [[ -e $bin ]]; then
  cmp -s alinksec-agent "$bin" || fail '已有 Agent 程序与安装包不一致，未覆盖。'
fi
if [[ -e $ca ]]; then
  cmp -s alinksec-ca.crt "$ca" || fail '平台 CA 已变更，未覆盖。'
fi
if [[ -e $unit ]]; then
  [[ -s $work/state.yml ]] && cmp -s "$service" "$unit" || fail '已有其他 Agent 服务，未覆盖。'
fi
[[ -s $pending ]] || printf '%s\n' "$server" > "$pending"
[[ -e $ca ]] || install -m 0600 alinksec-ca.crt "$ca"
[[ -e $bin ]] || install -D -m 0755 alinksec-agent "$bin"

if [[ -e $work/state.yml ]]; then
  # Enrollment succeeded on the previous attempt. Only finish service setup.
  for path in state.yml agent.yml certs/client.crt certs/client.key certs/ca.crt; do
    [[ -s $work/$path ]] || fail '已有身份文件不完整，请检查原工作目录，未重复注册。'
  done
  echo '已完成注册，继续配置服务。'
else
  # Before Bash 4.4 an empty array is unset under nounset. Always start with required arguments.
  install_args=(install --server "$server" --ca-file "$ca" --token-stdin)
  if [[ -e $work/agent.yml || -e $work/config-integrity/record.json ]]; then
    install_args+=(--resume)
  fi
  if ! printf '%s\n' "$ticket" | "$bin" "${install_args[@]}"; then
    fail '安装失败，请根据上方错误检查网络连接或在「注册码管理」核对状态、剩余次数和有效期。'
  fi
fi
unset ticket
if [[ -d /run/systemd/system ]]; then
  [[ -e $unit ]] || install -m 0644 "$service" "$unit"
  # CentOS 7 systemd 219 does not consistently support enable --now.
  if ! systemctl daemon-reload || ! systemctl enable "$service" || ! systemctl start "$service"; then
    fail '已注册但服务配置失败。请检查 systemctl status alinksec-agent，排除故障后重试安装命令。'
  fi
  sleep 2
  systemctl is-active "$service" || fail '服务未保持运行，请检查 journalctl -u alinksec-agent -n 50，修复后可重试。'
else
  echo '当前系统没有 systemd。请以前台方式运行 /usr/local/bin/alinksec-agent run'
fi
rm -f -- "$pending"
