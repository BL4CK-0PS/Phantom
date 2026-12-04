#!/usr/bin/env bash
# `check && pass || fail` is intended throughout: pass/warn/fail/skip always
# return 0, and in config_problems the fallback should run when either test fails.
# shellcheck disable=SC2015
# PHANTOM host perimeter: UFW baseline + PHANTOM_DOCKER_IN chain.
#
# Source of truth: docs/PHANTOM_Complete_Architecture.md §11.4 and docs/sensors/ufw.md.
#
# Safety properties (see sensors/ufw/README.md):
#   * The default command is `plan`, which changes nothing.
#   * `apply` needs root, --confirm-host <this hostname>, and an interactive
#     confirmation (or --non-interactive), and refuses to run if the current
#     SSH client is outside ADMIN_IP.
#   * Nothing is ever flushed except PHANTOM_DOCKER_IN, the chain this script
#     creates. `ufw reset` is never called. BlackSpider's BS_EGRESS_* chains and
#     Docker's own chains are only read.
#   * Every apply writes a backup directory first; `rollback` uses it.
#   * Commands are run as argument arrays; no value is ever passed through eval.
set -Eeuo pipefail
umask 077

readonly SCRIPT_NAME=${0##*/}
readonly CHAIN=PHANTOM_DOCKER_IN
readonly COMMENT_PREFIX=phantom
readonly DEFAULT_CONFIG=/etc/phantom/firewall.env

MODE=plan            # plan | apply
CONFIG_FILE=$DEFAULT_CONFIG
CONFIRM_HOST=""
NON_INTERACTIVE=no
BACKUP_DIR=""
STATE_DIR=""

# ---------------------------------------------------------------- output ---

log()  { printf '%s\n' "$*" >&2; }
die()  { printf '%s: error: %s\n' "$SCRIPT_NAME" "$*" >&2; exit 2; }
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; FAILS=$((FAILS + 1)); }
warn() { printf 'WARN  %s\n' "$*"; WARNS=$((WARNS + 1)); }
skip() { printf 'SKIP  %s\n' "$*"; SKIPS=$((SKIPS + 1)); }
FAILS=0; WARNS=0; SKIPS=0

usage() {
  cat <<EOF
Usage: $SCRIPT_NAME <command> [options]

Commands:
  validate             Check the config file. Needs no root and changes nothing.
  plan                 Print every command 'apply' would run. Changes nothing. (default)
  apply                Apply the baseline. Needs root, --confirm-host and a confirmation.
  ensure-docker-chain  Re-create $CHAIN after a reboot if it is missing (used by the
                       systemd unit). Needs root and --confirm-host.
  status               Show the firewall state. Read-only.
  verify               Check the live state against the config. Read-only.
                       Exit 0 = all checks passed, 1 = a check failed,
                       3 = no failures but some checks were skipped.
  rollback             Undo an apply. Needs root, --backup DIR and --confirm-host.

Options:
  --config FILE        Config file (default $DEFAULT_CONFIG)
  --confirm-host NAME  Must equal this machine's hostname for apply/rollback
  --non-interactive    Skip the typed confirmation (the --confirm-host check remains)
  --backup DIR         Backup directory written by apply (rollback only)
  -h, --help           Show this help
EOF
}

# ------------------------------------------------------------ validation ---

is_ipv4() {
  local ip=$1 o
  [[ $ip =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
  for o in "${BASH_REMATCH[@]:1}"; do
    (( 10#$o <= 255 )) || return 1
  done
}

# Accepts a.b.c.d or a.b.c.d/nn.
is_ipv4_cidr() {
  local v=$1 ip pfx
  if [[ $v == */* ]]; then
    ip=${v%/*}; pfx=${v#*/}
    [[ $pfx =~ ^[0-9]{1,2}$ ]] || return 1
    (( 10#$pfx <= 32 )) || return 1
  else
    ip=$v
  fi
  is_ipv4 "$ip"
}

cidr_prefix() { if [[ $1 == */* ]]; then printf '%d' "$((10#${1#*/}))"; else printf 32; fi; }

ip_to_int() {
  local IFS=. a b c d
  read -r a b c d <<<"$1"
  printf '%d' "$(( (10#$a << 24) | (10#$b << 16) | (10#$c << 8) | 10#$d ))"
}

# ip_in_cidr IP CIDR
ip_in_cidr() {
  local ip=$1 cidr=$2 net pfx mask
  is_ipv4 "$ip" || return 1
  net=${cidr%/*}; pfx=$(cidr_prefix "$cidr")
  if (( pfx == 0 )); then mask=0; else mask=$(( (0xFFFFFFFF << (32 - pfx)) & 0xFFFFFFFF )); fi
  (( ( $(ip_to_int "$ip") & mask ) == ( $(ip_to_int "$net") & mask ) ))
}

is_port() { [[ $1 =~ ^[0-9]{1,5}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 )); }

# 1514 or 1514:1515
is_port_or_range() {
  local a b
  if [[ $1 == *:* ]]; then
    a=${1%:*}; b=${1#*:}
    is_port "$a" && is_port "$b" && (( 10#$a < 10#$b ))
  else
    is_port "$1"
  fi
}

is_iface() { [[ $1 =~ ^[A-Za-z0-9._-]{1,15}$ ]]; }

# --------------------------------------------------------------- config ---

# Known keys and their defaults. A key with an empty default is required
# unless noted in validate_config.
declare -A CFG=(
  [ADMIN_IP]=""
  [ADMIN_SSH_PORT]=22
  [SIM_NET]=""
  [ANALYST_NET]=""
  [LAB_NET]=""
  [EXT_IF]=""
  [DECOY_PORT]=2222
  [DECOY_EXTRA_PORTS]=""
  [API_PORT]=443
  [WAZUH_AGENT_PORTS]=1514:1515
  [HOST_ANALYST_PORTS]=""
  [UFW_LOGGING]=low
  [MANAGE_DOCKER_CHAIN]=yes
  [EXPECT_BLACKSPIDER_CHAINS]=yes
  [OUTBOUND_LOCKDOWN]=no
  [OUTBOUND_ALLOW]=""
  [BACKUP_ROOT]=/var/lib/phantom-firewall/backups
)

# Parse KEY=VALUE lines. The file is never sourced, so it cannot run code.
load_config() {
  local file=$1 line key val n=0
  [[ -f $file ]] || die "config file not found: $file (copy sensors/ufw/firewall.env.example)"
  [[ -r $file ]] || die "config file not readable: $file"
  while IFS= read -r line || [[ -n $line ]]; do
    n=$((n + 1))
    line=${line%$'\r'}
    [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
    [[ $line =~ ^([A-Z_][A-Z0-9_]*)=(.*)$ ]] || die "$file:$n: expected KEY=VALUE"
    key=${BASH_REMATCH[1]}; val=${BASH_REMATCH[2]}
    if [[ $val =~ ^\"(.*)\"$ || $val =~ ^\'(.*)\'$ ]]; then val=${BASH_REMATCH[1]}; fi
    [[ -v "CFG[$key]" ]] || die "$file:$n: unknown key $key"
    CFG[$key]=$val
  done <"$file"
}

# Prints one problem per line; returns non-zero if any.
config_problems() {
  local k entry proto ip port errs=0
  report() { printf '%s\n' "$*"; errs=1; }

  for k in ADMIN_IP SIM_NET ANALYST_NET; do
    [[ -n ${CFG[$k]} ]] || report "$k is required"
  done
  [[ ${CFG[MANAGE_DOCKER_CHAIN]} == yes && -z ${CFG[LAB_NET]} ]] &&
    report "LAB_NET is required when MANAGE_DOCKER_CHAIN=yes (Wazuh agent ports)"
  [[ ${CFG[MANAGE_DOCKER_CHAIN]} == yes && -z ${CFG[EXT_IF]} ]] &&
    report "EXT_IF is required when MANAGE_DOCKER_CHAIN=yes"

  if [[ -n ${CFG[ADMIN_IP]} ]]; then
    if ! is_ipv4_cidr "${CFG[ADMIN_IP]}"; then
      report "ADMIN_IP is not an IPv4 address: ${CFG[ADMIN_IP]}"
    elif (( $(cidr_prefix "${CFG[ADMIN_IP]}") < 24 )); then
      report "ADMIN_IP must be one address or a /24 or narrower, got ${CFG[ADMIN_IP]}"
    fi
  fi
  for k in SIM_NET ANALYST_NET LAB_NET; do
    [[ -z ${CFG[$k]} ]] && continue
    if ! is_ipv4_cidr "${CFG[$k]}"; then
      report "$k is not an IPv4 address or CIDR: ${CFG[$k]}"
    elif (( $(cidr_prefix "${CFG[$k]}") < 8 )); then
      report "$k is wider than /8 (${CFG[$k]}); that is not a restriction"
    fi
  done

  [[ -z ${CFG[EXT_IF]} ]] || is_iface "${CFG[EXT_IF]}" || report "EXT_IF is not a valid interface name"
  for k in ADMIN_SSH_PORT DECOY_PORT API_PORT; do
    is_port "${CFG[$k]}" || report "$k is not a port: ${CFG[$k]}"
  done
  is_port_or_range "${CFG[WAZUH_AGENT_PORTS]}" || report "WAZUH_AGENT_PORTS must be a port or a:b range"
  # Extra published decoy ports, reachable from SIM_NET only (the expose-decoy
  # firewall profile can only open what this perimeter already permits).
  local wlo=${CFG[WAZUH_AGENT_PORTS]%%:*} whi=${CFG[WAZUH_AGENT_PORTS]##*:}
  for entry in ${CFG[DECOY_EXTRA_PORTS]}; do
    if ! is_port "$entry"; then
      report "DECOY_EXTRA_PORTS entry is not a port: $entry"
    elif [[ $entry == "${CFG[ADMIN_SSH_PORT]}" || $entry == "${CFG[API_PORT]}" || $entry == "${CFG[DECOY_PORT]}" ]] ||
      { [[ $wlo =~ ^[0-9]+$ && $whi =~ ^[0-9]+$ ]] && (( 10#$entry >= 10#$wlo && 10#$entry <= 10#$whi )); }; then
      report "DECOY_EXTRA_PORTS must not repeat the admin, API, decoy or Wazuh ports: $entry"
    fi
  done

  for entry in ${CFG[HOST_ANALYST_PORTS]}; do
    [[ $entry =~ ^([0-9]{1,5})/(tcp|udp)$ ]] && is_port "${BASH_REMATCH[1]}" ||
      report "HOST_ANALYST_PORTS entry must be PORT/tcp or PORT/udp: $entry"
  done

  [[ ${CFG[UFW_LOGGING]} =~ ^(low|medium)$ ]] ||
    report "UFW_LOGGING must be low or medium (block logs are evidence)"
  for k in MANAGE_DOCKER_CHAIN EXPECT_BLACKSPIDER_CHAINS OUTBOUND_LOCKDOWN; do
    [[ ${CFG[$k]} =~ ^(yes|no)$ ]] || report "$k must be yes or no"
  done

  for entry in ${CFG[OUTBOUND_ALLOW]}; do
    if [[ $entry =~ ^(tcp|udp):([0-9.]+(/[0-9]+)?):([0-9]{1,5})$ ]]; then
      proto=${BASH_REMATCH[1]}; ip=${BASH_REMATCH[2]}; port=${BASH_REMATCH[4]}
      : "$proto"
      is_ipv4_cidr "$ip" || report "OUTBOUND_ALLOW address invalid: $entry"
      is_port "$port" || report "OUTBOUND_ALLOW port invalid: $entry"
    else
      report "OUTBOUND_ALLOW entry must be proto:address:port, got: $entry"
    fi
  done
  [[ ${CFG[OUTBOUND_LOCKDOWN]} == yes && -z ${CFG[OUTBOUND_ALLOW]} ]] &&
    report "OUTBOUND_LOCKDOWN=yes needs OUTBOUND_ALLOW (at least the DNS resolver)"

  [[ ${CFG[BACKUP_ROOT]} == /* ]] || report "BACKUP_ROOT must be an absolute path"
  return $errs
}

require_valid_config() {
  local problems
  if ! problems=$(config_problems); then
    log "Config $CONFIG_FILE is invalid:"
    printf '  - %s\n' "${problems//$'\n'/$'\n'  - }" >&2
    exit 2
  fi
}

# --------------------------------------------------------- rule building ---

# The rules of PHANTOM_DOCKER_IN, one per line, as iptables arguments after
# "-A $CHAIN", separated by "|" so an argument may contain spaces. Used by
# apply (to add), verify (to check with -C) and the tests.
readonly LOG_PREFIX='[PHANTOM DOCKER BLOCK] '
docker_chain_rules() {
  printf '%s\n' \
    "-m|conntrack|--ctstate|ESTABLISHED,RELATED|-j|RETURN" \
    "-s|${CFG[SIM_NET]}|-p|tcp|-m|conntrack|--ctorigdstport|${CFG[DECOY_PORT]}|-j|RETURN"
  local p
  for p in ${CFG[DECOY_EXTRA_PORTS]}; do
    printf '%s\n' "-s|${CFG[SIM_NET]}|-p|tcp|-m|conntrack|--ctorigdstport|$p|-j|RETURN"
  done
  printf '%s\n' \
    "-s|${CFG[ANALYST_NET]}|-p|tcp|-m|conntrack|--ctorigdstport|${CFG[API_PORT]}|-j|RETURN" \
    "-s|${CFG[LAB_NET]}|-p|tcp|-m|conntrack|--ctorigdstport|${CFG[WAZUH_AGENT_PORTS]}|-j|RETURN" \
    "-m|limit|--limit|10/min|-j|LOG|--log-prefix|$LOG_PREFIX" \
    "-j|DROP"
}
split_rule() { IFS='|' read -r -a RULE_WORDS <<<"$1"; }

# UFW rules as "comment<TAB>spec words". Admin SSH must be first.
ufw_rules() {
  local entry port proto ip
  printf '%s\t%s\n' "$COMMENT_PREFIX-admin-ssh" \
    "allow from ${CFG[ADMIN_IP]} to any port ${CFG[ADMIN_SSH_PORT]} proto tcp"
  for entry in ${CFG[HOST_ANALYST_PORTS]}; do
    port=${entry%/*}; proto=${entry#*/}
    printf '%s\t%s\n' "$COMMENT_PREFIX-analyst-$port-$proto" \
      "allow from ${CFG[ANALYST_NET]} to any port $port proto $proto"
  done
}

ufw_outbound_rules() {
  local entry proto ip port
  for entry in ${CFG[OUTBOUND_ALLOW]}; do
    proto=${entry%%:*}; port=${entry##*:}; ip=${entry#*:}; ip=${ip%:*}
    printf '%s\t%s\n' "$COMMENT_PREFIX-out-$proto-$port" "allow out to $ip port $port proto $proto"
  done
}

# ------------------------------------------------------------- execution ---

# Print a command; in apply mode also run it. Output of the command is kept
# in LAST_OUTPUT so callers can inspect it.
LAST_OUTPUT=""
run() {
  printf '+'; printf ' %q' "$@"; printf '\n'
  [[ $MODE == apply ]] || return 0
  if ! LAST_OUTPUT=$("$@" 2>&1); then
    printf '%s\n' "$LAST_OUTPUT" >&2
    die "command failed: $*"
  fi
  [[ -z $LAST_OUTPUT ]] || printf '  %s\n' "${LAST_OUTPUT//$'\n'/$'\n'  }"
}

record() { [[ $MODE == apply ]] && printf '%s\n' "$2" >>"$STATE_DIR/$1"; return 0; }

# True if ufw already has this rule (with or without a comment). Works while
# ufw is inactive, because `ufw show added` reads the saved user rules.
ufw_rule_exists() {
  local spec=$1 line
  while IFS= read -r line; do
    [[ $line == "ufw $spec" || $line == "ufw $spec comment "* ]] && return 0
  done < <(ufw show added 2>/dev/null)
  return 1
}

ufw_add() {
  local comment=$1 spec=$2 words
  read -r -a words <<<"$spec"
  # Never re-add (and so re-comment) a rule the operator already has: it is
  # not ours, and rollback must leave it exactly as it was.
  if [[ $MODE == apply ]] && ufw_rule_exists "$spec"; then
    printf '= already present, left unchanged: ufw %s\n' "$spec"
    return 0
  fi
  run ufw "${words[@]}" comment "$comment"
  # Record only rules ufw reports as newly added. For a rule that already
  # existed ufw prints "Skipping adding existing rule", or "Rule updated" if
  # only the comment differs; such a rule is not ours and rollback keeps it.
  if [[ $MODE == apply && $LAST_OUTPUT == *"Rule added"* ]]; then
    record ufw-rules.applied "$spec"
  fi
}

require_root() { (( EUID == 0 )) || die "$1 must run as root"; }

confirm_host() {
  local actual
  actual=$(hostname)
  [[ -n $CONFIRM_HOST ]] || die "--confirm-host is required (this host is '$actual')"
  [[ $CONFIRM_HOST == "$actual" ]] || die "--confirm-host '$CONFIRM_HOST' does not match this host '$actual'"
}

interactive_confirm() {
  local what=$1 answer
  [[ $NON_INTERACTIVE == yes ]] && return 0
  [[ -t 0 ]] || die "no terminal for confirmation; pass --non-interactive if this is intended"
  printf '\nAbout to %s on host %s. Type the hostname to continue: ' "$what" "$(hostname)" >&2
  read -r answer
  [[ $answer == "$(hostname)" ]] || die "confirmation did not match; nothing changed"
}

# Peers of established TCP sessions to local port $1, one IP per line.
# IPv4-mapped IPv6 peers are printed as IPv4. Fails if `ss` cannot be run.
ssh_peers() {
  local port=$1 out line peer
  out=$(ss -Htn state established "( sport = :$port )" 2>/dev/null) || return 1
  while IFS= read -r line; do
    [[ -n $line ]] || continue
    # Columns: Recv-Q Send-Q Local:Port Peer:Port (state is filtered, so not shown)
    peer=$(awk '{print $4}' <<<"$line")
    peer=${peer%:*}            # drop :port
    peer=${peer#[}; peer=${peer%]}
    peer=${peer#::ffff:}
    printf '%s\n' "$peer"
  done <<<"$out"
}

# Ports sshd listens on (needs root for process names). Empty if none found.
sshd_ports() {
  ss -Htlnp 2>/dev/null | awk '/"sshd"/ {print $4}' | sed -E 's/.*:([0-9]+)$/\1/' | sort -u
}

# Refuse to continue unless management access is provably kept.
# SSH_CONNECTION alone is not enough: sudo usually strips it, so live SSH
# sessions are also read from the kernel with `ss`.
lockout_guard() {
  local client peer ports
  if [[ -n ${SSH_CONNECTION:-} ]]; then
    client=${SSH_CONNECTION%% *}
    ip_in_cidr "$client" "${CFG[ADMIN_IP]}" ||
      die "you are connected over SSH from $client, which is outside ADMIN_IP=${CFG[ADMIN_IP]}; applying would lock you out"
  fi
  command -v ss >/dev/null || die "'ss' (iproute2) is required to check live SSH sessions before changing the firewall"
  ports=$(sshd_ports)
  if [[ -n $ports ]] && ! grep -qx -- "${CFG[ADMIN_SSH_PORT]}" <<<"$ports"; then
    die "sshd listens on port(s) ${ports//$'\n'/ } but ADMIN_SSH_PORT=${CFG[ADMIN_SSH_PORT]}; the admin rule would not cover it"
  fi
  local peers
  peers=$(ssh_peers "${CFG[ADMIN_SSH_PORT]}") || die "could not list SSH sessions with 'ss'; refusing to change the firewall blind"
  while IFS= read -r peer; do
    [[ -n $peer ]] || continue
    is_ipv4 "$peer" || die "live SSH session from $peer (not IPv4): ADMIN_IP cannot cover it; refusing"
    ip_in_cidr "$peer" "${CFG[ADMIN_IP]}" ||
      die "live SSH session from $peer is outside ADMIN_IP=${CFG[ADMIN_IP]}; applying would lock it out"
  done <<<"$peers"
}

chain_exists() { iptables -S "$1" >/dev/null 2>&1; }

read_kv() { # read_kv FILE KEY -> value with quotes stripped
  local v
  v=$(sed -n "s/^$2=//p" "$1" 2>/dev/null | tail -n 1)
  v=${v#\"}; v=${v%\"}
  printf '%s' "$v"
}

policy_word() {
  case $1 in DROP) echo deny ;; ACCEPT) echo allow ;; REJECT) echo reject ;; *) echo "$1" ;; esac
}

write_backup() {
  local ts
  ts=$(date -u +%Y%m%dT%H%M%SZ)
  BACKUP_DIR=${CFG[BACKUP_ROOT]}/$ts
  STATE_DIR=$BACKUP_DIR
  install -d -m 700 "${CFG[BACKUP_ROOT]%/*}" "${CFG[BACKUP_ROOT]}" "$BACKUP_DIR"
  iptables-save >"$BACKUP_DIR/iptables.save"
  ip6tables-save >"$BACKUP_DIR/ip6tables.save" 2>/dev/null || true
  ufw status verbose >"$BACKUP_DIR/ufw-status.txt" 2>&1 || true
  tar -C / -czf "$BACKUP_DIR/etc-ufw.tar.gz" etc/ufw etc/default/ufw 2>/dev/null || true
  {
    printf 'ENABLED=%s\n' "$(read_kv /etc/ufw/ufw.conf ENABLED)"
    printf 'LOGLEVEL=%s\n' "$(read_kv /etc/ufw/ufw.conf LOGLEVEL)"
    printf 'INPUT=%s\n' "$(policy_word "$(read_kv /etc/default/ufw DEFAULT_INPUT_POLICY)")"
    printf 'OUTPUT=%s\n' "$(policy_word "$(read_kv /etc/default/ufw DEFAULT_OUTPUT_POLICY)")"
    printf 'FORWARD=%s\n' "$(policy_word "$(read_kv /etc/default/ufw DEFAULT_FORWARD_POLICY)")"
    printf 'EXT_IF=%s\n' "${CFG[EXT_IF]}"
  } >"$BACKUP_DIR/prior.env"
  : >"$BACKUP_DIR/ufw-rules.applied"
  : >"$BACKUP_DIR/ufw-out-rules.applied"
  cp "$CONFIG_FILE" "$BACKUP_DIR/config.env"
  # The exact admin rule, so rollback can recognise it by equality, not by pattern.
  ufw_rules | head -n 1 | cut -f 2 >"$BACKUP_DIR/admin-rule.spec"
  log "Backup written to $BACKUP_DIR"
}

# ------------------------------------------------------------- commands ---

do_steps() {
  local comment spec rule words
  echo "# 1. UFW: admin SSH first, so enabling UFW cannot lock the team out"
  while IFS=$'\t' read -r comment spec; do ufw_add "$comment" "$spec"; done < <(ufw_rules)

  echo "# 2. UFW: deny-by-default perimeter and block logging"
  run ufw default deny incoming
  run ufw default deny routed
  run ufw logging "${CFG[UFW_LOGGING]}"
  run ufw --force enable

  if [[ ${CFG[MANAGE_DOCKER_CHAIN]} == yes ]]; then
    echo "# 3. $CHAIN: restrict Docker-published ports (they bypass UFW)"
    run iptables -N "$CHAIN"
    record docker-chain.created yes
    while IFS= read -r rule; do
      split_rule "$rule"
      run iptables -A "$CHAIN" "${RULE_WORDS[@]}"
    done < <(docker_chain_rules)
    run iptables -I DOCKER-USER 1 -i "${CFG[EXT_IF]}" -j "$CHAIN"
  else
    echo "# 3. $CHAIN: skipped (MANAGE_DOCKER_CHAIN=no)"
  fi

  if [[ ${CFG[OUTBOUND_LOCKDOWN]} == yes ]]; then
    echo "# 4. Outbound: allow the listed destinations, then deny the rest"
    while IFS=$'\t' read -r comment spec; do
      read -r -a words <<<"$spec"
      if [[ $MODE == apply ]] && ufw_rule_exists "$spec"; then
        printf '= already present, left unchanged: ufw %s\n' "$spec"
        continue
      fi
      run ufw "${words[@]}" comment "$comment"
      [[ $MODE == apply && $LAST_OUTPUT == *"Rule added"* ]] && record ufw-out-rules.applied "$spec"
    done < <(ufw_outbound_rules)
    run ufw default deny outgoing
  else
    echo "# 4. Outbound lockdown: skipped (OUTBOUND_LOCKDOWN=no; enable once setup is finished)"
  fi
}

cmd_validate() {
  require_valid_config
  echo "Config $CONFIG_FILE is valid."
}

cmd_plan() {
  require_valid_config
  echo "# PLAN ONLY: nothing below has been run. Config: $CONFIG_FILE"
  echo "# apply would first write a backup under ${CFG[BACKUP_ROOT]}/<timestamp>"
  MODE=plan do_steps
}

cmd_apply() {
  require_valid_config
  require_root apply
  confirm_host
  lockout_guard
  command -v ufw >/dev/null || die "ufw is not installed"
  if [[ ${CFG[MANAGE_DOCKER_CHAIN]} == yes ]]; then
    chain_exists DOCKER-USER || die "DOCKER-USER chain not found; start Docker first or set MANAGE_DOCKER_CHAIN=no"
    chain_exists "$CHAIN" && die "$CHAIN already exists; run 'verify', or 'rollback' the previous apply first"
    ip link show "${CFG[EXT_IF]}" >/dev/null 2>&1 || die "interface ${CFG[EXT_IF]} not found"
  fi
  MODE=plan do_steps
  interactive_confirm "apply the firewall changes above"
  write_backup
  MODE=apply
  do_steps
  echo
  echo "Applied. Backup and rollback state: $BACKUP_DIR"
  echo "Next: run '$SCRIPT_NAME verify', then test from another machine (docs/operations/testing.md)."
}

cmd_ensure_docker_chain() {
  local rule
  require_valid_config
  require_root ensure-docker-chain
  confirm_host
  [[ ${CFG[MANAGE_DOCKER_CHAIN]} == yes ]] || { echo "MANAGE_DOCKER_CHAIN=no; nothing to do"; return 0; }
  chain_exists DOCKER-USER || die "DOCKER-USER chain not found; is Docker running?"
  if chain_exists "$CHAIN"; then
    while IFS= read -r rule; do
      split_rule "$rule"
      iptables -C "$CHAIN" "${RULE_WORDS[@]}" 2>/dev/null ||
        die "$CHAIN exists but differs from the config; inspect it and roll back by hand"
    done < <(docker_chain_rules)
  else
    MODE=apply
    run iptables -N "$CHAIN"
    while IFS= read -r rule; do
      split_rule "$rule"
      run iptables -A "$CHAIN" "${RULE_WORDS[@]}"
    done < <(docker_chain_rules)
  fi
  if ! iptables -C DOCKER-USER -i "${CFG[EXT_IF]}" -j "$CHAIN" 2>/dev/null; then
    MODE=apply run iptables -I DOCKER-USER 1 -i "${CFG[EXT_IF]}" -j "$CHAIN"
  fi
  echo "$CHAIN present and hooked."
}

cmd_status() {
  if (( EUID != 0 )); then
    echo "Not root: firewall state needs root to read. Showing what is readable."
  else
    echo "== ufw status verbose"; ufw status verbose || true
    echo; echo "== iptables -S DOCKER-USER"; iptables -S DOCKER-USER 2>&1 || true
    echo; echo "== iptables -S $CHAIN"; iptables -S "$CHAIN" 2>&1 || true
    echo; echo "== BlackSpider egress chains"
    grep -E '^-N BS_EGRESS' <<<"$(iptables -S 2>/dev/null)" || echo "(none found)"
  fi
  if command -v docker >/dev/null && docker ps >/dev/null 2>&1; then
    echo; echo "== Published container ports"
    docker ps --format '{{.Names}}\t{{.Ports}}'
  fi
}

check_published_ports() {
  local name ports bad=0
  if ! command -v docker >/dev/null || ! docker ps >/dev/null 2>&1; then
    skip "published ports: Docker not reachable"
    return
  fi
  while IFS=$'\t' read -r name ports; do
    [[ -z $ports ]] && continue
    if [[ $ports == *0.0.0.0:* || $ports == *:::* || $ports == *'[::]:'* ]]; then
      fail "container $name publishes on all interfaces: $ports"
      bad=1
    fi
  done < <(docker ps --format '{{.Names}}\t{{.Ports}}')
  (( bad )) || pass "no container publishes a port on all interfaces"
}

cmd_verify() {
  local status rule n_expected n_actual comment spec all_rules
  require_valid_config
  echo "Verifying against $CONFIG_FILE"
  if (( EUID != 0 )); then
    skip "UFW and iptables checks: need root"
  else
    status=$(ufw status verbose 2>&1 || true)
    [[ $status == *"Status: active"* ]] && pass "ufw is active" || fail "ufw is not active"
    [[ $status == *"deny (incoming)"* ]] && pass "default deny incoming" || fail "default incoming is not deny"
    [[ $status == *"deny (routed)"* ]] && pass "default deny routed" || fail "default routed is not deny"
    [[ $status =~ Logging:\ on\ \((low|medium|high|full)\) ]] && pass "ufw logging on (${BASH_REMATCH[1]})" ||
      fail "ufw logging is off (block logs are evidence)"
    while IFS=$'\t' read -r comment spec; do
      # Match the rule itself, not our comment: an equivalent rule the
      # operator added earlier is left as it was and still counts.
      if ufw_rule_exists "$spec"; then
        pass "ufw rule present: $spec"
      else
        fail "ufw rule missing: $comment ($spec)"
      fi
    done < <(ufw_rules)
    if [[ ${CFG[OUTBOUND_LOCKDOWN]} == yes ]]; then
      [[ $status == *"deny (outgoing)"* ]] && pass "default deny outgoing" || fail "default outgoing is not deny"
    fi

    if [[ ${CFG[MANAGE_DOCKER_CHAIN]} == yes ]]; then
      if ! chain_exists DOCKER-USER; then
        fail "DOCKER-USER chain missing (is Docker running?)"
      elif ! chain_exists "$CHAIN"; then
        fail "$CHAIN chain missing"
      else
        while IFS= read -r rule; do
          split_rule "$rule"
          iptables -C "$CHAIN" "${RULE_WORDS[@]}" 2>/dev/null && pass "$CHAIN: ${rule//|/ }" ||
            fail "$CHAIN missing: ${rule//|/ }"
        done < <(docker_chain_rules)
        n_expected=$(docker_chain_rules | wc -l)
        n_actual=$(grep -c '^-A ' <<<"$(iptables -S "$CHAIN")" || true)
        (( n_actual == n_expected )) && pass "$CHAIN has exactly $n_expected rules" ||
          fail "$CHAIN has $n_actual rules, expected $n_expected"
        iptables -C DOCKER-USER -i "${CFG[EXT_IF]}" -j "$CHAIN" 2>/dev/null &&
          pass "DOCKER-USER jumps to $CHAIN for ${CFG[EXT_IF]}" || fail "DOCKER-USER does not jump to $CHAIN"
      fi
    fi

    # Capture first: `iptables -S | grep -q` can fail under pipefail when grep
    # exits early and iptables gets SIGPIPE.
    all_rules=$(iptables -S 2>/dev/null || true)
    if grep -qE '^-N BS_EGRESS' <<<"$all_rules"; then
      pass "BlackSpider egress chains present"
    elif [[ ${CFG[EXPECT_BLACKSPIDER_CHAINS]} == yes ]]; then
      fail "BlackSpider egress chains (BS_EGRESS_*) not found; run its egress-firewall.sh status"
    else
      warn "BlackSpider egress chains not found (EXPECT_BLACKSPIDER_CHAINS=no)"
    fi
  fi
  check_published_ports
  echo
  echo "Result: $FAILS failed, $WARNS warnings, $SKIPS skipped."
  echo "Reading rules is not proof: run the isolation tests from another machine (docs/operations/testing.md)."
  (( FAILS == 0 )) || return 1
  (( SKIPS == 0 )) || return 3
  return 0
}

cmd_rollback() {
  local prior ext_if spec words ssh_kept=no i
  local -a rules out_rules
  [[ -n $BACKUP_DIR ]] || die "rollback needs --backup DIR"
  [[ -f $BACKUP_DIR/prior.env ]] || die "$BACKUP_DIR does not look like a backup written by apply"
  require_root rollback
  confirm_host
  prior=$BACKUP_DIR/prior.env
  ext_if=$(read_kv "$prior" EXT_IF)
  local admin_spec="" live_ssh=no admin_port
  [[ -f $BACKUP_DIR/admin-rule.spec ]] && admin_spec=$(<"$BACKUP_DIR/admin-rule.spec")
  admin_port=${admin_spec##* port }; admin_port=${admin_port%% *}
  if [[ -n ${SSH_CONNECTION:-} ]] || { [[ $admin_port =~ ^[0-9]+$ ]] && [[ -n $(ssh_peers "$admin_port" 2>/dev/null) ]]; }; then
    live_ssh=yes
  fi
  mapfile -t rules <"$BACKUP_DIR/ufw-rules.applied"
  mapfile -t out_rules <"$BACKUP_DIR/ufw-out-rules.applied"

  echo "Rollback plan from $BACKUP_DIR:"
  [[ -f $BACKUP_DIR/docker-chain.created ]] && echo "  - unhook and delete $CHAIN"
  echo "  - restore UFW defaults: incoming=$(read_kv "$prior" INPUT) outgoing=$(read_kv "$prior" OUTPUT) routed=$(read_kv "$prior" FORWARD)"
  echo "  - restore UFW enabled=$(read_kv "$prior" ENABLED) logging=$(read_kv "$prior" LOGLEVEL)"
  echo "  - delete ${#rules[@]} inbound and ${#out_rules[@]} outbound UFW rules added by apply"
  interactive_confirm "roll back the firewall changes"
  MODE=apply

  if [[ -f $BACKUP_DIR/docker-chain.created ]]; then
    while iptables -C DOCKER-USER -i "$ext_if" -j "$CHAIN" 2>/dev/null; do
      run iptables -D DOCKER-USER -i "$ext_if" -j "$CHAIN"
    done
    if chain_exists "$CHAIN"; then
      run iptables -F "$CHAIN"   # our own chain only
      run iptables -X "$CHAIN"
    fi
  fi

  # Outgoing default first, so removing allow-out rules cannot cut the host off.
  for i in INPUT OUTPUT FORWARD ENABLED; do
    [[ -n $(read_kv "$prior" "$i") ]] || die "$prior has no $i value; restore $BACKUP_DIR/etc-ufw.tar.gz by hand"
  done
  run ufw default "$(read_kv "$prior" OUTPUT)" outgoing
  for spec in "${out_rules[@]}"; do
    [[ -n $spec ]] || continue
    read -r -a words <<<"$spec"
    run ufw --force delete "${words[@]}"
  done
  run ufw default "$(read_kv "$prior" INPUT)" incoming
  run ufw default "$(read_kv "$prior" FORWARD)" routed
  if [[ $(read_kv "$prior" ENABLED) != yes ]]; then
    run ufw --force disable
  fi

  for (( i = ${#rules[@]} - 1; i >= 0; i-- )); do
    spec=${rules[i]}
    [[ -n $spec ]] || continue
    # Keep exactly the saved admin rule if removing it could cut a live SSH session.
    if [[ -n $admin_spec && $spec == "$admin_spec" && $live_ssh == yes ]] &&
       [[ $(read_kv "$prior" ENABLED) == yes && $(read_kv "$prior" INPUT) != allow ]]; then
      echo "Keeping admin SSH rule ($spec): removing it could end this SSH session. Delete it by hand if intended."
      ssh_kept=yes
      continue
    fi
    read -r -a words <<<"$spec"
    run ufw --force delete "${words[@]}"
  done

  local lvl
  lvl=$(read_kv "$prior" LOGLEVEL)
  [[ -n $lvl ]] && run ufw logging "$lvl"
  echo
  if [[ $ssh_kept == yes ]]; then
    echo "Rollback finished. The admin SSH rule was kept."
  else
    echo "Rollback finished."
  fi
}

# ----------------------------------------------------------------- main ---

main() {
  local cmd=plan
  if [[ $# -gt 0 && $1 != -* ]]; then cmd=$1; shift; fi
  while [[ $# -gt 0 ]]; do
    case $1 in
      --config) CONFIG_FILE=${2:?--config needs a value}; shift 2 ;;
      --confirm-host) CONFIRM_HOST=${2:?--confirm-host needs a value}; shift 2 ;;
      --non-interactive) NON_INTERACTIVE=yes; shift ;;
      --backup) BACKUP_DIR=${2:?--backup needs a value}; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) usage >&2; die "unknown option: $1" ;;
    esac
  done
  case $cmd in
    help) usage; exit 0 ;;
    validate|plan|apply|ensure-docker-chain|status|verify) load_config "$CONFIG_FILE" ;;
    rollback) ;;
    *) usage >&2; die "unknown command: $cmd" ;;
  esac
  case $cmd in
    validate) cmd_validate ;;
    plan) cmd_plan ;;
    apply) cmd_apply ;;
    ensure-docker-chain) cmd_ensure_docker_chain ;;
    status) cmd_status ;;
    verify) cmd_verify ;;
    rollback) cmd_rollback ;;
  esac
}

# Allow `source` for unit tests without running main.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  main "$@"
fi
