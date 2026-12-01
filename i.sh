#!/usr/bin/env bash
# shellcheck disable=SC2015
# HERCULES-STEP: p4-01-helper
# Hercules test server, step p4-01: installs the pull helper (built by tools/build-helper.sh,
# do not edit the built file). Owner guide: README.md; design: HELPER_DESIGN.md.
# The helper fetches signed jobs from a private GitHub repository every 2 minutes (outgoing
# only; nothing listens), runs only steps from the list on this server, and posts signed
# results to a second repository. Dangerous steps wait for hh-approve on this console.
# Creates ONLY: user hhelper; /etc/hercules-helper (config, known_hosts, allowed_signers,
# manifest, keys/, rsign/); /var/lib/hercules-helper (inbox, outbox, pub, state); 2 services
# and 1 timer in /etc/systemd/system; /usr/local/lib/hercules-helper; the commands hh-status,
# hh-approve, hh-revoke, hh-remove; a new /root/hercules/run.sh (same checks + a lock);
# /root/hercules/STOP on the first install (the helper stays PAUSED until you remove it).
# Re-running keeps all keys, the sequence number, the key list and the step list.
set -uo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
STEP="p4-01 helper"
LOG=/root/hercules/logs/p4-01-helper.log
fail() { echo "FAIL: $1"; echo "RESULT $STEP: FAIL (details: $LOG)"; exit 1; }
# @@BUILD-PARAMETERS@@
JOBS_URL=ssh://git@ssh.github.com:443/Olympus007Hercules/hestia-helper-jobs.git
RESULTS_URL=ssh://git@ssh.github.com:443/Olympus007Hercules/hestia-helper-results.git
KNOWN_HOSTS=\[ssh.github.com\]:443\ ssh-ed25519\ AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl
FIRST_KEY=ssh-ed25519\ AAAAC3NzaC1lZDI1NTE5AAAAIK0oWHfraTKtKydnMpELhMt8ELjJy6wiy38HSl7mJn8F
FIRST_KEY_VB=20261215051333Z
[ "$(id -u)" = 0 ] || fail "run as root"
umask 077
mkdir -p /root/hercules/logs || fail "cannot create /root/hercules/logs"
echo "== HERCULES $STEP =="
exec 9>/root/hercules/.lock
flock -n 9 || fail "another step or a helper job is running: try again in a few minutes"
bash /root/hercules/p2-07-report.sh >/root/hercules/logs/p4-gate.log 2>&1 \
  || fail "Phase 2 report does not pass: run p2-07 and fix it first"
echo "phase 2 check: PASS"
[ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" = yes ] \
  || fail "clock not synced (wait a minute and try again)"
for t in git ssh ssh-keygen python3 flock timeout systemd-run useradd sha256sum; do
  command -v "$t" >/dev/null 2>&1 || fail "program $t is missing (nothing installed)"
done
echo "programs needed: present (nothing new installed)"
FIRST=0; [ -d /etc/hercules-helper ] || FIRST=1
PAUSE_ADDED=0
if [ ! -e /root/hercules/STOP ]; then
  : > /root/hercules/STOP || fail "cannot create /root/hercules/STOP"
  [ "$FIRST" = 1 ] || PAUSE_ADDED=1
fi
echo "pause file: present while installing"
if ! getent passwd hhelper >/dev/null; then
  useradd --system --user-group --no-create-home --home-dir /nonexistent \
    --shell /usr/sbin/nologin hhelper >>"$LOG" 2>&1 || fail "could not create user hhelper"
fi
HU=$(id -u hhelper) && HG=$(id -g hhelper) || fail "user hhelper unreadable"
E=/etc/hercules-helper V=/var/lib/hercules-helper
mk() { install -d -m "$1" -o "$2" -g "$3" "$4" || fail "could not create $4"; }
mk 0755 root root "$E"; mk 0750 root hhelper "$E/keys"; mk 0700 root root "$E/rsign"
mk 0755 root root "$V"; mk 0700 hhelper hhelper "$V/inbox"; mk 0750 root hhelper "$V/outbox"
mk 0755 root root "$V/pub"; mk 0700 root root "$V/state"; mk 0700 root root "$V/state/approved"
mk 0755 root root /usr/local/lib/hercules-helper
newkey() { # file comment ; never overwrites, never prints the private key
  [ -f "$1" ] && return 0
  ssh-keygen -q -t ed25519 -N '' -C "$2" -f "$1" >>"$LOG" 2>&1 || fail "could not create $1"
}
newkey "$E/keys/jobs.key" "hercules-helper jobs read"
newkey "$E/keys/results.key" "hercules-helper results write"
newkey "$E/rsign/result-sign.key" "hercules-helper result signing"
# Deploy keys: readable by root and the fetch service's group only. Signing key: root only.
for k in "$E/keys/jobs.key" "$E/keys/results.key"; do
  chown root:hhelper "$k" && chmod 0440 "$k" && chown root:root "$k.pub" && chmod 0444 "$k.pub" \
    || fail "could not set owner and mode of $k"
  [ "$(stat -c '%U %G %a' "$k")" = "root hhelper 440" ] || fail "$k: want root hhelper 440"
done
k=$E/rsign/result-sign.key
chown root:root "$k" "$k.pub" && chmod 0400 "$k" && chmod 0444 "$k.pub" || fail "mode of $k"
[ "$(stat -c '%U %a' "$k")" = "root 400" ] || fail "$k: want root 400"
MID=$(head -c 64 /etc/machine-id 2>/dev/null) || fail "no /etc/machine-id"
[[ $MID =~ ^[0-9a-f]{32}$ ]] || fail "/etc/machine-id: unexpected format"
HOST_ID=$(printf '%shercules-helper' "$MID" | sha256sum | cut -c1-16)
STAGED_MANIFEST=$(mktemp) || fail "mktemp"
put() { # mode dest ; content on stdin, replaced in one step
  cat > "$2.hh-new" && chmod "$1" "$2.hh-new" && chown root:root "$2.hh-new" \
    && mv -f "$2.hh-new" "$2" || fail "could not write $2"
}
# @@FILES@@
put 0644 /usr/local/lib/hercules-helper/common.sh <<'HH_FILE_END__usr_local_lib_hercules_helper_common_sh'
# Hercules pull helper: shared checks. Sourced by hh-fetch.sh, hh-run.sh and hh-approve.
# Nothing here runs a step. All parsing is fail-closed: anything unexpected is refused.
# shellcheck shell=bash disable=SC2034
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C
HH_ETC=/etc/hercules-helper
HH_LIB=/usr/local/lib/hercules-helper
HH_VAR=/var/lib/hercules-helper
HH_INBOX=$HH_VAR/inbox
HH_OUTBOX=$HH_VAR/outbox
HH_PUB=$HH_VAR/pub
HH_STATE=$HH_VAR/state
HH_SIGNERS=$HH_ETC/allowed_signers
HH_MANIFEST=$HH_ETC/manifest
CAP_JOB=2048
CAP_SIG=4096
CAP_SCRIPT=65536
CAP_MANIFEST=16384
RE_STEP='^[a-z0-9][a-z0-9-]{2,39}$'
RE_TIME='^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'
RE_HEX16='^[0-9a-f]{16}$'
RE_HEX64='^[0-9a-f]{64}$'
RE_SEQ='^[1-9][0-9]{0,8}$'
SSHPUB_PREFIX=AAAAC3NzaC1lZDI1NTE5AAAAI
VALID_DAYS=14

# Config: fixed keys, plain values, never sourced as shell.
load_config() {
  local f=$HH_ETC/config line k v n=0
  HOST_ID="" JOBS_URL="" RESULTS_URL=""
  [ -f "$f" ] || return 1
  while IFS= read -r line; do
    case $line in ''|'#'*) continue ;; esac
    k=${line%%=*}; v=${line#*=}
    case $k in
      HOST_ID) HOST_ID=$v; n=$((n+1)) ;;
      JOBS_URL) JOBS_URL=$v; n=$((n+1)) ;;
      RESULTS_URL) RESULTS_URL=$v; n=$((n+1)) ;;
      *) return 1 ;;
    esac
  done < "$f"
  local re_url='^ssh://git@[a-z0-9.-]+(:[0-9]{1,5})?/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\.git$'
  [ "$n" = 3 ] && [[ $HOST_ID =~ $RE_HEX16 ]] && [[ $JOBS_URL =~ $re_url ]] \
    && [[ $RESULTS_URL =~ $re_url ]]
}

# Only printable ASCII and newlines, ends with a newline, not empty.
printable_file() {
  local f=$1
  [ -s "$f" ] || return 1
  [ -z "$(tail -c1 "$f")" ] || return 1
  [ "$(tr -d '\n -~' < "$f" | wc -c)" = 0 ]
}

# "YYYY-MM-DDTHH:MM:SSZ" -> epoch seconds; refuses anything that does not round-trip.
to_epoch() {
  local v=$1 e
  [[ $v =~ $RE_TIME ]] || return 1
  e=$(date -u -d "$v" +%s 2>/dev/null) || return 1
  [ "$(date -u -d "@$e" +%Y-%m-%dT%H:%M:%SZ)" = "$v" ] || return 1
  echo "$e"
}

# Argument kinds (fixed in code, the manifest only names them).
check_arg() {
  local kind=$1 v=$2
  case $kind in
    int) [[ $v =~ ^[1-9][0-9]{0,4}$ ]] ;;
    name) [[ $v =~ ^[a-z0-9-]{1,40}$ ]] ;;
    date) [[ $v =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] \
            && [ "$(date -u -d "$v" +%F 2>/dev/null)" = "$v" ] ;;
    sshpub) [[ $v =~ ^${SSHPUB_PREFIX}[A-Za-z0-9+/]{43}$ ]] ;;
    sha256) [[ $v =~ $RE_HEX64 ]] ;;
    *) return 1 ;;
  esac
}

# Job file: fixed lines in a fixed order. Sets J_* and J_ARGS. Parses only, trusts nothing.
parse_job() {
  local f=$1 i
  local -a L
  J_HOST="" J_SEQ="" J_ISSUED="" J_EXPIRES="" J_MANIFEST="" J_STEP=""; J_ARGS=()
  [ "$(stat -c %s "$f")" -le "$CAP_JOB" ] || return 1
  printable_file "$f" || return 1
  mapfile -t L < "$f"
  [ "${#L[@]}" -ge 7 ] && [ "${#L[@]}" -le 11 ] || return 1
  [ "${L[0]}" = "hercules-job v1" ] || return 1
  [[ ${L[1]} =~ ^host=([0-9a-f]{16})$ ]] && J_HOST=${BASH_REMATCH[1]} || return 1
  [[ ${L[2]} =~ ^seq=([1-9][0-9]{0,8})$ ]] && J_SEQ=${BASH_REMATCH[1]} || return 1
  [[ ${L[3]} =~ ^issued=(.*)$ ]] && J_ISSUED=${BASH_REMATCH[1]} || return 1
  [[ ${L[4]} =~ ^expires=(.*)$ ]] && J_EXPIRES=${BASH_REMATCH[1]} || return 1
  [[ $J_ISSUED =~ $RE_TIME ]] && [[ $J_EXPIRES =~ $RE_TIME ]] || return 1
  [[ ${L[5]} =~ ^manifest=([0-9a-f]{64})$ ]] && J_MANIFEST=${BASH_REMATCH[1]} || return 1
  [[ ${L[6]} =~ ^step=(.*)$ ]] && J_STEP=${BASH_REMATCH[1]} || return 1
  [[ $J_STEP =~ $RE_STEP ]] || return 1
  for ((i = 7; i < ${#L[@]}; i++)); do
    [[ ${L[i]} =~ ^arg$((i - 6))=([A-Za-z0-9+/:-]{1,80})$ ]] || return 1
    J_ARGS+=("${BASH_REMATCH[1]}")
  done
}

# Manifest: "name sha256 tier timeout kinds description". Names starting h- are reserved.
validate_manifest() {
  local f=$1 line n=0 name sha tier to kinds desc k
  local -A seen=()
  [ "$(stat -c %s "$f")" -le "$CAP_MANIFEST" ] || return 1
  printable_file "$f" || return 1
  while IFS= read -r line; do
    case $line in ''|'#'*) continue ;; esac
    read -r name sha tier to kinds desc <<< "$line"
    [[ $name =~ $RE_STEP ]] && [[ $name != h-* ]] || return 1
    case $name in run|p0-runner|p4-01-helper) return 1 ;; esac  # never overwrite the runner
    [ -z "${seen[$name]:-}" ] || return 1
    seen[$name]=1
    [[ $sha =~ $RE_HEX64 ]] || return 1
    [ "$tier" = routine ] || [ "$tier" = protected ] || return 1
    [[ $to =~ ^[1-9][0-9]?$ ]] && [ "$to" -le 60 ] || return 1
    if [ "$kinds" != - ]; then
      [[ $kinds =~ ^[a-z0-9]+(,[a-z0-9]+){0,3}$ ]] || return 1
      for k in ${kinds//,/ }; do
        case $k in int|name|date) ;; *) return 1 ;; esac
      done
    fi
    [ -n "$desc" ] && [ "${#desc}" -le 100 ] || return 1
    n=$((n+1))
  done < "$f"
  [ "$n" -ge 1 ]
}

# Sets M_SHA M_TIER M_TIMEOUT M_KINDS M_DESC M_BUILTIN for a step name.
lookup_step() {
  local name=$1 f=${2:-$HH_MANIFEST} line n sha tier to kinds desc
  M_SHA="" M_TIER="" M_TIMEOUT="" M_KINDS="" M_DESC="" M_BUILTIN=0
  case $name in
    h-key) M_TIER=protected M_TIMEOUT=1 M_KINDS=sshpub M_BUILTIN=1
           M_DESC="Replace the coordinator signing key (valid $VALID_DAYS days)"; return 0 ;;
    h-manifest) M_TIER=protected M_TIMEOUT=1 M_KINDS=sha256 M_BUILTIN=1
           M_DESC="Replace the list of allowed steps"; return 0 ;;
    h-*) return 1 ;;
  esac
  while IFS= read -r line; do
    case $line in ''|'#'*) continue ;; esac
    read -r n sha tier to kinds desc <<< "$line"
    if [ "$n" = "$name" ]; then
      M_SHA=$sha M_TIER=$tier M_TIMEOUT=$to M_KINDS=$kinds M_DESC=$desc
      return 0
    fi
  done < "$f"
  return 1
}

# Arguments of the parsed job against the step's kinds.
check_job_args() {
  local -a kinds=()
  local i
  [ "$M_KINDS" = - ] || IFS=, read -r -a kinds <<< "$M_KINDS"
  [ "${#kinds[@]}" = "${#J_ARGS[@]}" ] || return 1
  for ((i = 0; i < ${#kinds[@]}; i++)); do
    check_arg "${kinds[i]}" "${J_ARGS[i]}" || return 1
  done
}

# Verify time for signatures, as ssh-keygen wants it.
vt_of() { date -u -d "@$1" +%Y%m%d%H%M%SZ; }

# Is there a coordinator line whose valid-before is after the verify time?
coordinator_key_valid() {
  local vt=$1 vb
  vb=$(sed -n 's/^coordinator namespaces="hercules-job",valid-before="\([0-9]\{14\}Z\)" .*/\1/p' \
    "$HH_SIGNERS" 2>/dev/null | head -n 1)
  [ -n "$vb" ] && [[ $vb > $vt ]]
}

sig_ok() { # file sig signers-file verify-time
  [ -f "$2" ] && [ "$(stat -c %s "$2")" -le "$CAP_SIG" ] || return 1
  ssh-keygen -Y verify -f "$3" -I coordinator -n hercules-job -s "$2" -Overify-time="$4" \
    < "$1" >/dev/null 2>&1
}

# Signature rule. Normal jobs: the current coordinator key. h-key: the NEW key (newsig) and,
# while a valid coordinator key exists, ALSO the current key (sig). Needs parse_job first.
verify_job_sig() { # dir verify-time tmpdir
  local d=$1 vt=$2 t=$3
  if [ "$J_STEP" = h-key ]; then
    [ "${#J_ARGS[@]}" = 1 ] && check_arg sshpub "${J_ARGS[0]}" || return 1
    printf 'coordinator namespaces="hercules-job" ssh-ed25519 %s\n' "${J_ARGS[0]}" > "$t/newkey"
    sig_ok "$d/job" "$d/job.newsig" "$t/newkey" "$vt" || return 1
    if coordinator_key_valid "$vt"; then
      sig_ok "$d/job" "$d/job.sig" "$HH_SIGNERS" "$vt" || return 1
    fi
    return 0
  fi
  sig_ok "$d/job" "$d/job.sig" "$HH_SIGNERS" "$vt"
}

# 16-hex fingerprint of a public key text (as in p3-01).
fp16() { printf '%s' "$1" | sha256sum | cut -c1-16; }
HH_FILE_END__usr_local_lib_hercules_helper_common_sh
put 0755 /usr/local/lib/hercules-helper/saferead.py <<'HH_FILE_END__usr_local_lib_hercules_helper_saferead_py'
#!/usr/bin/python3 -I
# Hercules pull helper: copy ONE file that another user controls, safely (review B2).
#   saferead.py SRC DST MAXBYTES      DST is created new (mode 0600); "-" writes to stdout
# Opens SRC once without following a link and without blocking (no FIFO tricks), requires a
# regular file of at most MAXBYTES, reads it through that one open handle. Exit 0 = copied,
# 3 = SRC missing, 4 = refused (link, not a regular file, too big, read error).
import os, stat, sys
src, dst, cap = sys.argv[1], sys.argv[2], int(sys.argv[3])
try:
    fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC)
except FileNotFoundError:
    sys.exit(3)
except OSError:
    sys.exit(4)
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_size > cap:
        sys.exit(4)
    data = b""
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        data += chunk
        if len(data) > cap:
            sys.exit(4)
finally:
    os.close(fd)
if dst == "-":
    sys.stdout.buffer.write(data)
    sys.exit(0)
out = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
with os.fdopen(out, "wb") as f:
    f.write(data)
HH_FILE_END__usr_local_lib_hercules_helper_saferead_py
put 0755 /usr/local/lib/hercules-helper/filter.py <<'HH_FILE_END__usr_local_lib_hercules_helper_filter_py'
#!/usr/bin/python3 -I
# Hercules pull helper: the report part of a result (review S4). Reads a step's output on
# stdin, writes at most 60 lines of at most 160 characters to stdout.
# 1. Only printable ASCII is kept (terminal codes and other bytes are dropped).
# 2. Only report lines are kept: starting with ok, FAIL, info, note, RESULT, == HERCULES,
#    paste check (after leading blanks). All other lines are dropped.
# 3. Defence in depth (the steps print no secrets): a WHOLE line is replaced, BEFORE it is
#    cut to 160 characters, if it contains a secret word followed by = or : (any letter
#    case), a private key or token marker, or a run of 32 or more base64/base64url/hex chars.
import re, sys
KEEP = re.compile(r"^\s*(ok\b|FAIL|info\b|note\b|RESULT\b|== HERCULES|paste check)")
WORDS = re.compile(r"(passw(or)?d|secret|token|api[_-]?key|private[_-]?key|credential"
                   r"|auth[_-]?key|access[_-]?key|jwt)\s*[=:]", re.I)
MARKS = re.compile(r"PRIVATE KEY|AGE-SECRET-KEY|eyJ[A-Za-z0-9_-]{5,}|ghp_|gho_|ghs_|github_pat_"
                   r"|sk-[A-Za-z0-9]{8,}|xox[abp]-", re.I)
LONG = re.compile(r"[A-Za-z0-9+/=_-]{32,}")
out = []
for raw in sys.stdin.buffer.read().split(b"\n"):
    line = bytes(c for c in raw if 32 <= c <= 126).decode("ascii")
    if not KEEP.match(line):
        continue
    if WORDS.search(line) or MARKS.search(line) or LONG.search(line):
        line = "[line removed by filter]"
    out.append(line[:160])
for line in out[-60:]:
    print(line)
HH_FILE_END__usr_local_lib_hercules_helper_filter_py
put 0755 /usr/local/lib/hercules-helper/hh-fetch.sh <<'HH_FILE_END__usr_local_lib_hercules_helper_hh_fetch_sh'
#!/usr/bin/env bash
# shellcheck disable=SC2015
# Hercules pull helper, fetch service (runs as user hhelper, sandboxed, no root).
# 1. Posts the results the root run service left in the outbox (results repo, write key).
# 2. Fetches the jobs repo (read key), finds the NEXT job for this server, checks its
#    signature and copies job, signature(s) and the step script or proposed manifest into
#    the inbox. It never runs anything. The root run service re-checks all of it.
# Git works in a fresh tmpfs ($HOME, 64 MB = the download limit), without a working tree.
# Logs go to the journal (stdout). Exit 1 only when the jobs repo could not be read.
set -uo pipefail
# shellcheck source=common.sh
. /usr/local/lib/hercules-helper/common.sh
umask 077
T=${HOME:-/run/hh-fetch}
CRED=$HH_ETC/keys  # deploy keys: root:hhelper 0440, folder 0750
STATUS=$HH_INBOX/status
log() { echo "hh-fetch: $*"; }
status() { # ok|error REASON ; keeps the time of the FIRST error ("since")
  local since now
  now=$(date -u +%s)
  if [ "$1" = error ]; then
    since=$(sed -n 's/^error \([0-9]\{1,12\}\) .*/\1/p' "$STATUS" 2>/dev/null | head -n 1)
    printf 'error %s %s\n' "${since:-$now}" "$2" > "$STATUS.tmp"
  else
    printf 'ok %s %s\n' "$now" "$2" > "$STATUS.tmp"
  fi
  mv -f "$STATUS.tmp" "$STATUS"
}
die() { log "$1"; status error "$1"; exit 1; }
[ "$(id -un)" = hhelper ] || { log "must run as hhelper"; exit 1; }
load_config || die "config unreadable"
[ -d "$T" ] && [ -w "$T" ] || die "no private work folder"
export HOME=$T GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0
export GIT_AUTHOR_NAME=hercules-helper GIT_AUTHOR_EMAIL=helper@invalid
export GIT_COMMITTER_NAME=hercules-helper GIT_COMMITTER_EMAIL=helper@invalid
ssh_cmd() { # key file -> GIT_SSH_COMMAND (a path, never a secret value)
  printf '%s' "ssh -F none -i $1 -o UserKnownHostsFile=$HH_ETC/known_hosts" \
    " -o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519" \
    " -o UpdateHostKeys=no -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes" \
    " -o IdentityAgent=none -o BatchMode=yes -o ProxyCommand=none -o PermitLocalCommand=no" \
    " -o ConnectTimeout=20 -o ServerAliveInterval=15 -o ServerAliveCountMax=2"
}
G() {
  timeout 90 git -c protocol.allow=never -c protocol.ssh.allow=always \
    -c core.hooksPath=/dev/null -c transfer.fsckObjects=true -c fetch.fsckObjects=true \
    -c init.defaultBranch=main -c gc.auto=0 "$@"
}

# ---- 1. post results -------------------------------------------------------------------
post_results() {
  local r=$T/results.git heads parent="" tree base="" f n c
  export GIT_SSH_COMMAND; GIT_SSH_COMMAND=$(ssh_cmd "$CRED/results.key")
  ls "$HH_OUTBOX"/*.txt >/dev/null 2>&1 || return 0
  rm -rf "$r"; G init -q --bare "$r" || return 1
  heads=$(G -C "$r" ls-remote "$RESULTS_URL" refs/heads/main) || { log "results: no access"; return 1; }
  if [ -n "$heads" ]; then
    G -C "$r" fetch -q --depth 1 --no-tags "$RESULTS_URL" +refs/heads/main:refs/heads/main \
      || { log "results: fetch failed"; return 1; }
    parent=$(G -C "$r" rev-parse refs/heads/main) || return 1
    base=$(G -C "$r" rev-parse "refs/heads/main^{tree}") || return 1
  fi
  export GIT_INDEX_FILE=$T/results.index
  rm -f "$GIT_INDEX_FILE"
  if [ -n "$parent" ]; then G -C "$r" read-tree refs/heads/main || return 1; fi
  for f in "$HH_OUTBOX"/*.txt "$HH_OUTBOX"/*.txt.sig; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    n=${f##*/}
    [[ $n =~ ^[1-9][0-9]{0,8}(\.wait)?\.txt(\.sig)?$ ]] || continue
    c=$(G -C "$r" hash-object -w -- "$f") || return 1
    G -C "$r" update-index --add --cacheinfo "100644,$c,results/$HOST_ID/$n" || return 1
  done
  tree=$(G -C "$r" write-tree) || return 1
  unset GIT_INDEX_FILE
  if [ "$tree" = "$base" ]; then return 0; fi
  if [ -n "$parent" ]; then
    c=$(G -C "$r" commit-tree "$tree" -p "$parent" -m "results from $HOST_ID") || return 1
  else
    c=$(G -C "$r" commit-tree "$tree" -m "results from $HOST_ID") || return 1
  fi
  G -C "$r" push -q "$RESULTS_URL" "$c:refs/heads/main" || { log "results: push refused"; return 1; }
  log "results: posted"
}
post_results || post_results || log "results: not posted this time (kept in outbox)"
unset GIT_INDEX_FILE
rm -rf "$T/results.git" "$T/results.index"

# ---- 2. fetch the next job -------------------------------------------------------------
export GIT_SSH_COMMAND; GIT_SSH_COMMAND=$(ssh_cmd "$CRED/jobs.key")
J=$T/jobs.git
rm -rf "$J"
G init -q --bare "$J" || die "git init failed"
HEADS=$(G -C "$J" ls-remote "$JOBS_URL" refs/heads/main) || die "cannot read jobs repository"
if [ -z "$HEADS" ]; then rm -f "$HH_INBOX/job"; status ok "jobs repository empty"; exit 0; fi
G -C "$J" fetch -q --depth 1 --no-tags "$JOBS_URL" +refs/heads/main:refs/heads/main \
  || die "cannot read jobs repository"
LAST=$(head -c 20 "$HH_PUB/seq" 2>/dev/null || echo 0)
[[ $LAST =~ ^(0|[1-9][0-9]{0,8})$ ]] || die "sequence file unreadable"
NEXT=$((LAST + 1))
blob() { # repo-path cap dest -> 0 copied, 1 missing, 2 too big/bad
  local s
  G -C "$J" cat-file -e "refs/heads/main:$1" 2>/dev/null || return 1
  [ "$(G -C "$J" cat-file -t "refs/heads/main:$1")" = blob ] || return 2
  s=$(G -C "$J" cat-file -s "refs/heads/main:$1") || return 2
  [[ $s =~ ^[0-9]+$ ]] && [ "$s" -le "$2" ] || return 2
  G -C "$J" cat-file blob "refs/heads/main:$1" > "$3" || return 2
}
clear_inbox() { rm -f "$HH_INBOX"/job "$HH_INBOX"/job.sig "$HH_INBOX"/job.newsig \
  "$HH_INBOX"/script "$HH_INBOX"/manifest.new; }
N=$T/new; rm -rf "$N"; mkdir -m 700 "$N"
P="jobs/$HOST_ID/$NEXT.job"
blob "$P" "$CAP_JOB" "$N/job"; rc=$?
if [ "$rc" = 1 ]; then clear_inbox; status ok "no job $NEXT"; exit 0; fi
[ "$rc" = 0 ] || { clear_inbox; status ok "job $NEXT refused: too big"; exit 0; }
blob "$P.sig" "$CAP_SIG" "$N/job.sig"
blob "$P.newsig" "$CAP_SIG" "$N/job.newsig"
if ! parse_job "$N/job" || [ "$J_SEQ" != "$NEXT" ] || [ "$J_HOST" != "$HOST_ID" ] \
    || ! verify_job_sig "$N" "$(vt_of "$(date -u +%s)")" "$N"; then
  clear_inbox; log "job $NEXT ignored: format, host, number or signature wrong"
  status ok "job $NEXT ignored (not validly signed for this server)"; exit 0
fi
case $J_STEP in
  h-manifest) blob "manifest/${J_ARGS[0]}.txt" "$CAP_MANIFEST" "$N/manifest.new" ;;
  h-*) ;;
  *) blob "steps/$J_STEP.sh" "$CAP_SCRIPT" "$N/script" ;;
esac
clear_inbox
for f in job.sig job.newsig script manifest.new job; do  # job last: the run service keys on it
  [ -f "$N/$f" ] || continue
  cp "$N/$f" "$HH_INBOX/.$f.tmp" && mv -f "$HH_INBOX/.$f.tmp" "$HH_INBOX/$f" \
    || die "cannot write inbox"
done
log "job $NEXT ($J_STEP): fetched, signature ok"
status ok "job $NEXT fetched"
exit 0
HH_FILE_END__usr_local_lib_hercules_helper_hh_fetch_sh
put 0700 /usr/local/lib/hercules-helper/hh-run.sh <<'HH_FILE_END__usr_local_lib_hercules_helper_hh_run_sh'
#!/usr/bin/env bash
# shellcheck disable=SC2015
# Hercules pull helper, run service (root). Re-checks everything the fetch service left in
# the inbox, from a root-only copy, and runs at most ONE listed step.
#   STOP file -> nothing. Lock (shared with the paste runner) -> one step at a time.
#   Clock synced and not behind the stored high-water time (review S3).
#   Signature, host, sequence (only a valid job for this host counts, S2), times, manifest
#   hash, step, arguments, script SHA-256, tier; protected steps need hh-approve.
# Results are filtered and signed HERE (S1) into the root-owned outbox (B2).
set -uo pipefail
# shellcheck source=common.sh
. /usr/local/lib/hercules-helper/common.sh
umask 077
LOGF=/root/hercules/logs/helper.log
STAGE=$HH_STATE/stage
APPROVED=$HH_STATE/approved
RSIGN=$HH_ETC/rsign/result-sign.key
log() {
  local f=$LOGF
  mkdir -p /root/hercules/logs
  if [ -f "$f" ] && [ "$(stat -c %s "$f")" -gt 1048576 ]; then mv -f "$f" "$f.1"; fi
  printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >> "$f"
  echo "hh-run: $*"
}
pub_status() { printf '%s\n' "$*" > "$HH_PUB/status.tmp" && mv -f "$HH_PUB/status.tmp" "$HH_PUB/status"; }
[ "$(id -u)" = 0 ] || { echo "hh-run: must run as root"; exit 1; }
if [ -e /root/hercules/STOP ]; then log "paused (STOP file)"; exit 0; fi
load_config || { log "config unreadable: nothing done"; exit 1; }
STARTED=$HH_STATE/started
# Nothing to do (no job, no interrupted step): do not take the lock, so a paste is not
# refused every 2 minutes for nothing.
if [ ! -e "$HH_INBOX/job" ] && [ ! -L "$HH_INBOX/job" ] && [ ! -e "$STARTED" ]; then exit 0; fi
exec 9>/root/hercules/.lock
flock -w 600 9 || { log "lock busy for 10 minutes (a console step runs): nothing done"; exit 0; }
[ -e /root/hercules/STOP ] && { log "paused (STOP file)"; exit 0; }

# ---- clock --------------------------------------------------------------------------------
NOW=$(date -u +%s)
if [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" != yes ]; then
  log "clock not synced: nothing done"; pub_status "clock not synced"; exit 0
fi
HIGH=$(head -c 20 "$HH_STATE/hightime" 2>/dev/null || echo 0)
[[ $HIGH =~ ^[0-9]{1,12}$ ]] || HIGH=0
if [ "$NOW" -lt $((HIGH - 60)) ]; then
  log "clock is behind the last seen time $(date -u -d "@$HIGH" +%FT%TZ): nothing done"
  pub_status "clock went back: nothing done"; exit 0
fi
[ "$NOW" -gt "$HIGH" ] && { echo "$NOW" > "$HH_STATE/hightime.tmp"; mv -f "$HH_STATE/hightime.tmp" "$HH_STATE/hightime"; HIGH=$NOW; }
VT=$(vt_of "$HIGH")

LAST=$(head -c 20 "$HH_STATE/seq" 2>/dev/null || echo 0)
[[ $LAST =~ ^(0|[1-9][0-9]{0,8})$ ]] || { log "sequence file damaged: nothing done"; exit 1; }
NEXT=$((LAST + 1))
# Round 3, item 1: the public copy (read by the fetch service) must equal the real number;
# after a crash or a full disk between the two writes it could stay one behind.
if [ "$(head -c 20 "$HH_PUB/seq" 2>/dev/null)" != "$LAST" ]; then
  if cp "$HH_STATE/seq" "$HH_PUB/seq.tmp" && chmod 644 "$HH_PUB/seq.tmp" && mv -f "$HH_PUB/seq.tmp" "$HH_PUB/seq"; then
    log "public job number repaired to $LAST"
  else
    log "could not repair the public job number"
  fi
fi

# Record that survives hh-remove (/root/hercules/.hh-record): the last job number, so a
# reinstall never starts again at 1 (review round 2, item 3).
record_seq() {
  local r=/root/hercules/.hh-record
  { grep -v '^last-seq ' "$r" 2>/dev/null; echo "last-seq $1"; } > "$r.tmp" && mv -f "$r.tmp" "$r"
}

# ---- a step that was started but never finished (stop, reboot, time limit, OOM) --------
# It is NOT run again; its number is used up (review round 2, item 2).
if [ -e "$STARTED" ]; then
  read -r S_SEQ S_SHA S_STEP S_TIME < "$STARTED" || true
  if [ "${S_SEQ:-}" = "$NEXT" ] && [[ ${S_SHA:-} =~ $RE_HEX64 ]] && [[ ${S_STEP:-} =~ $RE_STEP ]]; then
    J_SEQ=$S_SEQ J_STEP=$S_STEP JSHA=$S_SHA START=${S_TIME:-unknown} INTERRUPTED=1
  else
    rm -f "$STARTED"
  fi
fi

# ---- stage: each inbox file read ONCE, no links, size-capped, into a root-only copy ------
rm -rf "$STAGE"; mkdir -m 700 "$STAGE"
drop_inbox() { rm -f "$HH_INBOX"/job "$HH_INBOX"/job.sig "$HH_INBOX"/job.newsig \
  "$HH_INBOX"/script "$HH_INBOX"/manifest.new; }
take() { # name cap -> 0 copied, 3 missing, 4 refused
  python3 -I "$HH_LIB/saferead.py" "$HH_INBOX/$1" "$STAGE/$1" "$2"
}
ignore() { log "inbox job ignored: $1"; drop_inbox; exit 0; }
opt() { take "$1" "$2"; local r=$?; [ "$r" = 0 ] || [ "$r" = 3 ]; }  # 0 copied, 3 absent
if [ "${INTERRUPTED:-0}" = 0 ]; then
take job "$CAP_JOB"; rc=$?
if [ "$rc" = 3 ]; then exit 0; fi
[ "$rc" = 0 ] || ignore "not a plain file or too big"
opt job.sig "$CAP_SIG" || ignore "signature file refused"
opt job.newsig "$CAP_SIG" || ignore "new-key signature file refused"
opt script "$CAP_SCRIPT" || ignore "script file refused"
opt manifest.new "$CAP_MANIFEST" || ignore "proposed manifest refused"
parse_job "$STAGE/job" || ignore "format"
verify_job_sig "$STAGE" "$VT" "$STAGE" || ignore "signature"
[ "$J_HOST" = "$HOST_ID" ] || ignore "other server"
[ "$J_SEQ" = "$NEXT" ] || ignore "number $J_SEQ, expected $NEXT"
JSHA=$(sha256sum < "$STAGE/job" | cut -c1-64)
START=$(date -u +%FT%TZ)
fi

# ---- from here the job is validly signed for this server: refusals use up its number -----
result() { # RESULT-line [report-file]; writes SEQ.txt (+ .sig) or SEQ.wait.txt
  local line=$1 rep=${2:-} name=$J_SEQ.txt tmp
  [ "${3:-}" = wait ] && name=$J_SEQ.wait.txt
  tmp=$(mktemp "$HH_STATE/result.XXXXXX") || { log "job $J_SEQ: no temporary result file"; return 1; }
  {
    echo "hercules-result v1"
    echo "host=$HOST_ID"
    echo "seq=$J_SEQ"
    echo "step=$J_STEP"
    echo "job-sha256=$JSHA"
    echo "started=$START"
    echo "ended=$(date -u +%FT%TZ)"
    echo "$line"
    echo "--- report (filtered) ---"
    if [ -n "$rep" ] && [ -f "$rep" ]; then python3 -I "$HH_LIB/filter.py" < "$rep"; fi
  } > "$tmp" || { rm -f "$tmp"; return 1; }
  head -c 8192 "$tmp" > "$tmp.cut" || { rm -f "$tmp" "$tmp.cut"; return 1; }
  [ -z "$(tail -c1 "$tmp.cut")" ] || echo >> "$tmp.cut"
  rm -f "$tmp.cut.sig"
  if ! ssh-keygen -Y sign -q -f "$RSIGN" -n hercules-result "$tmp.cut" >/dev/null 2>&1; then
    log "job $J_SEQ: could not sign the result"; rm -f "$tmp" "$tmp.cut" "$tmp.cut.sig"; return 1
  fi
  if ! { install -m 0640 -o root -g hhelper "$tmp.cut" "$HH_OUTBOX/$name" \
      && install -m 0640 -o root -g hhelper "$tmp.cut.sig" "$HH_OUTBOX/$name.sig"; }; then
    log "job $J_SEQ: could not write the result into the outbox"
    rm -f "$tmp" "$tmp.cut" "$tmp.cut.sig"; return 1
  fi
  rm -f "$tmp" "$tmp.cut" "$tmp.cut.sig"
  # keep the newest 50 results
  local o
  for o in "$HH_OUTBOX"/*.txt; do [ -f "$o" ] && echo "${o##*/}"; done | sort -n | head -n -50 \
    | while read -r o; do rm -f "$HH_OUTBOX/$o" "$HH_OUTBOX/$o.sig"; done
  return 0
}
finish() { # RESULT-line [report] : use up the number, publish status
  # Round 3, item 2: no result written (signing or disk failed) -> stop BEFORE the number is
  # used up. A start mark, if any, stays, so the step is still never run again.
  if [ "${KEEP_RESULT:-0}" = 0 ] && ! result "$1" "${2:-}"; then
    log "job $J_SEQ: result could not be written: helper stops, number not used up"
    pub_status "ERROR: cannot write the result of job $J_SEQ"
    exit 1
  fi
  # If the number cannot be written, stop here: never start the next run (no endless loop).
  if ! { echo "$J_SEQ" > "$HH_STATE/seq.tmp" && mv -f "$HH_STATE/seq.tmp" "$HH_STATE/seq" \
      && cp "$HH_STATE/seq" "$HH_PUB/seq.tmp" && chmod 644 "$HH_PUB/seq.tmp" \
      && mv -f "$HH_PUB/seq.tmp" "$HH_PUB/seq"; }; then
    log "job $J_SEQ: could not write the job number: helper stops"
    pub_status "ERROR: cannot write the job number (disk full?)"
    exit 1
  fi
  record_seq "$J_SEQ" || log "could not update /root/hercules/.hh-record"
  rm -f "$STARTED"
  rm -f "$APPROVED/$J_SEQ" "$APPROVED/$J_SEQ.manifest" "$APPROVED/$J_SEQ.refused" \
    "$HH_STATE/waiting"
  drop_inbox
  log "job $J_SEQ $J_STEP: $1"
  pub_status "last job $J_SEQ $J_STEP: $1 at $(date -u +%FT%TZ)"
}
next_now() { systemctl start --no-block hercules-helper-fetch.service >/dev/null 2>&1 || true; }
refuse() { finish "RESULT helper: REFUSED ($1)"; next_now; exit 0; }
if [ "${INTERRUPTED:-0}" = 1 ]; then
  # Round 3, item 3: the step finished and its signed result was written, but the run
  # service stopped before the number was used up: keep that result, do not say INTERRUPTED.
  if [ -f "$HH_OUTBOX/$J_SEQ.txt" ] && [ -f "$HH_OUTBOX/$J_SEQ.txt.sig" ] \
      && grep -qx "job-sha256=$JSHA" "$HH_OUTBOX/$J_SEQ.txt"; then
    KEEP_RESULT=1 finish "$(grep -m1 '^RESULT ' "$HH_OUTBOX/$J_SEQ.txt" || echo 'RESULT (kept)') (result kept after a restart)"
    next_now; exit 0
  fi
  finish "RESULT helper: INTERRUPTED (the step was stopped before its end; it is not run again)"
  next_now; exit 0
fi

E_ISSUED=$(to_epoch "$J_ISSUED") || refuse "bad issued time"
E_EXPIRES=$(to_epoch "$J_EXPIRES") || refuse "bad expiry time"
[ "$E_ISSUED" -le $((NOW + 300)) ] || refuse "issued in the future"
[ "$NOW" -lt "$E_EXPIRES" ] || refuse "expired"
[ $((E_EXPIRES - E_ISSUED)) -le 86400 ] && [ "$E_EXPIRES" -gt "$E_ISSUED" ] \
  || refuse "lifetime over 24 hours"
[ "$J_MANIFEST" = "$(sha256sum < "$HH_MANIFEST" | cut -c1-64)" ] \
  || refuse "written for another list of steps"
lookup_step "$J_STEP" || refuse "step not in the list"
check_job_args || refuse "arguments do not match"
if [ "$M_BUILTIN" = 0 ]; then
  [ -f "$STAGE/script" ] || refuse "script missing in the jobs repository"
  [ "$(sha256sum < "$STAGE/script" | cut -c1-64)" = "$M_SHA" ] || refuse "script SHA-256 differs"
  grep -qx "# HERCULES-STEP: $J_STEP" "$STAGE/script" || refuse "script is not step $J_STEP"
fi

# ---- tier: protected needs the owner's console approval of exactly these bytes ----------
case $J_STEP in h-*) M_TIER=protected ;; esac
if [ "$M_TIER" != routine ]; then
  if [ -f "$APPROVED/$J_SEQ.refused" ]; then refuse "owner said no"; fi
  if [ "$(head -c 64 "$APPROVED/$J_SEQ" 2>/dev/null)" != "$JSHA" ]; then
    if [ "$(cat "$HH_STATE/waiting" 2>/dev/null)" != "$J_SEQ $JSHA" ]; then
      # The WAITING note is only marked as sent once it was really written (else retried).
      result "RESULT helper: WAITING FOR OWNER (type hh-approve on the console)" "" wait \
        && echo "$J_SEQ $JSHA" > "$HH_STATE/waiting"
      log "job $J_SEQ $J_STEP: waiting for owner approval"
      pub_status "WAITING job $J_SEQ $J_STEP until $J_EXPIRES"
      next_now
    fi
    pub_status "WAITING job $J_SEQ $J_STEP until $J_EXPIRES"
    exit 0
  fi
fi

# ---- run ------------------------------------------------------------------------------------
OUT=/root/hercules/logs/helper-job-$J_SEQ.out
case $J_STEP in
  h-key)
    vb=$(date -u -d "@$((NOW + VALID_DAYS * 86400))" +%Y%m%d%H%M%SZ)
    {
      echo "# Hercules pull helper: coordinator key (changed by h-key, job $J_SEQ)"
      printf 'coordinator namespaces="hercules-job",valid-before="%s" ssh-ed25519 %s\n' \
        "$vb" "${J_ARGS[0]}"
    } > "$HH_SIGNERS.tmp"
    chmod 644 "$HH_SIGNERS.tmp"; mv -f "$HH_SIGNERS.tmp" "$HH_SIGNERS"
    finish "RESULT h-key: PASS (new key $(fp16 "ssh-ed25519 ${J_ARGS[0]}") valid to $vb)"
    ;;
  h-manifest)
    C=$APPROVED/$J_SEQ.manifest
    [ -f "$C" ] && [ ! -L "$C" ] || refuse "approved manifest copy missing"
    [ "$(sha256sum < "$C" | cut -c1-64)" = "${J_ARGS[0]}" ] || refuse "manifest copy differs"
    validate_manifest "$C" || refuse "manifest format"
    install -m 0644 -o root -g root "$C" "$HH_MANIFEST.tmp" && mv -f "$HH_MANIFEST.tmp" "$HH_MANIFEST"
    finish "RESULT h-manifest: PASS (list ${J_ARGS[0]:0:16} installed)"
    ;;
  u-helper-remove)
    install -m 0700 "$STAGE/script" /root/hercules/u-helper-remove.sh
    : > /root/hercules/STOP
    finish "RESULT u-helper-remove: STARTED (no further result possible)"
    systemd-run --quiet --collect --unit="hh-remove-$J_SEQ" \
      --setenv=HH_SELF_UNIT="hh-remove-$J_SEQ.service" \
      -p StandardOutput=append:/root/hercules/logs/u-helper-remove.out \
      /bin/bash /root/hercules/u-helper-remove.sh \
      || log "could not start the removal unit"
    exit 0
    ;;
  *)
    install -m 0700 -o root -g root "$STAGE/script" "/root/hercules/$J_STEP.sh"
    # Mark the start and use up the approval BEFORE running: an interrupted step is never
    # run again with an old approval.
    echo "$J_SEQ $JSHA $J_STEP $START" > "$STARTED.tmp" && mv -f "$STARTED.tmp" "$STARTED" \
      || refuse "cannot write the start mark"
    rm -f "$APPROVED/$J_SEQ"
    log "job $J_SEQ $J_STEP: started (limit $M_TIMEOUT min)"
    pub_status "RUNNING job $J_SEQ $J_STEP since $START"
    timeout --kill-after=30s "${M_TIMEOUT}m" bash "/root/hercules/$J_STEP.sh" "${J_ARGS[@]}" \
      </dev/null >"$OUT" 2>&1 9>&-
    rc=$?
    R=$(grep -E '^RESULT ' "$OUT" | tail -n 1 | python3 -I "$HH_LIB/filter.py" | head -n 1)
    if [ "$rc" = 124 ] || [ "$rc" = 137 ]; then R="RESULT helper: TIME LIMIT ($M_TIMEOUT min) reached, step stopped"
    elif [ -z "$R" ]; then R="RESULT helper: step ended without a RESULT line (exit $rc)"
    fi
    finish "$R (exit $rc)" "$OUT"
    ;;
esac
# Post the result and fetch the next job now instead of at the next timer run.
next_now
exit 0
HH_FILE_END__usr_local_lib_hercules_helper_hh_run_sh
put 0700 /usr/local/sbin/hh-approve <<'HH_FILE_END__usr_local_sbin_hh_approve'
#!/usr/bin/env bash
# shellcheck disable=SC2015
# Hercules pull helper: the owner approves (or refuses) the waiting PROTECTED job.
#   hh-approve       show the waiting job from the server's own list, then ask for "yes"
#   hh-approve no    refuse the waiting job (it is used up, nothing runs)
# The job is read once from the inbox (no links, size-capped) and checked exactly like the
# run service does. The approval holds the SHA-256 of exactly the bytes shown here; the run
# service runs the job only if its own copy has the same SHA-256 (review S6, B1).
set -uo pipefail
# shellcheck source=common.sh
. /usr/local/lib/hercules-helper/common.sh
umask 077
say() { echo "$*"; }
no() { say "NOT APPROVED: $1"; rm -rf "$S"; exit 1; }
[ "$(id -u)" = 0 ] || { say "run as root"; exit 1; }
[ "$#" -le 1 ] || { say "usage: hh-approve [no]"; exit 1; }
load_config || { say "helper config unreadable"; exit 1; }
S=$(mktemp -d "$HH_STATE/approve.XXXXXX")
NOW=$(date -u +%s)
HIGH=$(head -c 20 "$HH_STATE/hightime" 2>/dev/null || echo 0)
[[ $HIGH =~ ^[0-9]{1,12}$ ]] || HIGH=0
[ "$NOW" -ge $((HIGH - 60)) ] || no "the server clock went back; nothing approved"
[ "$NOW" -gt "$HIGH" ] && HIGH=$NOW
LAST=$(head -c 20 "$HH_STATE/seq" 2>/dev/null || echo 0)
[[ $LAST =~ ^(0|[1-9][0-9]{0,8})$ ]] || no "sequence file damaged"
take() { python3 -I "$HH_LIB/saferead.py" "$HH_INBOX/$1" "$S/$1" "$2"; }
take job "$CAP_JOB"; rc=$?
[ "$rc" = 3 ] && no "there is no waiting job"
[ "$rc" = 0 ] || no "the waiting job file is refused"
opt() { take "$1" "$2"; local r=$?; [ "$r" = 0 ] || [ "$r" = 3 ]; }  # 0 copied, 3 absent
opt job.sig "$CAP_SIG" || no "signature file refused"
opt job.newsig "$CAP_SIG" || no "new-key signature file refused"
opt manifest.new "$CAP_MANIFEST" || no "proposed list refused"
parse_job "$S/job" || no "job format"
verify_job_sig "$S" "$(vt_of "$HIGH")" "$S" || no "signature does not check out"
[ "$J_HOST" = "$HOST_ID" ] || no "job is for another server"
[ "$J_SEQ" = $((LAST + 1)) ] || no "job number $J_SEQ is not the next one ($((LAST + 1)))"
E=$(to_epoch "$J_EXPIRES") || no "bad expiry time"
[ "$NOW" -lt "$E" ] || no "job has expired"
[ "$J_MANIFEST" = "$(sha256sum < "$HH_MANIFEST" | cut -c1-64)" ] || no "job is for another list"
lookup_step "$J_STEP" || no "step $J_STEP is not in the list"
check_job_args || no "arguments do not match"
case $J_STEP in h-*) M_TIER=protected ;; esac
[ "$M_TIER" = protected ] || no "job $J_SEQ is routine; it needs no approval"
JSHA=$(sha256sum < "$S/job" | cut -c1-64)
install -d -m 700 "$HH_STATE/approved"
if [ "${1:-}" = no ]; then
  : > "$HH_STATE/approved/$J_SEQ.refused"
  rm -f "$HH_STATE/approved/$J_SEQ" "$HH_STATE/approved/$J_SEQ.manifest"
  rm -rf "$S"
  say "REFUSED: job $J_SEQ ($J_STEP) will not run. The helper reports it within 2 minutes."
  exit 0
fi
[ -z "${1:-}" ] || { say "usage: hh-approve [no]"; rm -rf "$S"; exit 1; }
say "== HERCULES approval =="
say "job number : $J_SEQ"
say "step       : $J_STEP"
say "what it is : $M_DESC"
[ "${#J_ARGS[@]}" = 0 ] || say "arguments  : ${J_ARGS[*]}"
say "valid until: $(date -d "@$E" '+%Y-%m-%d %H:%M %Z') (server time)"
case $J_STEP in
  h-key)
    say "NEW coordinator key fingerprint: $(fp16 "ssh-ed25519 ${J_ARGS[0]}" | sed -E 's/.{4}/& /g; s/ $//')"
    if coordinator_key_valid "$(vt_of "$HIGH")"; then
      say "(also signed by the current coordinator key)"
    else
      say "(there is NO valid coordinator key now: this fingerprint check is the only control)"
    fi
    say "Compare it with the fingerprint the coordinator gave you. Different = type no." ;;
  h-manifest)
    [ -f "$S/manifest.new" ] || no "the proposed list was not fetched"
    [ "$(sha256sum < "$S/manifest.new" | cut -c1-64)" = "${J_ARGS[0]}" ] \
      || no "the proposed list differs from the one the job names"
    validate_manifest "$S/manifest.new" || no "the proposed list has a format error"
    say "changes to the list of allowed steps (- removed, + added; full lines):"
    diff <(grep -v '^#' "$HH_MANIFEST" | grep -v '^$' | sort) \
         <(grep -v '^#' "$S/manifest.new" | grep -v '^$' | sort) \
      | sed -n 's/^< /  - /p; s/^> /  + /p'
    # A step that stays but changes tier is named explicitly.
    while read -r n _ t _; do
      case $n in ''|'#'*) continue ;; esac
      o=$(awk -v n="$n" '$1 == n {print $3}' "$HH_MANIFEST")
      if [ -n "$o" ] && [ "$o" != "$t" ]; then say "  TIER CHANGE $n: $o -> $t"; fi
    done < "$S/manifest.new" ;;
  *) say "(this step is marked PROTECTED in the server's list)" ;;
esac
printf 'Type yes to approve, anything else to stop: '
read -r ans < /dev/tty || ans=""
if [ "$ans" != yes ]; then no "you did not type yes"; fi
if [ "$J_STEP" = h-manifest ]; then
  install -m 0600 "$S/manifest.new" "$HH_STATE/approved/$J_SEQ.manifest"
fi
echo "$JSHA" > "$HH_STATE/approved/$J_SEQ"
rm -f "$HH_STATE/approved/$J_SEQ.refused"
rm -rf "$S"
say "APPROVED: job $J_SEQ ($J_STEP) runs at the next check (within 2 minutes)."
HH_FILE_END__usr_local_sbin_hh_approve
put 0700 /usr/local/sbin/hh-revoke <<'HH_FILE_END__usr_local_sbin_hh_revoke'
#!/usr/bin/env bash
# shellcheck disable=SC2015
# Hercules pull helper: throw out the coordinator's signing key at once. Afterwards no job
# can run until the owner approves a new key (h-key, with hh-approve).
set -uo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
F=/etc/hercules-helper/allowed_signers
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
[ -d /etc/hercules-helper ] || { echo "helper not installed"; exit 1; }
printf '# Hercules pull helper: coordinator key revoked %s by hh-revoke\n' \
  "$(date -u +%FT%TZ)" > "$F.tmp" && chmod 644 "$F.tmp" && mv -f "$F.tmp" "$F" \
  || { echo "FAIL: could not change $F"; exit 1; }
if grep -q '^coordinator' "$F"; then echo "FAIL: key still present"; exit 1; fi
echo "REVOKED: the coordinator key is removed. No job can run until you approve a new key."
HH_FILE_END__usr_local_sbin_hh_revoke
put 0700 /usr/local/sbin/hh-status <<'HH_FILE_END__usr_local_sbin_hh_status'
#!/usr/bin/env bash
# Hercules pull helper: ONE line saying what the helper is doing. Reads only, changes
# nothing. Stays on the server after hh-remove (then it says HELPER OFF).
set -uo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
V=/var/lib/hercules-helper
clean() { tr -cd ' -~' | head -c 120; }
rd() { # file -> first line, printable only; inbox files read without following links
  python3 -I /usr/local/lib/hercules-helper/saferead.py "$1" - 4096 2>/dev/null \
    | head -n 1 | clean
}
if [ ! -e /etc/systemd/system/hercules-helper.timer ] && [ ! -d /etc/hercules-helper ]; then
  echo "HELPER OFF (not installed)"; exit 0
fi
[ "$(id -u)" = 0 ] || { echo "HELPER: run hh-status as root"; exit 1; }
if [ ! -d /etc/hercules-helper ] || [ ! -f /usr/local/lib/hercules-helper/hh-run.sh ]; then
  echo "HELPER BROKEN (half installed): type hh-remove or run the installer again"; exit 0
fi
st=$(head -n 1 "$V/pub/status" 2>/dev/null | clean)
fe=$(rd "$V/inbox/status")
key=$(sed -n 's/^coordinator namespaces="hercules-job",valid-before="\([0-9]\{8\}\).*/\1/p' \
  /etc/hercules-helper/allowed_signers 2>/dev/null | head -n 1)
if [ -n "$key" ]; then key="key valid to ${key:0:4}-${key:4:2}-${key:6:2}"; else key="NO coordinator key"; fi
timer=$(systemctl is-active hercules-helper.timer 2>/dev/null | clean)
if [ -e /root/hercules/STOP ]; then
  echo "HELPER PAUSED (STOP file) | ${st:-no job yet} | $key"; exit 0
fi
case $st in
  WAITING*) echo "HELPER WAITING FOR YOUR APPROVAL (${st#WAITING }): type hh-approve"; exit 0 ;;
esac
case $fe in
  error*)
    read -r _ since _ <<< "$fe"
    echo "HELPER ERROR: cannot reach GitHub since $(date -d "@$since" '+%Y-%m-%d %H:%M' 2>/dev/null) | $key"
    exit 0 ;;
esac
[ "$timer" = active ] || { echo "HELPER OFF (timer $timer) | ${st:-no job yet} | $key"; exit 0; }
echo "HELPER ON | ${st:-no job yet} | $key"
HH_FILE_END__usr_local_sbin_hh_status
put 0700 /usr/local/sbin/hh-remove <<'HH_FILE_END__usr_local_sbin_hh_remove'
#!/usr/bin/env bash
# shellcheck disable=SC2015
# HERCULES-STEP: u-helper-remove
# Hercules test server: removes the pull helper completely (works offline, safe to run twice,
# also on a half-installed helper). Installed as the command hh-remove; also a paste block.
# Removes: timer and services, helper programs and commands, /etc/hercules-helper (all keys),
# /var/lib/hercules-helper, user hhelper. Keeps: /root/hercules/STOP, the logs, hh-status
# (it then says HELPER OFF), the lock line in run.sh, step scripts in /root/hercules, and
# /root/hercules/.hh-record (first keys used, last job number: a reinstall respects them).
# After this, delete the two deploy keys on GitHub (or both repositories).
set -uo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
STEP="u-helper-remove"
LOG=/root/hercules/logs/u-helper-remove.log
UNITS="hercules-helper.timer hercules-helper-fetch.service hercules-helper-run.service"
fail() { echo "FAIL: $1"; echo "RESULT $STEP: FAIL (details: $LOG)"; exit 1; }
[ "$(id -u)" = 0 ] || fail "run as root"
umask 077
mkdir -p /root/hercules/logs || fail "cannot create /root/hercules/logs"
echo "== HERCULES $STEP =="
date -u +%FT%TZ >>"$LOG" 2>&1
: > /root/hercules/STOP || fail "cannot create /root/hercules/STOP"
echo "pause file /root/hercules/STOP: present (kept)"
for u in $UNITS; do
  systemctl disable --now "$u" >>"$LOG" 2>&1 || true
done
for u in $(systemctl list-units --all --plain --no-legend 'hh-remove-*' 2>/dev/null \
    | awk '{print $1}'); do
  # Never stop the unit this script itself runs in.
  [ "$u" = "${HH_SELF_UNIT:-none}" ] || systemctl stop "$u" >>"$LOG" 2>&1 || true
done
for u in $UNITS; do
  rm -f "/etc/systemd/system/$u" "/etc/systemd/system/timers.target.wants/$u"
done
systemctl daemon-reload >>"$LOG" 2>&1 || true
# shellcheck disable=SC2086
systemctl reset-failed $UNITS >>"$LOG" 2>&1 || true
# Keep the last job number in /root/hercules/.hh-record (not deleted), so a reinstall
# continues the numbers and old signed jobs can never run again.
S=$(head -c 20 /var/lib/hercules-helper/state/seq 2>/dev/null || true)
if [[ $S =~ ^[1-9][0-9]{0,8}$ ]]; then
  R=/root/hercules/.hh-record
  O=$(sed -n 's/^last-seq \([0-9]\{1,9\}\)$/\1/p' "$R" 2>/dev/null | tail -n 1)
  if [ -z "$O" ] || [ "$S" -gt "$O" ]; then
    { grep -v '^last-seq ' "$R" 2>/dev/null; echo "last-seq $S"; } > "$R.tmp" && mv -f "$R.tmp" "$R" \
      || fail "could not save the last job number in $R (keys and state not deleted yet)"
  fi
fi
rm -rf /etc/hercules-helper /var/lib/hercules-helper /usr/local/lib/hercules-helper
rm -f /usr/local/sbin/hh-approve /usr/local/sbin/hh-revoke /usr/local/sbin/hh-remove
if getent passwd hhelper >/dev/null; then
  pkill -KILL -u hhelper >>"$LOG" 2>&1 || true
  userdel hhelper >>"$LOG" 2>&1 || true
fi
getent group hhelper >/dev/null && { groupdel hhelper >>"$LOG" 2>&1 || true; }
# Check that nothing is left that could give access.
left=""
for u in $UNITS; do
  [ -e "/etc/systemd/system/$u" ] && left="$left $u"
  st=$(systemctl show -p LoadState --value "$u" 2>/dev/null || true)
  [ "$st" = loaded ] && left="$left $u(loaded)"
done
for p in /etc/hercules-helper /var/lib/hercules-helper /usr/local/lib/hercules-helper \
    /usr/local/sbin/hh-approve /usr/local/sbin/hh-revoke /usr/local/sbin/hh-remove; do
  [ -e "$p" ] || [ -L "$p" ] && left="$left $p"
done
getent passwd hhelper >/dev/null && left="$left user:hhelper"
getent group hhelper >/dev/null && left="$left group:hhelper"
[ -z "$left" ] || fail "still present:$left"
systemctl daemon-reload >>"$LOG" 2>&1 || true
echo "timer, services, programs, keys, state, user hhelper: removed (checked)"
echo "now on GitHub: delete the 2 deploy keys (or both helper repositories)"
echo "RESULT $STEP: PASS (helper removed, no helper access left)"
HH_FILE_END__usr_local_sbin_hh_remove
put 0644 /etc/systemd/system/hercules-helper.timer <<'HH_FILE_END__etc_systemd_system_hercules_helper_timer'
# Hercules pull helper: look for a job every 2 minutes (outgoing only, nothing listens).
[Unit]
Description=Hercules pull helper: check for jobs every 2 minutes

[Timer]
OnCalendar=*-*-* *:00/2:00
RandomizedDelaySec=20s
AccuracySec=10s
Persistent=false
Unit=hercules-helper-fetch.service

[Install]
WantedBy=timers.target
HH_FILE_END__etc_systemd_system_hercules_helper_timer
put 0644 /etc/systemd/system/hercules-helper-fetch.service <<'HH_FILE_END__etc_systemd_system_hercules_helper_fetch_service'
# Hercules pull helper: post results, fetch the next job. Runs as hhelper, no root, sandboxed.
[Unit]
Description=Hercules pull helper: fetch jobs and post results (no root)
ConditionPathExists=!/root/hercules/STOP
Wants=network-online.target
After=network-online.target
OnSuccess=hercules-helper-run.service
# A queue of jobs runs fetch and run back to back; the chain ends when no job is left.
StartLimitIntervalSec=0

[Service]
Type=oneshot
User=hhelper
Group=hhelper
ExecStart=/usr/local/lib/hercules-helper/hh-fetch.sh
TemporaryFileSystem=/run/hh-fetch:size=64M,mode=0700,uid=@UID@,gid=@GID@
Environment=HOME=/run/hh-fetch
TimeoutStartSec=4min
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ReadWritePaths=/var/lib/hercules-helper/inbox
InaccessiblePaths=-/etc/hercules-helper/rsign -/var/lib/hercules-helper/state
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallFilter=@system-service
SystemCallArchitectures=native
ProtectProc=invisible
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
LimitFSIZE=64M
HH_FILE_END__etc_systemd_system_hercules_helper_fetch_service
put 0644 /etc/systemd/system/hercules-helper-run.service <<'HH_FILE_END__etc_systemd_system_hercules_helper_run_service'
# Hercules pull helper: re-check and run ONE listed step (root, because the steps need it).
[Unit]
Description=Hercules pull helper: check and run one job (root)
ConditionPathExists=!/root/hercules/STOP
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=/usr/local/lib/hercules-helper/hh-run.sh
# 10 min waiting for the lock + at most 60 min step + margin.
TimeoutStartSec=75min
StandardInput=null
UMask=0077
Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 HOME=/root
# Differences to a pasted step: no terminal, and when the job ends systemd stops every
# process the step left running in the background (KillMode=control-group).
# Hidden from accidental use only; a privileged root step could undo this.
InaccessiblePaths=-/etc/hercules-helper/keys
HH_FILE_END__etc_systemd_system_hercules_helper_run_service
put 0700 /root/hercules/run.sh <<'HH_FILE_END__root_hercules_run_sh'
#!/usr/bin/env bash
# shellcheck disable=SC2015
# HERCULES-STEP: p0-runner
# Hercules paste runner, installed by step 0 as /root/hercules/run.sh.
#   bash /root/hercules/run.sh STEP SHA256   check the received paste, then run that step
#   bash /root/hercules/run.sh --selftest    report what step 0 installed
# A paste block first stores everything it carries as plain data in
# /root/hercules/recv.txt (nothing in it is run by the shell). This runner starts a step
# only if that file has the expected first and last line, the expected SHA-256 and the
# expected step name. Otherwise it stops and starts nothing.
# Paste test, every printable character (checked by the step 0 checksum):
# ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz 0123456789
# !"#$%&'()*+,-./:;<=>?@[\]^_`{|}~
# yzYZ <> |~ {} [] \\ @ end
set -euo pipefail
D=/root/hercules
R="$D/recv.txt"
stop() {
  echo "PASTE CHECK FAILED: $1"
  echo "The runner did not start the step. STOP: send a screenshot."
  [ -f "$R" ] && mv -f "$R" "$D/recv.rejected"
  exit 1
}
[ "$(id -u)" = 0 ] || stop "run as root"
if [ "${1:-}" = --selftest ] && [ $# = 1 ]; then
  rm -f "$R"
  chmod 700 "$D"
  chmod 700 "$D/run.sh"
  echo "== HERCULES p0 runner =="
  echo "paste test characters: checked"
  echo "left behind: folder /root/hercules (mode 700) with run.sh (mode 700), nothing else"
  echo "(later steps also create .lock there: the lock shared with the pull helper)"
  echo "RESULT p0 runner: PASS"
  exit 0
fi
[ $# = 2 ] || stop "the run line does not have exactly 2 words after run.sh"
STEP=$1
SUM=$2
[[ $STEP =~ ^[a-z0-9-]{3,40}$ ]] || stop "step name is damaged"
[[ $SUM =~ ^[0-9a-f]{64}$ ]] || stop "checksum on the run line is damaged"
[ -f "$R" ] || stop "nothing was received"
[ "$(head -n 1 "$R")" = ": <<'#HERCULES_GUARD'" ] || stop "first line of the paste is damaged"
[ "$(tail -n 1 "$R")" = "#HERCULES_END" ] || stop "last line of the paste is damaged"
[ "$(sha256sum "$R" | cut -c1-64)" = "$SUM" ] || stop "checksum does not match"
# One step at a time: the pull helper takes the same lock. The step keeps it (fd 9).
# Removing the helper must always work, so u-helper-remove does not wait for the lock.
if [ "$STEP" != u-helper-remove ]; then
  exec 9>"$D/.lock"
  flock -n 9 || stop "helper busy: a helper job is running, paste again in a few minutes"
fi
OUT="$D/$STEP.sh"
sed '1d;$d' "$R" > "$OUT.new"
grep -qx "# HERCULES-STEP: $STEP" "$OUT.new" || { rm -f "$OUT.new"; stop "not step $STEP"; }
chmod 700 "$OUT.new"
mv -f "$OUT.new" "$OUT"
rm -f "$R"
echo "paste check: OK ($STEP)"
exec bash "$OUT" </dev/null
HH_FILE_END__root_hercules_run_sh
put 0644 "$STAGED_MANIFEST" <<'HH_FILE_END___STAGED_MANIFEST_'
# Hercules pull helper: allowed steps. name sha256 tier minutes argument-kinds description
p1-04-report 72148b201c5b76c8e3a5de97fdcb49d421d561dc9bffa91ba028caa1a2a03a62 routine 5 - Phase 1 report, read-only checks
p2-07-report 1fb8137a4f8b609667ad148715d86baf6791f2dd269a23f0cf55d53550b605ba routine 10 - Phase 2 report, read-only checks
u-helper-remove 2bde079f07b6538994ee31dc26a218400ae41b85937de5b181fee7a2c2399d9e routine 5 - Remove the pull helper and all its keys
HH_FILE_END___STAGED_MANIFEST_
sed -i "s/@UID@/$HU/; s/@GID@/$HG/" /etc/systemd/system/hercules-helper-fetch.service \
  || fail "could not finish the fetch service file"
# Every write below runs in THIS shell (no pipe into put), so a failure stops the installer
# (review round 2, item 1).
put 0644 "$E/config" <<EOF_CONFIG || fail "could not write $E/config"
HOST_ID=$HOST_ID
JOBS_URL=$JOBS_URL
RESULTS_URL=$RESULTS_URL
EOF_CONFIG
put 0644 "$E/known_hosts" <<< "$KNOWN_HOSTS" || fail "could not write $E/known_hosts"
# Step list: only on the first install. Later changes only by h-manifest (review S7).
if [ ! -f "$E/manifest" ]; then
  put 0644 "$E/manifest" < "$STAGED_MANIFEST" || fail "could not write $E/manifest"
fi
rm -f "$STAGED_MANIFEST"
# Record kept in /root/hercules/.hh-record, which hh-remove does NOT delete (review round 2,
# item 3): the first keys ever installed and the last job number. A reinstall never brings a
# used first key back and never starts the job numbers again.
REC=/root/hercules/.hh-record
touch "$REC" && chmod 600 "$REC" || fail "could not create $REC"
FK_FP=$(printf '%s' "$FIRST_KEY" | sha256sum | cut -c1-16)
NOWVB=$(date -u +%Y%m%d%H%M%SZ)
if [ -e "$V/state/first-key-installed" ]; then
  echo "coordinator key list: kept (changed only by h-key and hh-revoke)"
elif [ -e "$E/allowed_signers" ]; then
  # Round 3, item 4: an existing key list (for example a key from h-key) is never replaced.
  date -u +%FT%TZ > "$V/state/first-key-installed" || fail "could not write the key marker"
  echo "coordinator key list: kept (file present)"
elif grep -qx "first-key-used $FK_FP" "$REC"; then
  put 0644 "$E/allowed_signers" <<< "# first coordinator key $FK_FP was used before: not installed again" \
    || fail "could not write $E/allowed_signers"
  date -u +%FT%TZ > "$V/state/first-key-installed" || fail "could not write the key marker"
  echo "note first coordinator key: used before, NOT installed again (approve a new key with h-key)"
elif [[ ! $FIRST_KEY_VB > $NOWVB ]]; then
  put 0644 "$E/allowed_signers" <<< "# first coordinator key $FK_FP expired $FIRST_KEY_VB: not installed" \
    || fail "could not write $E/allowed_signers"
  date -u +%FT%TZ > "$V/state/first-key-installed" || fail "could not write the key marker"
  echo "note first coordinator key: expired at build time limit, NOT installed"
else
  put 0644 "$E/allowed_signers" <<EOF_SIGNERS || fail "could not write $E/allowed_signers"
# Hercules pull helper: first coordinator key (from the installer, valid to the build limit)
coordinator namespaces="hercules-job",valid-before="$FIRST_KEY_VB" $FIRST_KEY
EOF_SIGNERS
  # The marker and the record only after the key file was written and checked.
  grep -qxF "coordinator namespaces=\"hercules-job\",valid-before=\"$FIRST_KEY_VB\" $FIRST_KEY" \
    "$E/allowed_signers" || fail "coordinator key file does not hold the first key"
  echo "first-key-used $FK_FP" >> "$REC" || fail "could not update $REC"
  date -u +%FT%TZ > "$V/state/first-key-installed" || fail "could not write the key marker"
  echo "first coordinator key $FK_FP: installed, valid to $FIRST_KEY_VB"
fi
# Job numbers continue after the highest number ever used on this server.
RSEQ=$(sed -n 's/^last-seq \([0-9]\{1,9\}\)$/\1/p' "$REC" | tail -n 1)
CSEQ=$(head -c 20 "$V/state/seq" 2>/dev/null || true)
[[ $CSEQ =~ ^(0|[1-9][0-9]{0,8})$ ]] || CSEQ=0
SEQ=$CSEQ; [ -n "$RSEQ" ] && [ "$RSEQ" -gt "$SEQ" ] && SEQ=$RSEQ
echo "$SEQ" > "$V/state/seq" || fail "could not write the job number"
echo "job numbers: next job is $((SEQ + 1))"
install -m 0644 "$V/state/seq" "$V/pub/seq" || fail "could not publish the sequence number"
systemctl daemon-reload >>"$LOG" 2>&1 || fail "systemctl daemon-reload failed"
systemctl enable --now hercules-helper.timer >>"$LOG" 2>&1 || fail "could not start the timer"
[ "$(systemctl is-active hercules-helper.timer)" = active ] || fail "timer not active"
echo "timer: active (every 2 minutes); services check for /root/hercules/STOP first"
# Probe: can this server reach the Git host on its port, with the pinned host key?
H=$(sed -E 's#^ssh://git@([^/:]+)(:([0-9]+))?/.*#\1#' <<< "$JOBS_URL")
PORT=$(sed -E 's#^ssh://git@[^/:]+:([0-9]+)/.*#\1#;t;s#.*#22#' <<< "$JOBS_URL")
PROBE=$(timeout 30 ssh -F none -i "$E/keys/jobs.key" -p "$PORT" -o BatchMode=yes \
  -o UserKnownHostsFile="$E/known_hosts" -o GlobalKnownHostsFile=/dev/null \
  -o HostKeyAlgorithms=ssh-ed25519 -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes \
  -o IdentityAgent=none -o ConnectTimeout=20 "git@$H" 2>&1 </dev/null | tr -cd ' -~\n' | tail -n 3)
case $PROBE in
  *"Host key verification failed"*) echo "FAIL probe: $H:$PORT has a DIFFERENT host key"
    echo "RESULT $STEP: FAIL (host key; the helper stays paused)"; exit 1 ;;
  *"Permission denied"*|*"successfully authenticated"*|*"does not provide shell"*)
    echo "probe $H:$PORT: reachable, host key matches" ;;
  *) echo "note probe $H:$PORT: not reachable now (the helper will report it in hh-status)" ;;
esac
if [ "$PAUSE_ADDED" = 1 ]; then rm -f /root/hercules/STOP; fi
fpl() { printf '%s' "$1" | sha256sum | cut -c1-16 | sed -E 's/.{4}/& /g; s/ $//'; }
pk() { cut -d' ' -f1,2 "$1"; }
echo "server id (host id): $HOST_ID"
echo "PUBLIC keys (not secrets). Send a screenshot of these lines:"
echo "1 jobs repo, deploy key, READ ONLY:"
echo "  $(pk "$E/keys/jobs.key.pub")"
echo "  fingerprint: $(fpl "$(pk "$E/keys/jobs.key.pub")")  GitHub shows: $(ssh-keygen -lf "$E/keys/jobs.key.pub" | cut -d' ' -f2)"
echo "2 results repo, deploy key, WRITE allowed:"
echo "  $(pk "$E/keys/results.key.pub")"
echo "  fingerprint: $(fpl "$(pk "$E/keys/results.key.pub")")  GitHub shows: $(ssh-keygen -lf "$E/keys/results.key.pub" | cut -d' ' -f2)"
echo "3 result signing key (for the coordinator only):"
echo "  $(pk "$E/rsign/result-sign.key.pub")"
echo "  fingerprint: $(fpl "$(pk "$E/rsign/result-sign.key.pub")")"
if [ -e /root/hercules/STOP ]; then
  echo "RESULT $STEP: PASS (paused: add the deploy keys, then type rm /root/hercules/STOP)"
else
  echo "RESULT $STEP: PASS (running; check with hh-status)"
fi
