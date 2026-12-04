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
FIRST_KEY_VB=20261215051300Z
[ "$(id -u)" = 0 ] || fail "run as root"
umask 077
mkdir -p /root/hercules/logs || fail "cannot create /root/hercules/logs"
echo "== HERCULES $STEP =="
exec 9>/root/hercules/.lock
flock -n 9 || fail "another step or a helper job is running: try again in a few minutes"
# Verda gate: the read-only report v0-report (built in below; the same bytes as the step
# v0-report in the step list) must pass before the helper is installed.
GATE_SRC=$(cat <<'HH_GATE_END'
#!/usr/bin/env bash
# shellcheck disable=SC2015
# HERCULES-STEP: v0-report
# Hercules test server at Verda (confidential VM, AMD SEV-SNP), report: read-only checks.
# Changes nothing. Also the gate of the Verda pull-helper installer (built in by
# tools/build-helper.sh --target verda), which refuses to install unless this passes.
#   bash v0-report.sh              the report (RESULT v0-report: PASS or FAIL)
#   bash v0-report.sh --snapshot   prints the current snapshot (read-only), for the
#                                  coordinator to review and pin (tools/set-verda-snapshot.sh)
# Fails closed. Main rule: the server must EXACTLY match the reviewed golden snapshot below
# (every iptables/ip6tables table, every nftables table with its rules, the openssh-server
# and ufw versions, the SSH configuration files, /etc/default/ssh, the ssh and ufw units and
# their drop-ins). Second layer: ufw state, no UDP
# listener on 5353/1900, SSH active with root by key only, no Match/Include tricks, clock,
# programs, AMD SEV-SNP signs. Messages never print configuration or host text.
# The SEV-SNP check is the guest's own view, not a remote attestation (see HELPER_DESIGN.md).
set -uo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
STEP="v0-report"
BAD=0
ok() { echo "ok   $1"; }
no() { echo "FAIL $1"; BAD=1; }
V6PROC=/proc/sys/net/ipv6
XTPROC=/proc/net
if [ -d "$V6PROC" ]; then V6=1; else V6=0; fi
# BEGIN VERDA GOLDEN SNAPSHOT (identical to helper/verda-snapshot.txt; build-paste.sh --check)
read -r -d '' GOLDEN <<'HH_GOLDEN' || true
== ipv6 kernel
yes
== iptables filter
*filter
:INPUT DROP
:FORWARD DROP
:OUTPUT ACCEPT
:ufw-after-forward -
:ufw-after-input -
:ufw-after-logging-forward -
:ufw-after-logging-input -
:ufw-after-logging-output -
:ufw-after-output -
:ufw-before-forward -
:ufw-before-input -
:ufw-before-logging-forward -
:ufw-before-logging-input -
:ufw-before-logging-output -
:ufw-before-output -
:ufw-logging-allow -
:ufw-logging-deny -
:ufw-not-local -
:ufw-reject-forward -
:ufw-reject-input -
:ufw-reject-output -
:ufw-skip-to-policy-forward -
:ufw-skip-to-policy-input -
:ufw-skip-to-policy-output -
:ufw-track-forward -
:ufw-track-input -
:ufw-track-output -
:ufw-user-forward -
:ufw-user-input -
:ufw-user-limit -
:ufw-user-limit-accept -
:ufw-user-logging-forward -
:ufw-user-logging-input -
:ufw-user-logging-output -
:ufw-user-output -
-A INPUT -j ufw-before-logging-input
-A INPUT -j ufw-before-input
-A INPUT -j ufw-after-input
-A INPUT -j ufw-after-logging-input
-A INPUT -j ufw-reject-input
-A INPUT -j ufw-track-input
-A FORWARD -j ufw-before-logging-forward
-A FORWARD -j ufw-before-forward
-A FORWARD -j ufw-after-forward
-A FORWARD -j ufw-after-logging-forward
-A FORWARD -j ufw-reject-forward
-A FORWARD -j ufw-track-forward
-A OUTPUT -j ufw-before-logging-output
-A OUTPUT -j ufw-before-output
-A OUTPUT -j ufw-after-output
-A OUTPUT -j ufw-after-logging-output
-A OUTPUT -j ufw-reject-output
-A OUTPUT -j ufw-track-output
-A ufw-after-input -p udp -m udp --dport 137 -j ufw-skip-to-policy-input
-A ufw-after-input -p udp -m udp --dport 138 -j ufw-skip-to-policy-input
-A ufw-after-input -p tcp -m tcp --dport 139 -j ufw-skip-to-policy-input
-A ufw-after-input -p tcp -m tcp --dport 445 -j ufw-skip-to-policy-input
-A ufw-after-input -p udp -m udp --dport 67 -j ufw-skip-to-policy-input
-A ufw-after-input -p udp -m udp --dport 68 -j ufw-skip-to-policy-input
-A ufw-after-input -m addrtype --dst-type BROADCAST -j ufw-skip-to-policy-input
-A ufw-after-logging-forward -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW BLOCK] "
-A ufw-after-logging-input -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW BLOCK] "
-A ufw-before-forward -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-forward -p icmp -m icmp --icmp-type 3 -j ACCEPT
-A ufw-before-forward -p icmp -m icmp --icmp-type 11 -j ACCEPT
-A ufw-before-forward -p icmp -m icmp --icmp-type 12 -j ACCEPT
-A ufw-before-forward -p icmp -m icmp --icmp-type 8 -j ACCEPT
-A ufw-before-forward -j ufw-user-forward
-A ufw-before-input -i lo -j ACCEPT
-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-input -m conntrack --ctstate INVALID -j ufw-logging-deny
-A ufw-before-input -m conntrack --ctstate INVALID -j DROP
-A ufw-before-input -p icmp -m icmp --icmp-type 3 -j ACCEPT
-A ufw-before-input -p icmp -m icmp --icmp-type 11 -j ACCEPT
-A ufw-before-input -p icmp -m icmp --icmp-type 12 -j ACCEPT
-A ufw-before-input -p icmp -m icmp --icmp-type 8 -j ACCEPT
-A ufw-before-input -p udp -m udp --sport 67 --dport 68 -j ACCEPT
-A ufw-before-input -j ufw-not-local
-A ufw-before-input -d 224.0.0.251/32 -p udp -m udp --dport 5353 -j ACCEPT
-A ufw-before-input -d 239.255.255.250/32 -p udp -m udp --dport 1900 -j ACCEPT
-A ufw-before-input -j ufw-user-input
-A ufw-before-output -o lo -j ACCEPT
-A ufw-before-output -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-output -j ufw-user-output
-A ufw-logging-allow -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW ALLOW] "
-A ufw-logging-deny -m conntrack --ctstate INVALID -m limit --limit 3/min --limit-burst 10 -j RETURN
-A ufw-logging-deny -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW BLOCK] "
-A ufw-not-local -m addrtype --dst-type LOCAL -j RETURN
-A ufw-not-local -m addrtype --dst-type MULTICAST -j RETURN
-A ufw-not-local -m addrtype --dst-type BROADCAST -j RETURN
-A ufw-not-local -m limit --limit 3/min --limit-burst 10 -j ufw-logging-deny
-A ufw-not-local -j DROP
-A ufw-skip-to-policy-forward -j DROP
-A ufw-skip-to-policy-input -j DROP
-A ufw-skip-to-policy-output -j ACCEPT
-A ufw-track-output -p tcp -m conntrack --ctstate NEW -j ACCEPT
-A ufw-track-output -p udp -m conntrack --ctstate NEW -j ACCEPT
-A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT
-A ufw-user-limit -m limit --limit 3/min -j LOG --log-prefix "[UFW LIMIT BLOCK] "
-A ufw-user-limit -j REJECT --reject-with icmp-port-unreachable
-A ufw-user-limit-accept -j ACCEPT
COMMIT
== iptables nat
*nat
:PREROUTING ACCEPT
:INPUT ACCEPT
:OUTPUT ACCEPT
:POSTROUTING ACCEPT
COMMIT
== ip6tables filter
*filter
:INPUT DROP
:FORWARD DROP
:OUTPUT ACCEPT
:ufw6-after-forward -
:ufw6-after-input -
:ufw6-after-logging-forward -
:ufw6-after-logging-input -
:ufw6-after-logging-output -
:ufw6-after-output -
:ufw6-before-forward -
:ufw6-before-input -
:ufw6-before-logging-forward -
:ufw6-before-logging-input -
:ufw6-before-logging-output -
:ufw6-before-output -
:ufw6-logging-allow -
:ufw6-logging-deny -
:ufw6-reject-forward -
:ufw6-reject-input -
:ufw6-reject-output -
:ufw6-skip-to-policy-forward -
:ufw6-skip-to-policy-input -
:ufw6-skip-to-policy-output -
:ufw6-track-forward -
:ufw6-track-input -
:ufw6-track-output -
:ufw6-user-forward -
:ufw6-user-input -
:ufw6-user-limit -
:ufw6-user-limit-accept -
:ufw6-user-logging-forward -
:ufw6-user-logging-input -
:ufw6-user-logging-output -
:ufw6-user-output -
-A INPUT -j ufw6-before-logging-input
-A INPUT -j ufw6-before-input
-A INPUT -j ufw6-after-input
-A INPUT -j ufw6-after-logging-input
-A INPUT -j ufw6-reject-input
-A INPUT -j ufw6-track-input
-A FORWARD -j ufw6-before-logging-forward
-A FORWARD -j ufw6-before-forward
-A FORWARD -j ufw6-after-forward
-A FORWARD -j ufw6-after-logging-forward
-A FORWARD -j ufw6-reject-forward
-A FORWARD -j ufw6-track-forward
-A OUTPUT -j ufw6-before-logging-output
-A OUTPUT -j ufw6-before-output
-A OUTPUT -j ufw6-after-output
-A OUTPUT -j ufw6-after-logging-output
-A OUTPUT -j ufw6-reject-output
-A OUTPUT -j ufw6-track-output
-A ufw6-after-input -p udp -m udp --dport 137 -j ufw6-skip-to-policy-input
-A ufw6-after-input -p udp -m udp --dport 138 -j ufw6-skip-to-policy-input
-A ufw6-after-input -p tcp -m tcp --dport 139 -j ufw6-skip-to-policy-input
-A ufw6-after-input -p tcp -m tcp --dport 445 -j ufw6-skip-to-policy-input
-A ufw6-after-input -p udp -m udp --dport 546 -j ufw6-skip-to-policy-input
-A ufw6-after-input -p udp -m udp --dport 547 -j ufw6-skip-to-policy-input
-A ufw6-after-logging-forward -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW BLOCK] "
-A ufw6-after-logging-input -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW BLOCK] "
-A ufw6-before-forward -m rt --rt-type 0 -j DROP
-A ufw6-before-forward -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw6-before-forward -p ipv6-icmp -m icmp6 --icmpv6-type 1 -j ACCEPT
-A ufw6-before-forward -p ipv6-icmp -m icmp6 --icmpv6-type 2 -j ACCEPT
-A ufw6-before-forward -p ipv6-icmp -m icmp6 --icmpv6-type 3 -j ACCEPT
-A ufw6-before-forward -p ipv6-icmp -m icmp6 --icmpv6-type 4 -j ACCEPT
-A ufw6-before-forward -p ipv6-icmp -m icmp6 --icmpv6-type 128 -j ACCEPT
-A ufw6-before-forward -p ipv6-icmp -m icmp6 --icmpv6-type 129 -j ACCEPT
-A ufw6-before-forward -j ufw6-user-forward
-A ufw6-before-input -i lo -j ACCEPT
-A ufw6-before-input -m rt --rt-type 0 -j DROP
-A ufw6-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 129 -j ACCEPT
-A ufw6-before-input -m conntrack --ctstate INVALID -j ufw6-logging-deny
-A ufw6-before-input -m conntrack --ctstate INVALID -j DROP
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 1 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 2 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 3 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 4 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 128 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 133 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 134 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 135 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 136 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 141 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 142 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-input -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 130 -j ACCEPT
-A ufw6-before-input -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 131 -j ACCEPT
-A ufw6-before-input -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 132 -j ACCEPT
-A ufw6-before-input -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 143 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 148 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 149 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-input -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 151 -m hl --hl-eq 1 -j ACCEPT
-A ufw6-before-input -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 152 -m hl --hl-eq 1 -j ACCEPT
-A ufw6-before-input -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 153 -m hl --hl-eq 1 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 144 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 145 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 146 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 147 -j ACCEPT
-A ufw6-before-input -s fe80::/10 -d fe80::/10 -p udp -m udp --sport 547 --dport 546 -j ACCEPT
-A ufw6-before-input -d ff02::fb/128 -p udp -m udp --dport 5353 -j ACCEPT
-A ufw6-before-input -d ff02::f/128 -p udp -m udp --dport 1900 -j ACCEPT
-A ufw6-before-input -j ufw6-user-input
-A ufw6-before-output -o lo -j ACCEPT
-A ufw6-before-output -m rt --rt-type 0 -j DROP
-A ufw6-before-output -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 1 -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 2 -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 3 -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 4 -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 128 -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 129 -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 133 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 136 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 135 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 134 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 141 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 142 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-output -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 130 -j ACCEPT
-A ufw6-before-output -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 131 -j ACCEPT
-A ufw6-before-output -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 132 -j ACCEPT
-A ufw6-before-output -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 143 -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 148 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 149 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-output -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 151 -m hl --hl-eq 1 -j ACCEPT
-A ufw6-before-output -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 152 -m hl --hl-eq 1 -j ACCEPT
-A ufw6-before-output -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 153 -m hl --hl-eq 1 -j ACCEPT
-A ufw6-before-output -j ufw6-user-output
-A ufw6-logging-allow -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW ALLOW] "
-A ufw6-logging-deny -m conntrack --ctstate INVALID -m limit --limit 3/min --limit-burst 10 -j RETURN
-A ufw6-logging-deny -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW BLOCK] "
-A ufw6-skip-to-policy-forward -j DROP
-A ufw6-skip-to-policy-input -j DROP
-A ufw6-skip-to-policy-output -j ACCEPT
-A ufw6-track-output -p tcp -m conntrack --ctstate NEW -j ACCEPT
-A ufw6-track-output -p udp -m conntrack --ctstate NEW -j ACCEPT
-A ufw6-user-input -p tcp -m tcp --dport 22 -j ACCEPT
-A ufw6-user-limit -m limit --limit 3/min -j LOG --log-prefix "[UFW LIMIT BLOCK] "
-A ufw6-user-limit -j REJECT --reject-with icmp6-port-unreachable
-A ufw6-user-limit-accept -j ACCEPT
COMMIT
== ip6tables nat
*nat
:PREROUTING ACCEPT
:INPUT ACCEPT
:OUTPUT ACCEPT
:POSTROUTING ACCEPT
COMMIT
== iptables all
*filter
:INPUT DROP
:FORWARD DROP
:OUTPUT ACCEPT
:ufw-after-forward -
:ufw-after-input -
:ufw-after-logging-forward -
:ufw-after-logging-input -
:ufw-after-logging-output -
:ufw-after-output -
:ufw-before-forward -
:ufw-before-input -
:ufw-before-logging-forward -
:ufw-before-logging-input -
:ufw-before-logging-output -
:ufw-before-output -
:ufw-logging-allow -
:ufw-logging-deny -
:ufw-not-local -
:ufw-reject-forward -
:ufw-reject-input -
:ufw-reject-output -
:ufw-skip-to-policy-forward -
:ufw-skip-to-policy-input -
:ufw-skip-to-policy-output -
:ufw-track-forward -
:ufw-track-input -
:ufw-track-output -
:ufw-user-forward -
:ufw-user-input -
:ufw-user-limit -
:ufw-user-limit-accept -
:ufw-user-logging-forward -
:ufw-user-logging-input -
:ufw-user-logging-output -
:ufw-user-output -
-A INPUT -j ufw-before-logging-input
-A INPUT -j ufw-before-input
-A INPUT -j ufw-after-input
-A INPUT -j ufw-after-logging-input
-A INPUT -j ufw-reject-input
-A INPUT -j ufw-track-input
-A FORWARD -j ufw-before-logging-forward
-A FORWARD -j ufw-before-forward
-A FORWARD -j ufw-after-forward
-A FORWARD -j ufw-after-logging-forward
-A FORWARD -j ufw-reject-forward
-A FORWARD -j ufw-track-forward
-A OUTPUT -j ufw-before-logging-output
-A OUTPUT -j ufw-before-output
-A OUTPUT -j ufw-after-output
-A OUTPUT -j ufw-after-logging-output
-A OUTPUT -j ufw-reject-output
-A OUTPUT -j ufw-track-output
-A ufw-after-input -p udp -m udp --dport 137 -j ufw-skip-to-policy-input
-A ufw-after-input -p udp -m udp --dport 138 -j ufw-skip-to-policy-input
-A ufw-after-input -p tcp -m tcp --dport 139 -j ufw-skip-to-policy-input
-A ufw-after-input -p tcp -m tcp --dport 445 -j ufw-skip-to-policy-input
-A ufw-after-input -p udp -m udp --dport 67 -j ufw-skip-to-policy-input
-A ufw-after-input -p udp -m udp --dport 68 -j ufw-skip-to-policy-input
-A ufw-after-input -m addrtype --dst-type BROADCAST -j ufw-skip-to-policy-input
-A ufw-after-logging-forward -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW BLOCK] "
-A ufw-after-logging-input -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW BLOCK] "
-A ufw-before-forward -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-forward -p icmp -m icmp --icmp-type 3 -j ACCEPT
-A ufw-before-forward -p icmp -m icmp --icmp-type 11 -j ACCEPT
-A ufw-before-forward -p icmp -m icmp --icmp-type 12 -j ACCEPT
-A ufw-before-forward -p icmp -m icmp --icmp-type 8 -j ACCEPT
-A ufw-before-forward -j ufw-user-forward
-A ufw-before-input -i lo -j ACCEPT
-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-input -m conntrack --ctstate INVALID -j ufw-logging-deny
-A ufw-before-input -m conntrack --ctstate INVALID -j DROP
-A ufw-before-input -p icmp -m icmp --icmp-type 3 -j ACCEPT
-A ufw-before-input -p icmp -m icmp --icmp-type 11 -j ACCEPT
-A ufw-before-input -p icmp -m icmp --icmp-type 12 -j ACCEPT
-A ufw-before-input -p icmp -m icmp --icmp-type 8 -j ACCEPT
-A ufw-before-input -p udp -m udp --sport 67 --dport 68 -j ACCEPT
-A ufw-before-input -j ufw-not-local
-A ufw-before-input -d 224.0.0.251/32 -p udp -m udp --dport 5353 -j ACCEPT
-A ufw-before-input -d 239.255.255.250/32 -p udp -m udp --dport 1900 -j ACCEPT
-A ufw-before-input -j ufw-user-input
-A ufw-before-output -o lo -j ACCEPT
-A ufw-before-output -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-output -j ufw-user-output
-A ufw-logging-allow -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW ALLOW] "
-A ufw-logging-deny -m conntrack --ctstate INVALID -m limit --limit 3/min --limit-burst 10 -j RETURN
-A ufw-logging-deny -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW BLOCK] "
-A ufw-not-local -m addrtype --dst-type LOCAL -j RETURN
-A ufw-not-local -m addrtype --dst-type MULTICAST -j RETURN
-A ufw-not-local -m addrtype --dst-type BROADCAST -j RETURN
-A ufw-not-local -m limit --limit 3/min --limit-burst 10 -j ufw-logging-deny
-A ufw-not-local -j DROP
-A ufw-skip-to-policy-forward -j DROP
-A ufw-skip-to-policy-input -j DROP
-A ufw-skip-to-policy-output -j ACCEPT
-A ufw-track-output -p tcp -m conntrack --ctstate NEW -j ACCEPT
-A ufw-track-output -p udp -m conntrack --ctstate NEW -j ACCEPT
-A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT
-A ufw-user-limit -m limit --limit 3/min -j LOG --log-prefix "[UFW LIMIT BLOCK] "
-A ufw-user-limit -j REJECT --reject-with icmp-port-unreachable
-A ufw-user-limit-accept -j ACCEPT
COMMIT
== ip6tables all
*filter
:INPUT DROP
:FORWARD DROP
:OUTPUT ACCEPT
:ufw6-after-forward -
:ufw6-after-input -
:ufw6-after-logging-forward -
:ufw6-after-logging-input -
:ufw6-after-logging-output -
:ufw6-after-output -
:ufw6-before-forward -
:ufw6-before-input -
:ufw6-before-logging-forward -
:ufw6-before-logging-input -
:ufw6-before-logging-output -
:ufw6-before-output -
:ufw6-logging-allow -
:ufw6-logging-deny -
:ufw6-reject-forward -
:ufw6-reject-input -
:ufw6-reject-output -
:ufw6-skip-to-policy-forward -
:ufw6-skip-to-policy-input -
:ufw6-skip-to-policy-output -
:ufw6-track-forward -
:ufw6-track-input -
:ufw6-track-output -
:ufw6-user-forward -
:ufw6-user-input -
:ufw6-user-limit -
:ufw6-user-limit-accept -
:ufw6-user-logging-forward -
:ufw6-user-logging-input -
:ufw6-user-logging-output -
:ufw6-user-output -
-A INPUT -j ufw6-before-logging-input
-A INPUT -j ufw6-before-input
-A INPUT -j ufw6-after-input
-A INPUT -j ufw6-after-logging-input
-A INPUT -j ufw6-reject-input
-A INPUT -j ufw6-track-input
-A FORWARD -j ufw6-before-logging-forward
-A FORWARD -j ufw6-before-forward
-A FORWARD -j ufw6-after-forward
-A FORWARD -j ufw6-after-logging-forward
-A FORWARD -j ufw6-reject-forward
-A FORWARD -j ufw6-track-forward
-A OUTPUT -j ufw6-before-logging-output
-A OUTPUT -j ufw6-before-output
-A OUTPUT -j ufw6-after-output
-A OUTPUT -j ufw6-after-logging-output
-A OUTPUT -j ufw6-reject-output
-A OUTPUT -j ufw6-track-output
-A ufw6-after-input -p udp -m udp --dport 137 -j ufw6-skip-to-policy-input
-A ufw6-after-input -p udp -m udp --dport 138 -j ufw6-skip-to-policy-input
-A ufw6-after-input -p tcp -m tcp --dport 139 -j ufw6-skip-to-policy-input
-A ufw6-after-input -p tcp -m tcp --dport 445 -j ufw6-skip-to-policy-input
-A ufw6-after-input -p udp -m udp --dport 546 -j ufw6-skip-to-policy-input
-A ufw6-after-input -p udp -m udp --dport 547 -j ufw6-skip-to-policy-input
-A ufw6-after-logging-forward -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW BLOCK] "
-A ufw6-after-logging-input -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW BLOCK] "
-A ufw6-before-forward -m rt --rt-type 0 -j DROP
-A ufw6-before-forward -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw6-before-forward -p ipv6-icmp -m icmp6 --icmpv6-type 1 -j ACCEPT
-A ufw6-before-forward -p ipv6-icmp -m icmp6 --icmpv6-type 2 -j ACCEPT
-A ufw6-before-forward -p ipv6-icmp -m icmp6 --icmpv6-type 3 -j ACCEPT
-A ufw6-before-forward -p ipv6-icmp -m icmp6 --icmpv6-type 4 -j ACCEPT
-A ufw6-before-forward -p ipv6-icmp -m icmp6 --icmpv6-type 128 -j ACCEPT
-A ufw6-before-forward -p ipv6-icmp -m icmp6 --icmpv6-type 129 -j ACCEPT
-A ufw6-before-forward -j ufw6-user-forward
-A ufw6-before-input -i lo -j ACCEPT
-A ufw6-before-input -m rt --rt-type 0 -j DROP
-A ufw6-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 129 -j ACCEPT
-A ufw6-before-input -m conntrack --ctstate INVALID -j ufw6-logging-deny
-A ufw6-before-input -m conntrack --ctstate INVALID -j DROP
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 1 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 2 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 3 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 4 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 128 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 133 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 134 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 135 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 136 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 141 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 142 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-input -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 130 -j ACCEPT
-A ufw6-before-input -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 131 -j ACCEPT
-A ufw6-before-input -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 132 -j ACCEPT
-A ufw6-before-input -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 143 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 148 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 149 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-input -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 151 -m hl --hl-eq 1 -j ACCEPT
-A ufw6-before-input -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 152 -m hl --hl-eq 1 -j ACCEPT
-A ufw6-before-input -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 153 -m hl --hl-eq 1 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 144 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 145 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 146 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 147 -j ACCEPT
-A ufw6-before-input -s fe80::/10 -d fe80::/10 -p udp -m udp --sport 547 --dport 546 -j ACCEPT
-A ufw6-before-input -d ff02::fb/128 -p udp -m udp --dport 5353 -j ACCEPT
-A ufw6-before-input -d ff02::f/128 -p udp -m udp --dport 1900 -j ACCEPT
-A ufw6-before-input -j ufw6-user-input
-A ufw6-before-output -o lo -j ACCEPT
-A ufw6-before-output -m rt --rt-type 0 -j DROP
-A ufw6-before-output -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 1 -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 2 -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 3 -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 4 -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 128 -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 129 -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 133 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 136 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 135 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 134 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 141 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 142 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-output -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 130 -j ACCEPT
-A ufw6-before-output -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 131 -j ACCEPT
-A ufw6-before-output -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 132 -j ACCEPT
-A ufw6-before-output -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 143 -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 148 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-output -p ipv6-icmp -m icmp6 --icmpv6-type 149 -m hl --hl-eq 255 -j ACCEPT
-A ufw6-before-output -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 151 -m hl --hl-eq 1 -j ACCEPT
-A ufw6-before-output -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 152 -m hl --hl-eq 1 -j ACCEPT
-A ufw6-before-output -s fe80::/10 -p ipv6-icmp -m icmp6 --icmpv6-type 153 -m hl --hl-eq 1 -j ACCEPT
-A ufw6-before-output -j ufw6-user-output
-A ufw6-logging-allow -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW ALLOW] "
-A ufw6-logging-deny -m conntrack --ctstate INVALID -m limit --limit 3/min --limit-burst 10 -j RETURN
-A ufw6-logging-deny -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW BLOCK] "
-A ufw6-skip-to-policy-forward -j DROP
-A ufw6-skip-to-policy-input -j DROP
-A ufw6-skip-to-policy-output -j ACCEPT
-A ufw6-track-output -p tcp -m conntrack --ctstate NEW -j ACCEPT
-A ufw6-track-output -p udp -m conntrack --ctstate NEW -j ACCEPT
-A ufw6-user-input -p tcp -m tcp --dport 22 -j ACCEPT
-A ufw6-user-limit -m limit --limit 3/min -j LOG --log-prefix "[UFW LIMIT BLOCK] "
-A ufw6-user-limit -j REJECT --reject-with icmp6-port-unreachable
-A ufw6-user-limit-accept -j ACCEPT
COMMIT
== nft tables
table ip filter sha256=7193ec2f5370c85720bcf7c01e18eb6d2fa5b2af011d5ec041e181900a862f1e rules=66 objects=35
table ip6 filter sha256=5837944e7f7218009374c4a42fb6368bec5bca5550ac33535b3e0649af2dd41e rules=106 objects=34
== legacy x_tables
none
== packages
openssh-server 1:10.2p1-2ubuntu3.6
ufw 0.36.2-9build1
== ssh files
f5f0b40412fd9a84b787d967efbcb576728d398e8d40d0d32c825004a04a4999 sshd_config
474ef6932d6b998ec97b122a9d86af024b988d64c243f3caf01dd9e5ed41618e sshd_config.d/60-cloudimg-settings.conf
dd18403500450aa6f51afbebd438f07ce5b877dcb287bfd735b45bb74b9c620d sshd_config.d/dc_hardening.conf
== /etc/default/ssh
8ec4e7be86cf6d98c8b280ef6d71e6d97a635813bb06bf5ac5cdc756e98ef379
== unit ssh.service
fragment=/usr/lib/systemd/system/ssh.service
fragment-sha256=1e3c11483cc51a6c7aa3ab92affa43a313cab65e9721a64ce7720404cf6de1c8
dropins=
== unit ssh.socket
fragment=/usr/lib/systemd/system/ssh.socket
fragment-sha256=a79db2fe39bb1b452c260370e7a1ba6d13bed16fad0df8f18177802760b3d196
dropins=
== unit ufw.service
fragment=/usr/lib/systemd/system/ufw.service
fragment-sha256=efece4d41e747407ed7a02d217420cef9aa60ee84326a145de528400dc63419d
dropins=
HH_GOLDEN
# END VERDA GOLDEN SNAPSHOT
# snapshot: the reviewed state, normalised. Every probe must exit 0, or no snapshot.
# iptables-save: only its "# Generated by" and "# Completed on" lines and [packet:byte]
# counters are removed; any other comment (a warning such as "incompatible, use nft") stays.
norm_ipt() { sed -e '/^# Generated by /d' -e '/^# Completed on /d' -e 's/ \[[0-9]*:[0-9]*\]$//'; }
sha() { # FILE: its SHA-256 only if sha256sum exits 0 and prints a digest
  local h
  h=$(sha256sum < "$1") || return 1
  h=${h%% *}
  [[ $h =~ ^[0-9a-f]{64}$ ]] || return 1
  echo "$h"
}
snap_tables() { # CMD TABLE: one table; empty output is a failed probe
  local d
  d=$("$1" -t "$2" 2>/dev/null) || return 1
  d=$(norm_ipt <<< "$d") || return 1
  [ -n "$d" ] || return 1
  printf '%s\n' "$d"
}
# shellcheck disable=SC2016
PY_BLOCKS='
import sys
blocks, cur = [], []
for line in sys.stdin.read().split("\n"):
    if line == "": continue
    cur.append(line)
    if line == "COMMIT": blocks.append(cur); cur = []
if not blocks: sys.exit(1)
def key(b):
    t = [x for x in b if x.startswith("*")]
    return t[0] if t else ""
blocks.sort(key=key)
if cur: blocks.append(cur)
for b in blocks: print("\n".join(b))
'
snap_all() { # CMD: every table that exists (no -t), whole table blocks sorted by table name
  local d
  d=$("$1" 2>/dev/null) || return 1
  d=$(norm_ipt <<< "$d") || return 1
  python3 -I -c "$PY_BLOCKS" <<< "$d"
}
# nftables (nft required): one line per table, the SHA-256 of its canonical JSON (handles,
# counters, comments removed; tables, chains, sets sorted; rules grouped by chain, chains
# sorted, rule order kept). Runtime state (counters, quota use, dynamic set elements) is
# outside the pin.
# shellcheck disable=SC2016
PY_NFT='
import hashlib, json, sys
def refuse(): sys.exit(1)
def has(x, key):
    if isinstance(x, dict): return key in x or any(has(v, key) for v in x.values())
    if isinstance(x, list): return any(has(v, key) for v in x)
    return False
def clean(x):
    """Drop runtime values only where they belong; anything time-based is refused."""
    if isinstance(x, dict):
        out = {}
        for k, v in x.items():
            if k in ("handle", "comment"): continue
            if k in ("expires", "timeout", "gc-interval"): refuse()
            if k == "counter" and isinstance(v, dict): out[k] = None; continue
            if k == "quota" and isinstance(v, dict):
                out[k] = {a: clean(b) for a, b in v.items() if a not in ("used", "used_unit")}; continue
            out[k] = clean(v)
        return out
    if isinstance(x, list): return [clean(v) for v in x]
    return x
XT = ("filter", "nat", "mangle", "raw", "security")
items = json.load(sys.stdin)["nftables"]
tables, objs, base = {}, {}, []
for it in items:
    if len(it) != 1: refuse()
    (kind, body), = it.items()
    if kind == "metainfo": continue
    fam = body.get("family")
    if fam not in ("ip", "ip6", "inet", "netdev"): refuse()      # bridge, arp: refused
    if kind in ("quota", "limit"): refuse()                       # named runtime objects
    if kind in ("set", "map"):
        fl = body.get("flags", [])
        if isinstance(fl, str): fl = [fl]
        if "dynamic" in fl or "timeout" in fl: refuse()
    # xt (iptables-nft compat) keeps its arguments opaque to nft: allowed only in a table the
    # iptables-save dump covers (ip/ip6 filter, nat, mangle, raw, security; parity-checked)
    if kind == "rule" and has(body, "xt") and not (fam in ("ip", "ip6") and body.get("table") in XT): refuse()
    if kind == "counter": body = {k: v for k, v in body.items() if k not in ("packets", "bytes")}
    body = clean(body)
    if kind in ("set", "map") and isinstance(body.get("elem"), list):
        body["elem"] = sorted(body["elem"], key=lambda e: json.dumps(e, sort_keys=True))
    if kind == "table":
        if (fam, body["name"]) in tables: refuse()
        tables[(fam, body["name"])] = json.dumps(body, sort_keys=True); continue
    if kind == "chain" and "hook" in body:
        # native ingress/egress chains are outside the profile; priorities must be numbers
        # (nft -j prints them so; any other form cannot be compared: refused)
        if body["hook"] in ("ingress", "egress"): refuse()
        pr = body.get("prio")
        if not isinstance(pr, int) or isinstance(pr, bool): refuse()
        base.append((fam, body["hook"], pr, body.get("dev"), body["table"]))
    t = (fam, body["table"])
    objs.setdefault(t, [])
    if kind == "rule": objs[t].append(("rule", body["chain"], 0, json.dumps(body, sort_keys=True)))
    else: objs[t].append((kind, body.get("name", ""), 0, json.dumps(body, sort_keys=True)))
if set(objs) - set(tables): refuse()
# Two base chains on the same hook and priority in overlapping families run in an undefined
# order: refused (ambiguous).
def overlap(a, b): return a == b or "inet" in (a, b) and {a, b} <= {"inet", "ip", "ip6"}
for i in range(len(base)):
    for j in range(i + 1, len(base)):
        x, y = base[i], base[j]
        if overlap(x[0], y[0]) and x[1:4] == y[1:4]: refuse()
for t in sorted(tables):
    o = objs.get(t, [])
    rules = [x for x in o if x[0] == "rule"]
    other = sorted(x for x in o if x[0] != "rule")
    bychain = {}
    for x in rules: bychain.setdefault(x[1], []).append(x[3])
    ordered = [r for c in sorted(bychain) for r in ["chain-rules " + json.dumps(c)] + bychain[c]]
    text = "\n".join([tables[t]] + [x[3] for x in other] + ordered)
    print("table %s %s sha256=%s rules=%d objects=%d" % (t[0], t[1],
          hashlib.sha256(text.encode()).hexdigest(), len(rules), len(other)))
'
snap_nft() { # nft is REQUIRED: without it nftables rules cannot be inspected (fails closed)
  local j
  command -v nft >/dev/null 2>&1 || return 1
  j=$(nft -s -j list ruleset 2>/dev/null) || return 1
  python3 -I -c "$PY_NFT" <<< "$j" || return 1
}
# Legacy x_tables (iptables-legacy) are invisible to iptables-nft, nft and the inventory. The
# kernel lists the legacy tables of this network namespace in /proc/net/ip_tables_names,
# ip6_tables_names and arp_tables_names: each must be absent or empty. Read-only (no
# legacy program is run, no module loaded). 0 none, 1 present, 2 unreadable.
legacy_x() {
  local f d
  [ -d "$XTPROC" ] || return 2   # /proc/net is a link to self/net: it must resolve to a folder
  for f in ip_tables_names ip6_tables_names arp_tables_names; do
    if [ -L "$XTPROC/$f" ] && [ ! -e "$XTPROC/$f" ]; then return 2; fi
    [ -e "$XTPROC/$f" ] || continue
    [ -f "$XTPROC/$f" ] || return 2
    # ONE read with the shell's own redirection (no external program), status checked first
    d=$(< "$XTPROC/$f") 2>/dev/null || return 2
    [ -z "$d" ] || return 1
  done
  return 0
}
# The supported profile: iptables-nft (nf_tables backend) for IPv4 and IPv6, read in the
# network namespace of PID 1 (the server's own). 0 ok; 1 not the profile.
profile_ok() {
  local v n1 n2
  v=$(iptables-save -V 2>/dev/null) && [[ $v == *"(nf_tables)"* ]] || return 1
  v=$(ip6tables-save -V 2>/dev/null) && [[ $v == *"(nf_tables)"* ]] || return 1
  n1=$(readlink /proc/self/ns/net 2>/dev/null) && n2=$(readlink /proc/1/ns/net 2>/dev/null) || return 1
  [ -n "$n1" ] && [ "$n1" = "$n2" ]
}
snap_unit() { # UNIT: unit file, its SHA-256, drop-ins
  local f p h
  f=$(systemctl show -p FragmentPath --value "$1" 2>/dev/null) || return 1
  p=$(systemctl show -p DropInPaths --value "$1" 2>/dev/null) || return 1
  [ -n "$f" ] || return 1
  h=$(sha "$f") || return 1
  echo "fragment=$f"; echo "fragment-sha256=$h"; echo "dropins=$p"
}
snapshot() {
  local f h p
  profile_ok || return 1
  # IPv6 tables are ALWAYS read (nft lists them even when the kernel has no IPv6 sysctls).
  if [ "$V6" = 1 ]; then echo "== ipv6 kernel"; echo yes; else echo "== ipv6 kernel"; echo no; fi
  echo "== iptables filter"; snap_tables iptables-save filter || return 1
  echo "== iptables nat"; snap_tables iptables-save nat || return 1
  echo "== ip6tables filter"; snap_tables ip6tables-save filter || return 1
  echo "== ip6tables nat"; snap_tables ip6tables-save nat || return 1
  # All tables (mangle, raw, security too) and every nftables table with its rules.
  echo "== iptables all"; snap_all iptables-save || return 1
  echo "== ip6tables all"; snap_all ip6tables-save || return 1
  echo "== nft tables"; snap_nft || return 1
  echo "== legacy x_tables"; legacy_x || return 1; echo none
  # Installed versions: after an upgrade the refusal names this part (then re-pin).
  echo "== packages"
  p=$(dpkg-query -W -f='${Package} ${Version}\n' openssh-server ufw 2>/dev/null) || return 1
  sort <<< "$p"
  echo "== ssh files"
  h=$(sha /etc/ssh/sshd_config) || return 1
  echo "$h sshd_config"
  for f in /etc/ssh/sshd_config.d/* /etc/ssh/sshd_config.d/.[!.]*; do
    [ -e "$f" ] || [ -L "$f" ] || continue
    [ -f "$f" ] && [ -r "$f" ] || return 1
    h=$(sha "$f") || return 1
    echo "$h sshd_config.d/${f##*/}"
  done
  echo "== /etc/default/ssh"
  if [ -e /etc/default/ssh ]; then sha /etc/default/ssh || return 1; else echo absent; fi
  echo "== unit ssh.service"; snap_unit ssh.service || return 1
  echo "== unit ssh.socket"; snap_unit ssh.socket || return 1
  echo "== unit ufw.service"; snap_unit ufw.service || return 1
}
# BEGIN SNAPSHOT CHECK (the one validator: --snapshot, tools/set-verda-snapshot.sh and
# tools/build-helper.sh all run this text; reads a file, or stdin with -)
# shellcheck disable=SC2016
PY_SNAPCHECK='
import re, sys
def die(m): sys.exit("snapshot: " + m)
data = sys.stdin.buffer.read() if sys.argv[1:] == ["-"] else open(sys.argv[1], "rb").read()
try: text = data.decode("ascii")
except UnicodeError: die("not ASCII")
if not text.endswith("\n"): die("no final newline (truncated?)")
lines = text.split("\n")[:-1]
for x in lines:
    if not x: die("empty line")
    if not re.fullmatch(r"[\x20-\x7e]+", x): die("tab, CR or control character")
    if len(x) > 118: die("a line is longer than 118 characters")
    if x == "HH_GOLDEN": die("delimiter inside the snapshot")
    if re.search(r"SNAPSHOT|HERCULES|HH_GOLDEN", x): die("a marker-like line inside the snapshot")
parts, cur = [], None
for x in lines:
    if x.startswith("== "): cur = [x, []]; parts.append(cur)
    elif cur is None: die("text before the first part")
    else: cur[1].append(x)
names = [p[0] for p in parts]
want = ["== ipv6 kernel", "== iptables filter", "== iptables nat", "== ip6tables filter", "== ip6tables nat",
        "== iptables all", "== ip6tables all"]
want += ["== nft tables", "== legacy x_tables", "== packages", "== ssh files", "== /etc/default/ssh",
         "== unit ssh.service", "== unit ssh.socket", "== unit ufw.service"]
if names != want: die("parts missing, extra or out of order")
body = dict((p[0], p[1]) for p in parts)
if body["== ipv6 kernel"] not in (["yes"], ["no"]): die("ipv6 kernel: want yes or no")
v6 = body["== ipv6 kernel"] == ["yes"]
BUILTIN = {"filter": ["INPUT", "FORWARD", "OUTPUT"], "nat": ["PREROUTING", "INPUT", "OUTPUT", "POSTROUTING"],
           "mangle": ["PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"],
           "raw": ["PREROUTING", "OUTPUT"], "security": ["INPUT", "FORWARD", "OUTPUT"]}
def blocks(part):
    """Split a dump into table records; each must be complete. Returns {table: [lines]}."""
    out, cur = {}, None
    for x in body[part]:
        if x.startswith("#"): continue
        if cur is None:
            m = re.fullmatch(r"\*(\w+)", x)
            if not m or m.group(1) not in BUILTIN: die("%s: want *table" % part)
            if m.group(1) in out: die("%s: table twice" % part)
            cur, pol, chains, rules = m.group(1), {}, set(), False
            out[cur] = [x]; continue
        out[cur].append(x)
        if x == "COMMIT":
            for c in BUILTIN[cur]:
                if pol.get(c) not in ("ACCEPT", "DROP"): die("%s: %s chain %s without policy" % (part, cur, c))
            cur = None; continue
        m = re.fullmatch(r":(\S+) (ACCEPT|DROP|-)", x)
        if m:
            if rules or m.group(1) in chains: die("%s: bad chain line" % part)
            chains.add(m.group(1)); pol[m.group(1)] = m.group(2); continue
        m = re.fullmatch(r"-A (\S+) .+", x)
        if not m or m.group(1) not in chains: die("%s: bad line in table %s" % (part, cur))
        rules = True
    if cur is not None: die("%s: table %s without COMMIT" % (part, cur))
    if not out: die("%s: no table" % part)
    return out
def one(part, tab):
    b = blocks(part)
    if list(b) != [tab]: die("%s: want exactly the %s table" % (part, tab))
    return b[tab]
dumps = {}
for fam, live in (("iptables", True), ("ip6tables", v6)):
    filt, nat = one("== %s filter" % fam, "filter"), one("== %s nat" % fam, "nat")
    if live and (":INPUT DROP" not in filt or ":FORWARD DROP" not in filt):
        die("%s filter: INPUT and FORWARD must be DROP" % fam)
    if live and not any(re.fullmatch(r"-A \S+ -p tcp (-m tcp )?--dport 22 -j ACCEPT", x) for x in filt):
        die("%s filter: no tcp --dport 22 ACCEPT rule" % fam)
    allb = blocks("== %s all" % fam); dumps[fam] = allb
    if list(allb) != sorted(allb): die("%s all: tables not sorted" % fam)
    if allb.get("filter") != filt: die("%s all: the filter table differs from its own part" % fam)
    # iptables-nft prints an empty stock nat table for -t nat when the kernel has none, but
    # leaves it out of the full dump: allowed only in exactly that empty form.
    EMPTY_NAT = ["*nat"] + [":%s ACCEPT" % c for c in BUILTIN["nat"]] + ["COMMIT"]
    if allb.get("nat", EMPTY_NAT) != nat: die("%s all: the nat table differs from its own part" % fam)
k = body["== nft tables"]
inv = {}
for x in k:
    m = re.fullmatch(r"table ([a-z0-9]+) (\S+) sha256=[0-9a-f]{64} rules=\d+ objects=\d+", x)
    if not m: die("nft tables: want one line per table (nft is required)")
    if m.group(1) not in ("ip", "ip6", "inet", "netdev"): die("nft tables: family %s is refused" % m.group(1))
    if m.group(2) in inv.get(m.group(1), []): die("nft tables: a table listed twice (same family and name)")
    inv.setdefault(m.group(1), []).append(m.group(2))
if not k or k != sorted(k): die("nft tables: missing or not sorted")
# Inventory: the iptables-type tables nft lists must be EXACTLY the table blocks of the full
# dump (no table omitted on either side). Other tables are covered by their nft hash line.
for fam, nf in (("iptables", "ip"), ("ip6tables", "ip6")):
    if sorted(x for x in inv.get(nf, []) if x in BUILTIN) != sorted(dumps[fam]):
        die("%s all: its tables differ from the %s tables nft lists" % (fam, nf))
if body["== legacy x_tables"] != ["none"]: die("legacy x_tables: want none (iptables-legacy tables are refused)")
p = body["== packages"]
V = r"[0-9][A-Za-z0-9.+~:-]*"
if len(p) != 2 or not re.fullmatch("openssh-server " + V, p[0]) or not re.fullmatch("ufw " + V, p[1]):
    die("packages: want openssh-server and ufw with versions")
f = body["== ssh files"]
if not f or not re.fullmatch(r"[0-9a-f]{64} sshd_config", f[0]): die("ssh files: no sshd_config hash")
if not all(re.fullmatch(r"[0-9a-f]{64} sshd_config\.d/\S+", x) for x in f[1:]): die("ssh files: bad line")
d = body["== /etc/default/ssh"]
if len(d) != 1 or not re.fullmatch(r"[0-9a-f]{64}|absent", d[0]): die("/etc/default/ssh: want one hash")
for u in ("== unit ssh.service", "== unit ssh.socket", "== unit ufw.service"):
    b = body[u]
    if len(b) != 3 or not re.fullmatch(r"fragment=/\S+", b[0]) \
       or not re.fullmatch(r"fragment-sha256=[0-9a-f]{64}", b[1]) or not b[2].startswith("dropins="):
        die("%s: want fragment=, fragment-sha256= and dropins=" % u[3:])
    if b[2] != "dropins=": die("%s has drop-ins: refused (remove them first)" % u[3:])
'
# END SNAPSHOT CHECK
if [ "${1:-}" = --snapshot ]; then
  [ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
  command -v nft >/dev/null 2>&1 || { echo "nft is required (package nftables): no snapshot" >&2; exit 1; }
  S=$(snapshot) || { echo "snapshot could not be taken (a probe failed)" >&2; exit 1; }
  # Never print a snapshot the pin tool would refuse.
  printf '%s\n' "$S" | python3 -I -c "$PY_SNAPCHECK" - >&2 || { echo "snapshot is not complete" >&2; exit 1; }
  printf '%s\n' "$S"; exit 0
fi
echo "== HERCULES $STEP =="
[ "$(id -u)" = 0 ] || { echo "FAIL run as root"; echo "RESULT $STEP: FAIL"; exit 1; }
# Operating system: warning only.
osr() { sed -n "s/^$1=\"\{0,1\}\([^\"]*\)\"\{0,1\}\$/\1/p" /etc/os-release 2>/dev/null | head -n1; }
if [ "$(osr ID) $(osr VERSION_ID)" = "ubuntu 26.04" ]; then ok "system: Ubuntu 26.04"
else echo "warn system: not Ubuntu 26.04 (not tested there)"; fi
# Programs the helper and this report need (nothing is installed by this check).
MISS=""
for t in git ssh ssh-keygen python3 flock timeout systemd-run useradd sha256sum ufw sshd \
  timedatectl systemctl iptables-save ip6tables-save ss nft; do
  command -v "$t" >/dev/null 2>&1 || MISS="$MISS $t"
done
[ -z "$MISS" ] && ok "programs needed: present" || no "programs missing:$MISS"
# Every probe below must EXIT 0 before its output is read.
if C=$(timedatectl show -p NTPSynchronized --value 2>/dev/null) && [ "$C" = yes ]; then
  ok "clock synced"
else
  no "clock: want 'timedatectl' to exit 0 and say NTPSynchronized=yes"
fi
# 1. The golden snapshot: exact match. Only the name of the differing part is printed.
if [ "$GOLDEN" = NOT-GENERATED ]; then
  no "snapshot: no reviewed golden snapshot in this report yet (see HELPER_DESIGN.md)"
elif ! command -v nft >/dev/null 2>&1; then
  no "snapshot: nft is required (package nftables): nftables rules cannot be inspected without it"
elif ! CUR=$(snapshot); then
  no "snapshot: could not be taken (a probe failed or a file is not readable)"
elif [ "$CUR" = "$GOLDEN" ] && ! printf '%s\n' "$CUR" | python3 -I -c "$PY_SNAPCHECK" - >/dev/null 2>&1; then
  no "snapshot: matches, but is not complete (tables inconsistent): refused"
elif [ "$CUR" = "$GOLDEN" ]; then
  ok "snapshot: firewall (all tables, nftables), packages, SSH files and units match the reviewed snapshot"
else
  PART=$(diff <(printf '%s\n' "$GOLDEN") <(printf '%s\n' "$CUR") | sed -n '1s/^\([0-9]*\).*/\1/p')
  SEC=$(printf '%s\n' "$GOLDEN" | head -n "${PART:-1}" | grep '^== ' | tail -n 1)
  case $SEC in # only our own section names are printed
    "== iptables filter"|"== iptables nat"|"== ip6tables filter"|"== ip6tables nat"| \
    "== ipv6 kernel"|"== iptables all"|"== ip6tables all"|"== nft tables"|"== legacy x_tables"| \
    "== packages"|"== ssh files"|"== /etc/default/ssh"| \
    "== unit ssh.service"|"== unit ssh.socket"|"== unit ufw.service") ;;
    *) SEC="(unknown part)" ;;
  esac
  no "snapshot differs: ${SEC#== } (no text shown; compare with v0-report.sh --snapshot)"
fi
# 2. Host firewall state (second layer). No configured text is printed.
key_lines() { grep -v '^[[:space:]]*#' "$1" 2>/dev/null | grep -i "$2" || true; }
fw_check() {
  local s v n rules want twin=""
  s=$(ufw status verbose 2>/dev/null) || { echo "'ufw status verbose' failed"; return 1; }
  v=$(grep -m1 '^Status:' <<< "$s" || true)
  [ "$v" = "Status: active" ] || { echo "want 'Status: active'"; return 1; }
  v=$(grep -m1 '^Default:' <<< "$s" || true)
  [[ $v =~ ^Default:\ deny\ \(incoming\),\ allow\ \(outgoing\),\ (deny|disabled)\ \(routed\)$ ]] || {
    echo "want 'Default: deny (incoming), allow (outgoing), deny or disabled (routed)'"; return 1; }
  [ -r /etc/default/ufw ] || { echo "cannot read /etc/default/ufw"; return 1; }
  v=$(key_lines /etc/default/ufw default_forward_policy); n=$(grep -c . <<< "$v" || true)
  [ "$n" = 1 ] && [ "$v" = 'DEFAULT_FORWARD_POLICY="DROP"' ] || {
    echo "/etc/default/ufw: want exactly one line DEFAULT_FORWARD_POLICY=\"DROP\" ($n such lines)"; return 1; }
  [ -z "$(key_lines /etc/ufw/ufw.conf default_forward_policy)" ] \
    || { echo "/etc/ufw/ufw.conf: no forward policy line allowed"; return 1; }
  v=$(key_lines /etc/default/ufw ipv6); n=$(grep -c . <<< "$v" || true)
  case "$n:$v" in
    "1:IPV6=yes"|'1:IPV6="yes"'|"1:IPV6='yes'") ;;
    *) echo "/etc/default/ufw: want exactly one line IPV6=yes ($n such lines)"; return 1 ;;
  esac
  [ -z "$(key_lines /etc/ufw/ufw.conf ipv6)" ] || { echo "/etc/ufw/ufw.conf: no ipv6 line allowed"; return 1; }
  # Enabled at boot: the unit, and exactly one ENABLED=yes line in ufw.conf.
  v=$(systemctl is-enabled ufw 2>/dev/null) && [ "$v" = enabled ] \
    || { echo "ufw is not enabled at boot (systemctl is-enabled ufw)"; return 1; }
  v=$(key_lines /etc/ufw/ufw.conf enabled); n=$(grep -c . <<< "$v" || true)
  [ "$n" = 1 ] && [ "$v" = ENABLED=yes ] \
    || { echo "/etc/ufw/ufw.conf: want exactly one line ENABLED=yes ($n such lines)"; return 1; }
  rules=$(grep -wE 'ALLOW|DENY|REJECT|LIMIT' <<< "$s" | tr -s ' ' | sed 's/ *$//' | sort)
  want="22/tcp ALLOW IN Anywhere"
  [ "$V6" = 1 ] && want="22/tcp (v6) ALLOW IN Anywhere (v6)
$want" && twin=" and its v6 twin"
  [ "$rules" = "$want" ] || { echo "ufw rules: want exactly 22/tcp from anywhere$twin" \
    "($(grep -c . <<< "$rules") rule lines)"; return 1; }
}
if R=$(fw_check); then
  ok "host firewall active: deny incoming, allow outgoing, only 22/tcp in ufw's list"
  [ "$V6" = 1 ] && ok "IPv6: filtered the same way" || echo "info IPv6: not in this kernel (no IPv6 traffic)"
else
  no "host firewall: $R"
fi
if profile_ok; then ok "firewall tools: iptables-nft (nf_tables backend) for IPv4 and IPv6, server namespace"
else no "firewall tools: not the supported profile (iptables-nft for IPv4 and IPv6, PID 1's network namespace)"; fi
# Legacy x_tables (second layer, also part of the snapshot): fixed messages only.
legacy_x; case $? in
  0) ok "no iptables-legacy tables (/proc/net/*_tables_names absent or empty)" ;;
  1) no "iptables-legacy tables present (/proc/net/*_tables_names): not allowed, invisible to nft" ;;
  *) no "iptables-legacy table list (/proc/net/*_tables_names) cannot be read" ;;
esac
# Stock ufw lets mDNS (5353) and SSDP (1900) multicast in; nothing may listen there.
if L=$(ss -H -lun 2>/dev/null); then
  if awk '{print $4}' <<< "$L" | grep -qE ':(5353|1900)$'; then
    no "UDP listener on 5353 (mDNS) or 1900 (SSDP): not allowed (stock ufw lets these in)"
  else
    ok "no UDP listener on 5353 or 1900"
  fi
else
  no "'ss -H -lun' failed (listeners cannot be read)"
fi
# 3. SSH (second layer). Files: any keyword whose letters (quotes removed) START with match
# or include counts as Match/Include, so a quote glued to the keyword ("Match"Address) or a
# missing blank cannot hide one. Any Match is refused; Include only as the stock line in
# /etc/ssh/sshd_config. Messages give file, line number and reason only.
# shellcheck disable=SC2016
PY_SSH='
import glob, sys
STOCK = "/etc/ssh/sshd_config.d/*.conf"
files = ["/etc/ssh/sshd_config"] + sorted(glob.glob("/etc/ssh/sshd_config.d/*.conf"))
bad = []
def split(line):
    s = line.strip(" \t")
    if not s or s[0] == "#": return None
    i, n = 0, len(s)
    while i < n and s[i] not in " \t=":
        if s[i] in "\"\x27":
            k = s.find(s[i], i + 1)
            if k < 0: raise ValueError
            i = k
        i += 1
    raw, rest = s[:i], s[i:]
    if "\\" in raw: raise ValueError
    kw = raw.replace("\"", "").replace("\x27", "").lower()
    rest = rest.lstrip(" \t")
    if rest.startswith("="): rest = rest[1:]
    args, j, m = [], 0, len(rest)
    while True:
        while j < m and rest[j] in " \t": j += 1
        if j >= m or rest[j] == "#": break
        if rest[j] == "\"":
            k = rest.find("\"", j + 1)
            if k < 0: raise ValueError
            args.append(rest[j + 1:k]); j = k + 1
        else:
            k = j
            while k < m and rest[k] not in " \t": k += 1
            args.append(rest[j:k]); j = k
    return kw, args
for f in files:
    try: lines = open(f, encoding="utf-8", errors="strict").read().split("\n")
    except (OSError, UnicodeError): bad.append("%s: not readable" % f); continue
    for no, line in enumerate(lines, 1):
        try: r = split(line.rstrip("\r"))
        except ValueError: bad.append("%s line %d: unbalanced quote or escape" % (f, no)); continue
        if r is None: continue
        kw, args = r
        if kw.startswith("match"): bad.append("%s line %d: Match (not allowed)" % (f, no))
        elif kw.startswith("include") and not (
                kw == "include" and f == "/etc/ssh/sshd_config" and args == [STOCK]):
            bad.append("%s line %d: Include other than the stock one" % (f, no))
for b in bad: print(b)
sys.exit(1 if bad else 0)
'
if SB=$(python3 -I -c "$PY_SSH" 2>/dev/null); then
  ok "ssh files: no Match, only the stock Include"
else
  no "ssh files: $(tr '\n' ';' <<< "${SB:-checker failed}" | sed 's/;$//; s/;/; /g')"
fi
# How sshd is started: no extra options and no unit drop-ins (they could change -f or -o).
OPTS=$(grep -v '^[[:space:]]*#' /etc/default/ssh 2>/dev/null | grep -v '^[[:space:]]*$' || true)
if [ -z "$OPTS" ] || [ "$OPTS" = "SSHD_OPTS=" ] || [ "$OPTS" = 'SSHD_OPTS=""' ]; then
  ok "ssh start options: none (/etc/default/ssh)"
else
  no "ssh start options: /etc/default/ssh must hold only an empty SSHD_OPTS="
fi
DI=""
for u in ssh.service ssh.socket; do
  if P=$(systemctl show -p DropInPaths --value "$u" 2>/dev/null); then [ -z "$P" ] || DI="$DI $u"
  else DI="$DI $u(unreadable)"; fi
done
[ -z "$DI" ] && ok "ssh units: no drop-ins" || no "ssh units with drop-ins:$DI"
if systemctl is-active --quiet ssh.socket || systemctl is-active --quiet ssh.service; then
  ok "ssh: active (the way in)"
else
  no "ssh: neither ssh.socket nor ssh.service is active"
fi
ssh_eff() { # NAME, then the sshd -T arguments; 'sshd -T' must exit 0
  local n=$1 T W=""; shift
  T=$(sshd -T "$@" 2>/dev/null) || { no "ssh ($n): 'sshd -T' failed (cannot read the effective settings)"; return; }
  v() { awk -v k="$1" '$1==k{print $2}' <<< "$T"; }
  [ "$(v pubkeyauthentication)" = yes ] || W="$W no-key-login"
  [ "$(v passwordauthentication)" = no ] || W="$W password-login"
  [ "$(v kbdinteractiveauthentication)" = no ] || W="$W keyboard-login"
  [ "$(v permitemptypasswords)" = no ] || W="$W empty-passwords"
  [ "$(v hostbasedauthentication)" = no ] || W="$W hostbased-login"
  [ "$(v gssapiauthentication)" = no ] || W="$W gssapi-login"
  case $(v permitrootlogin) in
    prohibit-password|without-password) ;; no) W="$W no-root-key-login" ;; *) W="$W root-password-login" ;;
  esac
  awk '$1=="allowusers"||$1=="denyusers"||$1=="allowgroups"||$1=="denygroups"{f=1} END{exit !f}' <<< "$T" \
    && W="$W user-restrictions"
  [ "$(awk '$1=="port"{print $2}' <<< "$T")" = 22 ] || W="$W port-not-only-22"
  [ -z "$W" ] && ok "ssh ($n): root by key only, port 22" || no "ssh ($n):$W"
}
ssh_eff global
ssh_eff "connection as root" -C user=root,host=verda-check.invalid,addr=203.0.113.9
# 4. AMD SEV-SNP: this server must be a confidential VM. This is the guest's OWN view, NOT a
# remote attestation. Both signs are required: the device node, and the kernel's boot line
# "SEV: Status: ... SEV-SNP". The boot line is read from the journal of this boot first
# (journalctl -k -b) and from dmesg second: dmesg alone is not enough, its ring buffer can be
# flooded (seen on the real server by ufw's [UFW BLOCK] lines within hours).
if [ -c /dev/sev-guest ]; then ok "SEV-SNP guest device /dev/sev-guest: present"
else no "SEV-SNP: /dev/sev-guest missing (not a confidential VM, or the driver is not loaded)"; fi
KL=$( { journalctl -k -b -q --no-pager 2>/dev/null; dmesg 2>/dev/null; } \
  | grep -oE 'SEV: Status:.*' || true)
if grep -qE '(^|[[:space:]])SEV-SNP([[:space:]]|$)' <<< "$KL"; then
  ok "SEV-SNP active (kernel boot line found)"
elif [ -n "$KL" ]; then
  no "SEV-SNP: the kernel boot line does not name SEV-SNP"
else
  no "SEV-SNP: kernel boot line not found in this boot's journal or dmesg (rolled out?): reboot and run again"
fi
# Information only (fixed values, no host text).
U=$(apt-config dump 2>/dev/null | sed -n 's/^APT::Periodic::Unattended-Upgrade "\(.*\)";$/\1/p' | tail -n1)
case $U in 0|1) ;; '') U="not set" ;; *) U=other ;; esac
echo "info automatic security updates: $U (not required for this report)"
if [ "$BAD" = 0 ]; then echo "RESULT $STEP: PASS"; exit 0; fi
echo "RESULT $STEP: FAIL"
exit 1
HH_GATE_END
)
GATE=$(bash -c "$GATE_SRC" v0-report </dev/null 2>&1)
GRC=$?
{ printf '%s\n' "$GATE" >> "$LOG"; } 2>/dev/null
grep -E '^(ok|FAIL|warn|info) ' <<< "$GATE"
# Accepted only if ALL hold: exit 0, exactly one RESULT line, it is the last line and
# reads exactly 'RESULT v0-report: PASS', and no line starts with FAIL (review round 3).
[ "$GRC" = 0 ] && [ "$(grep -c '^RESULT' <<< "$GATE")" = 1 ] \
  && [ "$(grep -v '^[[:space:]]*$' <<< "$GATE" | tail -n 1)" = 'RESULT v0-report: PASS' ] \
  && ! grep -q '^FAIL' <<< "$GATE" \
  || fail "Verda checks do not pass (FAIL lines above): the helper was not installed"
echo "Verda check: PASS"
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
v0-report ee41bb5b89fd5c0363253df01f19140083dc3725d28ed396b33a8885830d365d routine 5 - Verda report, read-only checks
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
