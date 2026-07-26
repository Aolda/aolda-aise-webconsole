#!/bin/bash
# =====================================================================
# AISE OS Security - 점검 프로브 (대상 노드에서 실행)
# ---------------------------------------------------------------------
# 각 보안 항목의 CLI 점검을 수행하고 결과를 JSON 배열로 stdout에 출력한다.
# 콘솔 백엔드가 ansible 'script' 모듈로 이 스크립트를 원격 실행하고 결과를 파싱한다.
# 읽기 전용(read-only) 명령만 수행하므로 시스템을 변경하지 않는다.
# 항목 ID는 백엔드 카탈로그(catalog.py)와 1:1로 일치해야 한다.
# =====================================================================
set +e
FIRST=1
echo "["

emit() {
  # emit <id> <status> <actual> <detail>
  local id="$1" status="$2" actual="$3" detail="$4"
  actual=$(printf '%s' "$actual" | tr '\n' ' ' | sed 's/\\/\\\\/g; s/"/\\"/g')
  detail=$(printf '%s' "$detail" | tr '\n' ' ' | sed 's/\\/\\\\/g; s/"/\\"/g')
  if [ $FIRST -eq 0 ]; then printf ',\n'; fi
  FIRST=0
  printf '{"id":"%s","status":"%s","actual":"%s","detail":"%s"}' "$id" "$status" "$actual" "$detail"
}

perm() { stat -c '%a' "$1" 2>/dev/null; }
owner() { stat -c '%U' "$1" 2>/dev/null; }
grp() { stat -c '%G' "$1" 2>/dev/null; }
installed() { dpkg -l "$1" 2>/dev/null | grep -q '^ii'; }
svc_on() { systemctl is-enabled "$1" 2>/dev/null | grep -qE 'enabled' || systemctl is-active "$1" 2>/dev/null | grep -qE '^active'; }

# ---------- 1. 계정 및 인증 ----------
v=$(grep -Ei '^[[:space:]]*PermitRootLogin' /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}' | tail -1)
[ "$v" = "no" ] && emit OS-ACC-01 pass "PermitRootLogin=$v" "root 원격 로그인 차단됨" \
                 || emit OS-ACC-01 fail "PermitRootLogin=${v:-미설정}" "root 원격 로그인이 허용/미설정 상태"

v=$(grep -E '^PASS_MAX_DAYS' /etc/login.defs 2>/dev/null | awk '{print $2}' | tail -1)
if [ -n "$v" ] && [ "$v" -le 90 ] 2>/dev/null; then emit OS-ACC-02 pass "PASS_MAX_DAYS=$v" "만료기간 90일 이하"
else emit OS-ACC-02 fail "PASS_MAX_DAYS=${v:-미설정}" "패스워드 만료기간이 90일 초과/미설정"; fi

v=$(grep -E '^[[:space:]]*deny' /etc/security/faillock.conf 2>/dev/null | tr -d ' ' | cut -d= -f2 | tail -1)
if [ -n "$v" ] && [ "$v" -le 5 ] 2>/dev/null; then emit OS-ACC-03 pass "deny=$v" "계정 잠금 임계값 5회 이하"
else emit OS-ACC-03 fail "deny=${v:-미설정}" "계정 잠금 임계값 미설정/완화됨"; fi

v=$(grep -E '^[[:space:]]*unlock_time' /etc/security/faillock.conf 2>/dev/null | tr -d ' ' | cut -d= -f2 | tail -1)
if [ -n "$v" ] && [ "$v" -ge 600 ] 2>/dev/null; then emit OS-ACC-04 pass "unlock_time=$v" "잠금 유지시간 600초 이상"
else emit OS-ACC-04 fail "unlock_time=${v:-미설정}" "잠금 유지시간 미설정/짧음"; fi

v=$(grep -E '^[[:space:]]*minlen' /etc/security/pwquality.conf 2>/dev/null | tr -d ' ' | cut -d= -f2 | tail -1)
if [ -n "$v" ] && [ "$v" -ge 8 ] 2>/dev/null; then emit OS-ACC-05 pass "minlen=$v" "패스워드 최소 길이 8 이상"
else emit OS-ACC-05 fail "minlen=${v:-미설정}" "패스워드 최소 길이 미달/미설정"; fi

lc=$(grep -E '^[[:space:]]*lcredit' /etc/security/pwquality.conf 2>/dev/null | tr -d ' ' | cut -d= -f2 | tail -1)
uc=$(grep -E '^[[:space:]]*ucredit' /etc/security/pwquality.conf 2>/dev/null | tr -d ' ' | cut -d= -f2 | tail -1)
dc=$(grep -E '^[[:space:]]*dcredit' /etc/security/pwquality.conf 2>/dev/null | tr -d ' ' | cut -d= -f2 | tail -1)
oc=$(grep -E '^[[:space:]]*ocredit' /etc/security/pwquality.conf 2>/dev/null | tr -d ' ' | cut -d= -f2 | tail -1)
if [ "${lc:-0}" -le -1 ] 2>/dev/null && [ "${uc:-0}" -le -1 ] 2>/dev/null && [ "${dc:-0}" -le -1 ] 2>/dev/null && [ "${oc:-0}" -le -1 ] 2>/dev/null; then
  emit OS-ACC-06 pass "l=$lc u=$uc d=$dc o=$oc" "영문/숫자/특수문자 조합 강제"
else emit OS-ACC-06 fail "l=${lc:-0} u=${uc:-0} d=${dc:-0} o=${oc:-0}" "패스워드 조합 강제 미흡"; fi

if grep -qE '^password.*pam_pwquality.so.*enforce_for_root' /etc/pam.d/common-password 2>/dev/null; then
  emit OS-ACC-07 pass "pam_pwquality enforce_for_root" "PAM 복잡도 모듈 연동 및 root 강제"
else emit OS-ACC-07 fail "미연동" "common-password에 pam_pwquality enforce_for_root 미적용"; fi

# ---------- 2. 파일 권한 ----------
chk_file() { # id path maxperm owner_ok
  local id="$1" p="$2" maxp="$3"; local pm=$(perm "$p"); local ow=$(owner "$p")
  if [ -z "$pm" ]; then emit "$id" unknown "파일없음" "$p 미존재"; return; fi
  if [ "$pm" -le "$maxp" ] 2>/dev/null && [ "$ow" = "root" ]; then emit "$id" pass "$p $pm $ow" "권한/소유자 적정"
  else emit "$id" fail "$p $pm $ow" "권한 또는 소유자 부적정(<= $maxp, root 요구)"; fi
}
chk_file OS-FILE-01 /etc/passwd 644
pm=$(perm /etc/shadow); ow=$(owner /etc/shadow); gp=$(grp /etc/shadow)
if [ -n "$pm" ] && [ "$pm" -le 640 ] 2>/dev/null && [ "$ow" = "root" ]; then emit OS-FILE-02 pass "/etc/shadow $pm $ow:$gp" "shadow 권한 640 이하"
else emit OS-FILE-02 fail "/etc/shadow ${pm:-없음} $ow:$gp" "shadow 권한 과다(<=640 요구)"; fi
chk_file OS-FILE-03 /etc/hosts 644
chk_file OS-FILE-04 /etc/services 644
chk_file OS-FILE-05 /etc/profile 644

[ -e /etc/hosts.equiv ] && emit OS-FILE-06 fail "존재" "/etc/hosts.equiv 신뢰파일 존재(제거 필요)" \
                        || emit OS-FILE-06 pass "없음" "/etc/hosts.equiv 부재"

rh=$(find /home /root -name ".rhosts" -type f 2>/dev/null)
[ -z "$rh" ] && emit OS-FILE-07 pass "없음" ".rhosts 신뢰파일 부재" \
             || emit OS-FILE-07 fail "$rh" ".rhosts 신뢰파일 존재(제거 필요)"

ww=$(find / \( -fstype ext4 -o -fstype xfs \) \( -path /tmp -prune -o -path /var/tmp -prune -o -type f -perm -0002 -print \) 2>/dev/null | head -5)
[ -z "$ww" ] && emit OS-FILE-08 pass "0건" "World-writable 파일 없음" \
             || emit OS-FILE-08 fail "$ww" "World-writable 파일 존재"

pm=$(perm /root)
if [ "$pm" -le 700 ] 2>/dev/null; then emit OS-FILE-09 pass "/root $pm" "root 홈 700 이하"
else emit OS-FILE-09 fail "/root ${pm:-없음}" "root 홈 디렉터리 권한 과다"; fi

if grep -qE '^\s*ALL\s*:\s*ALL' /etc/hosts.deny 2>/dev/null; then emit OS-FILE-10 pass "ALL:ALL" "기본 차단(Deny All) 설정됨"
else emit OS-FILE-10 fail "미설정" "hosts.deny 기본 차단 미설정"; fi

if grep -lE 'PATH=\.:|:\.:|:\.$' /etc/profile /root/.profile /root/.bashrc 2>/dev/null | grep -q .; then
  emit OS-FILE-11 fail "'.' 포함" "PATH 변수에 현재 디렉터리(.) 포함"
else emit OS-FILE-11 pass "정상" "PATH에 '.' 미포함"; fi

# ---------- 3. 불필요 서비스 ----------
installed finger && emit OS-SVC-01 fail "설치됨" "finger 서비스 존재" || emit OS-SVC-01 pass "미설치" "finger 제거됨"
{ installed rsh-server || installed rsh-client; } && emit OS-SVC-02 fail "설치됨" "r-계열(rsh/rlogin/rexec) 존재" || emit OS-SVC-02 pass "미설치" "r-계열 서비스 제거됨"
{ installed tftpd || installed talk || installed ntalk; } && emit OS-SVC-03 fail "설치됨" "tftp/talk 존재" || emit OS-SVC-03 pass "미설치" "tftp/talk 제거됨"
installed nis && emit OS-SVC-04 fail "설치됨" "NIS 존재" || emit OS-SVC-04 pass "미설치" "NIS 제거됨"
svc_on nfs-server && emit OS-SVC-05 fail "활성" "NFS 서비스 활성" || emit OS-SVC-05 pass "비활성" "NFS 비활성/부재"
svc_on rpcbind && emit OS-SVC-06 fail "활성" "RPC(rpcbind) 활성" || emit OS-SVC-06 pass "비활성" "rpcbind 비활성/부재"
svc_on autofs && emit OS-SVC-07 fail "활성" "autofs 활성" || emit OS-SVC-07 pass "비활성" "autofs 비활성/부재"
installed sendmail && emit OS-SVC-08 fail "설치됨" "sendmail 존재" || emit OS-SVC-08 pass "미설치" "sendmail 제거됨"

# ---------- 4. 시스템/시간/로그 ----------
{ installed ntp || installed chrony; } && emit OS-SYS-01 fail "설치됨" "레거시 NTP/Chrony 존재" || emit OS-SYS-01 pass "미설치" "레거시 시간 데몬 제거됨"
tz=$(timedatectl show -p Timezone --value 2>/dev/null || cat /etc/timezone 2>/dev/null)
[ "$tz" = "Asia/Seoul" ] && emit OS-SYS-02 pass "$tz" "시간대 Asia/Seoul" || emit OS-SYS-02 fail "${tz:-미상}" "시간대가 Asia/Seoul 아님"
ntp=$(timedatectl show -p NTP --value 2>/dev/null)
if systemctl is-active systemd-timesyncd 2>/dev/null | grep -q '^active' || [ "$ntp" = "yes" ]; then
  emit OS-SYS-03 pass "timesyncd/NTP=$ntp" "시간 동기화 활성"
else emit OS-SYS-03 fail "NTP=${ntp:-no}" "systemd-timesyncd 비활성"; fi
chk_file OS-SYS-04 /etc/rsyslog.conf 644
pm=$(perm /etc/crontab)
if [ -n "$pm" ] && [ "$pm" -le 640 ] 2>/dev/null; then emit OS-SYS-05 pass "/etc/crontab $pm" "crontab 640 이하"
else emit OS-SYS-05 fail "/etc/crontab ${pm:-없음}" "crontab 권한 과다(<=640)"; fi
pm=$(perm /etc/cron.allow)
if [ -n "$pm" ]; then emit OS-SYS-06 pass "/etc/cron.allow $pm" "cron.allow 존재"
else emit OS-SYS-06 fail "없음" "cron.allow 미생성"; fi
n=$(apt-get -s dist-upgrade 2>/dev/null | grep -c '^Inst')
if [ -z "$n" ]; then emit OS-SYS-07 unknown "미상" "패치 상태 확인 불가(권한/네트워크)"
elif [ "$n" -eq 0 ] 2>/dev/null; then emit OS-SYS-07 pass "0건" "미적용 보안 패치 없음"
else emit OS-SYS-07 fail "${n}건" "미적용 업데이트 ${n}건 존재"; fi

printf '\n]\n'
