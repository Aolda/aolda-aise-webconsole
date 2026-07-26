# -*- coding: utf-8 -*-
"""
실행 엔진: 점검(audit) / 조치(remediation) / 취약점 주입(vuln_inject)
- real: Control Node에서 실제 ansible 실행. 노드 레지스트리로 동적 인벤토리 생성.
        전체 실행 시 security_report 콜백이 reports/REPORT.os-security.<ts>.md 를 생성.
- mock: 인프라 없이 시뮬레이션. mock_state로 취약↔양호 전환 재현.
- 전체/항목별 실행 지원. 전체 점검은 apply_policy=false, 전체 조치는 apply_policy=true.
- 완료 시 보고서 2종(summary_html + policy_md)을 DB에 저장.
"""
import os
import re
import json
import time
import queue
import threading
import subprocess
from . import config, database as db, reporting, nodes
from .catalog import CATALOG, CATALOG_BY_ID, CATEGORY

# ansible role(디렉터리명) → 도메인 키 (오류 발생 role·도메인 명시용)
ROLE_DOMAIN = {
    "os-security": "OS", "os_firewall": "OS", "network_hardening": "NET",
    "kvm-account-audit": "KVM", "ceph-security-baseline": "CEPH",
    "storage-security-baseline": "STG", "keystone-security": "OSP", "nova-security": "OSP",
    "neutron-security": "OSP", "cinder-security": "OSP", "glance-security": "OSP",
    "horizon-security": "OSP", "db-security": "DB", "docker-security": "DKR", "k8s-security": "K8S",
}
_TASK_RE = re.compile(r"^TASK \[([^\]:]+?)\s*:")   # 'TASK [role : task name]' → role


def _err_track(line, st):
    """스트림 라인에서 현재 role 추적 + fatal/failed 발생 role 기록. st={'role':..,'errored':{role:domain}}"""
    s = line.strip()
    m = _TASK_RE.match(s)
    if m:
        st["role"] = m.group(1).strip()
        return
    if s.startswith("fatal:") or s.startswith("failed:") or ("FAILED!" in s):
        role = st.get("role")
        if role:
            st["errored"].setdefault(role, ROLE_DOMAIN.get(role, ""))


def _errored_list(errored):
    """{role:domain_key} → [{'role','domain','domain_name'}] (도메인명 부여)."""
    from .catalog import DOMAIN_BY_KEY
    out = []
    for role, dk in errored.items():
        out.append({"role": role, "domain": dk,
                    "domain_name": DOMAIN_BY_KEY.get(dk, {}).get("name", dk or "-")})
    return out

# 표시용 기본 템플릿(실사용은 _play_cmd 로 활성 노드 기준 생성). 정적 .ini 대신 --limit <노드> 표기.
CHECK_CMD = 'ansible-playbook security-policy-2026.yml --limit <노드> -e "apply_policy=false"'
APPLY_CMD = 'ansible-playbook security-policy-2026.yml --limit <노드> -e "apply_policy=true"'


def _ansible_env(extra=None):
    e = {"ANSIBLE_ROLES_PATH": config.ROLES_PATH,
         "ANSIBLE_CALLBACK_PLUGINS": config.CALLBACK_PLUGINS}
    if extra:
        e.update(extra)
    return e


def _threaded(producer):
    q = queue.Queue()

    def worker():
        try:
            for line in producer():
                q.put(line)
        except Exception as e:
            q.put(f"[오류] 실행 스레드 예외: {e}")
        finally:
            q.put(None)
    threading.Thread(target=worker, daemon=True).start()

    def stream():
        while True:
            line = q.get()
            if line is None:
                break
            yield line
    return stream()


def _now():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%H:%M:%S")


def _is_benign_skip(line):
    """노드 미등록 그룹에서 나오는 무해한 Ansible 안내 라인 여부.
    (빈 그룹 stub 선언으로 'Could not match' 경고는 근본 차단되지만, 잔여 라인까지 콘솔에서 정리)"""
    l = line.strip()
    return ("no hosts matched" in l
            or "Could not match supplied host pattern" in l
            or "skipping: no hosts matched" in l)


def _summarize(results):
    from collections import Counter
    c = Counter(r["status"] for r in results)
    return {"total": len(results), "pass": c.get("pass", 0),
            "fail": c.get("fail", 0), "unknown": c.get("unknown", 0)}


def _save_compliance_snapshot():
    """실행 완료 시점의 '노드 전체' 준수율 스냅샷 저장(배정 도메인 항목만 집계) → 추세가 배정 상태를 반영."""
    try:
        n = nodes.get_active_node(); nid = n["id"] if n else None
        adoms = set(nodes.node_domains(n)) if n else set()
        lr = db.latest_results(nid)
        vals = [v for k, v in lr.items() if CATALOG_BY_ID.get(k, {}).get("domain") in adoms]
        p = sum(1 for v in vals if v["status"] == "pass")
        f = sum(1 for v in vals if v["status"] == "fail")
        u = sum(1 for v in vals if v["status"] == "unknown")
        denom = p + f + u
        comp = round(p / denom * 100) if denom else None
        if comp is not None:
            db.add_compliance_snapshot(nid, comp, p, f, u, len(vals))
    except Exception:
        pass


def _host_label():
    n = nodes.get_active_node()
    return n["name"] if n else config.TARGET_NODE["name"]


def _domains():
    from .catalog import DOMAINS
    return DOMAINS


def _item_tag(item_id):
    """항목 → 도메인 태그(role 선택용). 각 행별로 해당 도메인 role만 실행."""
    from .catalog import DOMAIN_BY_KEY
    dk = CATALOG_BY_ID.get(item_id, {}).get("domain")
    d = DOMAIN_BY_KEY.get(dk) if dk else None
    return d.get("tag") if d else None


def _domain_tag(domain_key):
    """도메인 키 → 태그."""
    from .catalog import DOMAIN_BY_KEY
    d = DOMAIN_BY_KEY.get(domain_key)
    return d.get("tag") if d else None


# 조치 시 "기본 비활성(게이트)"을 자동 해제하는 extra-vars (도메인 태그 기준).
# 안전을 위해 고위험 게이트(전체 DROP·패치/재부팅·TLS 전환·계정 삭제)는 제외 → 별도 승인 유지.
GATE_ACTIVATION = {
    "kvm": ["security_action_mode=enforce", "enable_kvm_ip_restrict=true", "firewall_apply_mode=enforce"],
    "ceph": ["security_action_mode=enforce", "ceph_keyring_report_only=false",
             "enable_cephx_enforcement=true", "ceph_auth_report_only=false", "ceph_disable_root_ssh=true"],
    "db": ["db_apply_password_policy=true", "db_enforce_runtime_user=true"],
    "docker": ["docker_apply_audit_config=true", "docker_apply_daemon_security=true"],
    "k8s": ["k8s_apply_control_plane=true", "k8s_apply_api_server=true",
            "k8s_apply_admission_plugins=true", "k8s_apply_etcd_permissions=true",
            "k8s_apply_kubelet=true", "k8s_apply_policies=true"],
    "storage": ["security_action_mode=enforce"],
}


def _gate_extra_vars(item_id=None, domain=None):
    """조치 대상 도메인들의 게이트 해제 extra-vars 목록(['-e','k=v', ...])."""
    if item_id:
        tags = [_item_tag(item_id)]
    elif domain:
        tags = [_domain_tag(domain)]
    else:
        tags = [d.get("tag") for d in _domains()]
    out = []
    for t in tags:
        for kv in GATE_ACTIVATION.get(t, []):
            out += ["-e", kv]
    return out


def _domain_scope(domain_key):
    """도메인 키 → 해당 도메인 항목 id 리스트."""
    return [c["id"] for c in CATALOG if c.get("domain") == domain_key]


def _scope_label(item_id, domain):
    from .catalog import DOMAIN_BY_KEY
    if item_id:
        return f"{item_id} 항목"
    if domain:
        d = DOMAIN_BY_KEY.get(domain)
        return f"{d['name']} 도메인" if d else f"{domain} 도메인"
    return "전체"


def _scope_role(item_id=None, domain=None):
    """로그/보고서 파일명용 도메인 role(또는 전체) 짧은 이름."""
    from .catalog import DOMAIN_BY_KEY
    dk = domain or (CATALOG_BY_ID.get(item_id, {}).get("domain") if item_id else None)
    if dk:
        dm = DOMAIN_BY_KEY.get(dk, {})
        return (dm.get("role") or dk).split("/")[0]
    return "security-policy-2026"


def _log_filename(run_type, node_name, role, started):
    """LOG.<유형>.<노드>.<도메인/role>.<KST 날짜_시간>.log"""
    typ = {"audit": "audit", "remediation": "remediate", "vuln_inject": "vuln"}.get(run_type, run_type)
    node = (node_name or "node").replace(" ", "_")
    return f"LOG.{typ}.{node}.{role}.{_kst_stamp(started)}.log"


def _tee_save_log(run_id, run_type, node_name, role, started, stream):
    """스트림을 그대로 흘려보내며 전체 로그를 모아 실행 종료 시 저장(kind='log').
    스트림이 끝나거나 클라이언트 연결이 끊겨 제너레이터가 닫히면 실행 락도 해제한다."""
    buf = []
    try:
        for line in stream:
            buf.append(line)
            yield line
    finally:
        try:
            fname = _log_filename(run_type, node_name, role, started)
            db.save_report(run_id, "log", fname, "\n".join(buf))
        except Exception:
            pass
        _release_run()


# ---------------- 전역 실행 락 (동시에 하나의 명령만) ----------------
import threading as _threading
_RUN_LOCK = _threading.Lock()
_CURRENT_RUN = {}
_CURRENT_PROC = {"p": None}     # 현재 실행 중인 서브프로세스(중지용)
_ABORTED = {"v": False}


def _register_proc(p):
    _CURRENT_PROC["p"] = p


def stop_run():
    """실행 콘솔 '중지' — 진행 중인 서브프로세스를 종료하고 중단 플래그를 세운다."""
    _ABORTED["v"] = True
    p = _CURRENT_PROC.get("p")
    ok = False
    if p is not None:
        try:
            if p.poll() is None:
                p.terminate()
                ok = True
        except Exception:
            pass
    return ok or bool(_CURRENT_RUN)


def _is_aborted():
    return _ABORTED["v"]


def run_status():
    """현재 실행 중인 작업 정보(없으면 {})."""
    return dict(_CURRENT_RUN)


def _acquire_run(kind, node, scope):
    if not _RUN_LOCK.acquire(blocking=False):
        return False
    _ABORTED["v"] = False
    _CURRENT_PROC["p"] = None
    _CURRENT_RUN.clear()
    _CURRENT_RUN.update({"kind": kind, "node": node, "scope": scope, "started": db.utcnow()})
    return True


def _release_run():
    _CURRENT_RUN.clear()
    try:
        _RUN_LOCK.release()
    except RuntimeError:
        pass


def _busy_stream():
    cur = run_status()
    def gen():
        yield (f"[차단] 이미 다른 작업이 실행 중입니다 — "
               f"{cur.get('kind','작업')} · 노드 {cur.get('node','?')} · 범위 {cur.get('scope','?')}. "
               f"완료 후 다시 시도하세요.")
        yield "__BUSY__"
    return gen()


# ---------------- REAL 실행 헬퍼 ----------------
def _play_cmd(apply=False, tag=None, node=None, playbook="security-policy-2026.yml"):
    """화면/로그에 표기할 실행 명령 문자열.
    정적 인벤토리(.ini)가 아니라 '현재 연결된 노드(활성 노드)에 해당 role 실행'을 의미하도록
    -i <ini> 대신 --limit <노드> 로 표기한다."""
    node = node or _host_label()
    parts = ["ansible-playbook", playbook, f"--limit {node}"]
    if tag:
        parts.append(f"--tags {tag}")
    parts.append(f'-e "apply_policy={"true" if apply else "false"}"')
    return " ".join(parts)


def _real_inventory():
    """활성 노드 기준 동적 인벤토리(0600) 생성 → (인벤토리 경로, 대상 노드명).
    활성 노드를 '배정 도메인 그룹'에만 소속시켜, 배정 도메인 role play 만 실행된다(--limit 로 단일 노드)."""
    try:
        path, tgt, _groups = nodes.generate_active_inventory()
        return path, tgt
    except Exception:
        return config.INVENTORY, "os_nodes"


def _active_domains():
    """활성 노드의 배정 도메인 리스트."""
    try:
        n = nodes.get_active_node()
        return nodes.node_domains(n) if n else []
    except Exception:
        return []


def _domain_applicable(item_id=None, domain=None):
    """항목/도메인이 활성 노드에 '배정된 도메인'인지 여부."""
    doms = _active_domains()
    if item_id:
        dk = CATALOG_BY_ID.get(item_id, {}).get("domain")
        return dk in doms
    if domain:
        return domain in doms
    return True  # 전체 실행은 배정된 도메인만 자연 실행됨


# 도메인별 '서비스 존재' 감지 명령 (rc 0=존재)
DOMAIN_PRESENCE = {
    "OS":  "true",
    "STG": "true",
    "NET": "exit 2",  # RouterOS 장비 — 리눅스 노드에선 확인 불가(존재 아님으로 처리)
    "KVM": "command -v virsh >/dev/null 2>&1 || command -v qemu-system-x86_64 >/dev/null 2>&1 || (systemctl list-unit-files 2>/dev/null | grep -q libvirtd)",
    "CEPH": "command -v ceph >/dev/null 2>&1 || [ -d /etc/ceph ]",
    "OSP": "[ -d /etc/keystone ] || [ -d /etc/nova ] || command -v openstack >/dev/null 2>&1",
    "DB":  "command -v mysql >/dev/null 2>&1 || command -v mariadb >/dev/null 2>&1 || (systemctl list-unit-files 2>/dev/null | grep -Eq 'mysql|mariadb')",
    "DKR": "command -v docker >/dev/null 2>&1",
    "K8S": "command -v kubelet >/dev/null 2>&1 || command -v kubectl >/dev/null 2>&1 || [ -d /etc/kubernetes ]",
}


def check_domain_presence(item_id=None, domain=None):
    """실행 전 대상 노드에 해당 도메인 서비스가 실제 존재하는지 감지 → {missing, present, checked, node}."""
    from .catalog import DOMAIN_BY_KEY
    adoms = _active_domains()
    if item_id:
        dks = [CATALOG_BY_ID.get(item_id, {}).get("domain")]
    elif domain:
        dks = [domain]
    else:
        dks = list(adoms)
    dks = [d for d in dks if d in adoms and d]     # 배정 도메인만
    if not dks:
        return {"missing": [], "present": [], "checked": True, "node": _host_label()}
    try:
        inv, tgt = _real_inventory()
        rcs = _real_cli_batch(inv, [(d, DOMAIN_PRESENCE.get(d, "true")) for d in dks], tgt)
    except Exception:
        return {"missing": [], "present": [], "checked": False, "node": _host_label()}
    if not rcs:
        return {"missing": [], "present": [], "checked": False, "node": tgt}
    missing, present = [], []
    for d in dks:
        name = DOMAIN_BY_KEY.get(d, {}).get("name", d)
        (present if rcs.get(d) == 0 else missing).append(name)
    return {"missing": missing, "present": present, "checked": True, "node": tgt}


def _not_applicable_stream(scope_label, dk):
    from .catalog import DOMAIN_BY_KEY
    dname = DOMAIN_BY_KEY.get(dk, {}).get("name", dk)
    def gen():
        yield f"[안내] '{dname}' 도메인은 현재 연결된 노드의 점검 대상이 아닙니다(도메인 미배정)."
        yield f"[안내] 노드 관리에서 이 노드에 '{dname}' 도메인을 배정하면 점검/조치가 활성화됩니다."
        yield "__NA__"
    return None, gen()


def _node_verified():
    n = nodes.get_active_node()
    return bool(n and n.get("health_status") == "verified")


def _unverified_stream():
    n = nodes.get_active_node() or {}
    name = n.get("name", "-")
    def gen():
        yield f"[차단] 현재 노드 '{name}' 의 연결 상태가 '연결 확인(verified)'이 아닙니다."
        yield "[안내] 점검·조치는 연결이 확인된 노드에서만 수행할 수 있습니다."
        yield "[안내] 노드 관리에서 '연결테스트'를 먼저 실행해 연결 상태를 확인하세요."
        yield "__ERROR__"
    return None, gen()


def _real_audit_results(inv, node="os_nodes"):
    cmd = ["ansible", node, "-i", inv, "-b", "-m", "script", "-a", config.AUDIT_PROBE]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    out = proc.stdout
    try:
        payload = out.split("=>", 1)[1]
        obj = json.loads(payload)
        data = json.loads(obj.get("stdout", "[]"))
    except Exception as e:
        raise RuntimeError(f"프로브 출력 파싱 실패: {e}\n원본:\n{out[:800]}")
    return [dict(item_id=d["id"], status=d["status"], actual=d.get("actual", ""),
                 detail=d.get("detail", "")) for d in data]


def _real_cli_check(inv, cmd, node="os_nodes"):
    """단일 항목의 개별 CLI를 대상(활성) 노드에서 read-only 로 실행 → (rc, 정리된 출력).
    판정 계약: 종료코드 0=양호(기준 충족), 1=취약(기준 미충족), 그 외(2/126/127/미도달)=진단불가."""
    import re as _re, base64
    if not (cmd or "").strip():
        return None, "(개별 점검 명령이 정의되지 않음)"
    # 개별 CLI 는 끝에 exit 0/1/2 가 있어 그대로 실행하면 마커 echo 전에 셸이 종료됨.
    # → 명령을 base64 로 감싸 '격리된 서브셸(sh)'에서 실행하고, 파이프라인 종료코드를 마커로 출력.
    enc = base64.b64encode((cmd or "").encode()).decode()
    full = f"echo {enc} | base64 -d | sh; echo __AISE_RC__$?"
    try:
        proc = subprocess.run(["ansible", node, "-i", inv, "-b", "-m", "shell", "-a", full],
                              capture_output=True, text=True, timeout=120)
        out = (proc.stdout or "")
        if proc.stderr:
            out += "\n" + proc.stderr
    except Exception as e:
        return None, f"(실행 오류: {e})"
    m = _re.search(r"__AISE_RC__(\d+)", out)
    rc = int(m.group(1)) if m else None
    body = out.split(">>", 1)[1] if ">>" in out else out
    body = _re.sub(r"__AISE_RC__\d+", "", body).strip()
    if rc is None and ("UNREACHABLE" in out or "command not found" in out.lower()):
        rc = None
    return rc, body


def _real_cli_batch(inv, items, node="os_nodes"):
    """여러 항목의 개별 CLI를 '한 번의' ansible 호출로 실행 → {item_id: rc}.
    각 명령을 base64 격리 서브셸에서 실행하고 'AISE::<id>::<rc>' 로 종료코드를 표기.
    도메인/전체 점검에서 비-OS 항목을 빠르게 일괄 판정하기 위함."""
    import re as _re, base64
    if not items:
        return {}
    parts = []
    for iid, cmd in items:
        enc = base64.b64encode((cmd or "true").encode()).decode()
        # 출력은 버리고 종료코드만 마커로: 각 항목은 서브셸(sh)로 격리 → exit 누수 없음
        parts.append(f'echo {enc} | base64 -d | sh >/dev/null 2>&1; echo "AISE::{iid}::$?"')
    script = "; ".join(parts)
    try:
        proc = subprocess.run(["ansible", node, "-i", inv, "-b", "-m", "shell", "-a", script],
                              capture_output=True, text=True, timeout=300)
        out = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    except Exception:
        return {}
    rcs = {}
    for m in _re.finditer(r"AISE::([A-Za-z0-9\-]+)::(\d+)", out):
        rcs[m.group(1)] = int(m.group(2))
    return rcs


def _collect_results(inv, tgt, scope, adoms):
    """대상 노드의 항목 판정 수집: OS=프로브, 비-OS=개별 CLI 일괄. (배정 도메인·범위 내)"""
    results = []
    if "OS" in adoms:
        probe = _real_audit_results(inv, tgt)
        probe = [r for r in probe if r["item_id"] in CATALOG_BY_ID]
        if scope:
            probe = [r for r in probe if r["item_id"] in scope]
        results += probe
    nonos = [c for c in CATALOG
             if c.get("domain") != "OS" and c.get("domain") in adoms
             and (scope is None or c["id"] in scope) and c.get("check_command")]
    if nonos:
        rcs = _real_cli_batch(inv, [(c["id"], c["check_command"]) for c in nonos], tgt)
        for c in nonos:
            status, why = _cli_verdict(rcs.get(c["id"]))
            results.append(dict(item_id=c["id"], status=status, actual=why, detail=""))
    return results


def _cli_verdict(rc):
    """CLI 종료코드 → (status, 판정 사유)."""
    if rc == 0:
        return "pass", "기준 충족 (exit 0)"
    if rc == 1:
        return "fail", "기준 미충족 (exit 1)"
    if rc == 2:
        return "unknown", "이 노드에서 판정 불가 — 대상 장비/수동 확인 필요 (exit 2)"
    if rc in (126, 127):
        return "unknown", "대상 도구/서비스 없음 — 진단 불가"
    if rc is None:
        return "unknown", "대상 노드 미응답/미도달 — 진단 불가"
    return "unknown", f"판정 불가 (exit {rc})"


def _stream_subprocess(cmd_list, env=None):
    e = dict(os.environ)
    if env:
        e.update(env)
    proc = subprocess.Popen(cmd_list, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, bufsize=1, env=e, cwd=str(config.ANSIBLE_DIR))
    _register_proc(proc)
    for line in iter(proc.stdout.readline, ""):
        if _is_aborted():
            try:
                proc.terminate()
            except Exception:
                pass
            break
        yield line.rstrip("\n")
    proc.stdout.close(); proc.wait()
    _register_proc(None)
    yield f"__RC__{proc.returncode}"


def _kst_stamp(utc_iso):
    """UTC ISO(YYYY-MM-DDTHH:MM:SSZ) → KST YYYYMMDD_HHMMSS"""
    from datetime import datetime, timezone, timedelta
    try:
        dt = datetime.strptime(utc_iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return (dt + timedelta(hours=9)).strftime("%Y%m%d_%H%M%S")
    except Exception:
        return utc_iso.replace("-", "").replace(":", "").replace("T", "_").replace("Z", "")


def _save_reports(run_id, cmd, mode, run_type, results, before_map, started, finished, domain=None, errored=None):
    from .catalog import DOMAIN_BY_KEY
    _an = nodes.get_active_node() or {}
    host = _host_label()
    r_user = _an.get("ssh_user") or "-"
    r_os = _an.get("os_info") or "-"
    if domain:
        d = DOMAIN_BY_KEY.get(domain, {})
        role = (d.get("role") or domain).split("/")[0]       # 도메인 role 이름
        role_label = d.get("role") or role                   # 전체 role 표기
        scope = set(_domain_scope(domain))
        domain_name = d.get("name", domain)
    else:
        role = "security-policy-2026"
        # 전체 실행: 활성 노드에 '배정된 도메인' 항목만 보고서 범위로 제한(대상 아님 도메인 제외)
        adoms = set(_active_domains())
        scope = set(cid for cid, c in CATALOG_BY_ID.items() if c.get("domain") in adoms) or None
        # 헤더에는 실제 판정된(=실행된) 도메인·role 만 나열
        from .catalog import DOMAINS
        seen = set()
        for r in results:
            dk = CATALOG_BY_ID.get(r["item_id"], {}).get("domain")
            if dk and (scope is None or r["item_id"] in scope) and dk not in seen:
                seen.add(dk)
        present = [d for d in DOMAINS if d["key"] in seen]
        if present:
            domain_name = ", ".join(d.get("name", d["key"]) for d in present)
            role_label = ", ".join((d.get("role") or d["key"]) for d in present)
        else:
            domain_name = "전체 도메인"
            role_label = "security-policy-2026 (전 도메인 다중 role)"
    stamp = _kst_stamp(started)
    fname = f"REPORT.{role}.{stamp}.md"
    sname = f"SUMMARY.{role}.{stamp}.html"
    html = reporting.build_summary_html(run_id, cmd, mode, run_type, results, before_map, scope=scope,
                                        filename=sname, started=started, host=host, domain_name=domain_name,
                                        errored=errored)
    md = reporting.build_policy_md(run_id, cmd, mode, run_type, results, before_map,
                                   host=host, user=r_user, os_info=r_os,
                                   started=started, finished=finished, filename=fname,
                                   scope=scope, role_label=role_label, domain_name=domain_name,
                                   errored=errored)
    db.save_report(run_id, "summary_html", sname, html)
    db.save_report(run_id, "policy_md", fname, md)


# ============================ 점검 (AUDIT) — real 전용 ============================
def run_audit(item_id=None, domain=None):
    if item_id is not None:
        scope = [item_id]
    elif domain is not None:
        scope = _domain_scope(domain)
    else:
        scope = None
    if (item_id or domain) and not _domain_applicable(item_id, domain):
        dk = CATALOG_BY_ID.get(item_id, {}).get("domain") if item_id else domain
        return _not_applicable_stream(_scope_label(item_id, domain), dk)
    if not _node_verified():
        return _unverified_stream()
    _scope = _scope_label(item_id, domain)
    node_name = _host_label()
    if not _acquire_run("점검(Audit)", node_name, _scope):
        return None, _busy_stream()
    if item_id:
        cmd_text = f'점검(항목): {item_id} — {CATALOG_BY_ID[item_id]["title"]}'
    elif domain:
        cmd_text = _play_cmd(False, _domain_tag(domain), node_name)
    else:
        cmd_text = _play_cmd(False, None, node_name)
    run_id = db.create_run("audit", "real", cmd_text)
    started = db.utcnow(); log_role = _scope_role(item_id, domain)

    def gen():
        yield f"[{_now()}] === AISE 보안 점검 시작 · {_scope} ==="
        yield f"[{_now()}] 대상: {_host_label()}"
        if not item_id:
            yield f"$ {cmd_text}"
        yield ""
        try:
            inv, tgt = _real_inventory()
            # 비-OS(개별 CLI) 항목: 항목별 고유 CLI 를 대상 노드에서 실행 → 종료코드로 판정
            item = CATALOG_BY_ID.get(item_id) if item_id else None
            if item and item.get("check_via") == "cli":
                cc = item.get("check_command") or ""
                yield f"[{_now()}] 대상 노드({tgt})에서 항목 고유 CLI 실행(read-only)"
                yield f"[{item_id}] $ {cc}" if cc else f"[{item_id}] (개별 점검 명령 미정의 — 진단 불가)"
                rc, body = _real_cli_check(inv, cc, tgt)
                status, why = _cli_verdict(rc)
                for bl in (body or "").splitlines():
                    if bl.strip():
                        yield f"    {bl}"
                icon = {"pass": "[양호]", "fail": "[취약]", "unknown": "[진단불가]"}[status]
                yield f"    → 판정: {icon}  ({why})"
                results = [dict(item_id=item_id, status=status, actual=why, detail=(body or "")[:1000])]
                db.save_results(run_id, results)
                _save_compliance_snapshot()
                summ = _summarize(results)
                db.finish_run(run_id, "success", summ)
                db.add_notification("audit", f"점검 완료 · {_scope}",
                                    f"{icon} {item.get('title','')}", "items",
                                    "success" if status == "pass" else ("warn" if status == "fail" else "info"))
                yield ""
                yield f"[{_now()}] === 점검 완료: {icon} · {item_id} ==="
                yield f"__DONE__{run_id}"
                return
            adoms = _active_domains()
            is_router = "RouterOS" in ((nodes.get_active_node() or {}).get("os_info") or "")
            pb_rc = 0
            _errst = {"role": None, "errored": {}}
            if not item_id:
                yield f"[{_now()}] 플레이북 dry-run(check 모드) — 변경 없이 진단 + 정책 보고서(md) 생성"
                env = _ansible_env({"ANSIBLE_CALLBACKS_ENABLED": "security_report",
                       "AISE_REPORT_DIR": str(config.ANSIBLE_DIR / "reports")})
                pb = ["ansible-playbook", "-i", inv, config.MASTER_PLAYBOOK, "--limit", tgt, "-e", "apply_policy=false"]
                if domain and _domain_tag(domain):
                    pb += ["--tags", _domain_tag(domain)]
                # 네트워크(RouterOS) role 은 리눅스 노드에서 fatal 실패하므로 비-라우터 노드에선 플레이북에서 제외
                # (NET 항목 판정은 아래 개별 CLI 로 수행). NET 도메인만 점검하는데 라우터가 아니면 플레이북 자체 생략.
                is_net_scope = bool(domain and _domain_tag(domain) == "network")
                run_pb = not (is_net_scope and not is_router)
                if (not is_router) and (not is_net_scope):
                    pb += ["--skip-tags", "network"]
                yield f"[{_now()}] 대상 노드: {tgt} (해당 노드에만 실행 · --limit {tgt})"
                if run_pb:
                    for line in _stream_subprocess(pb, env):
                        if line.startswith("__RC__"):
                            pb_rc = int(line[6:]); continue
                        _err_track(line, _errst)
                        if _is_benign_skip(line):
                            continue
                        yield line
                    if pb_rc != 0:
                        yield f"[{_now()}] [경고] 플레이북 일부 play가 비정상 종료(rc={pb_rc}) — 대상 노드에 없는 서비스의 role일 수 있습니다. 항목 판정은 프로브·개별 CLI로 계속합니다."
                    if _errst["errored"]:
                        yield ""
                        yield f"[{_now()}] ⚠ 오류 발생 role/도메인 (아래 role 실행 중 실패가 감지됨 · 도메인 격리로 이후 도메인은 계속 실행됨):"
                        for e in _errored_list(_errst["errored"]):
                            yield f"    ✕ [{e['domain']}] {e['domain_name']} — role: {e['role']}"
                else:
                    yield f"[{_now()}] [안내] 네트워크(RouterOS) role은 이 리눅스 노드에서 실행 불가 → 항목별 CLI로 판정합니다."
                yield ""; yield f"[{_now()}] 항목별 정밀 판정 수행..."
            if _is_aborted():
                db.finish_run(run_id, "stopped", {"aborted": True})
                db.add_notification("audit", f"점검 중지 · {_scope}", "사용자가 실행을 중지했습니다.", "history", "warn")
                yield f"[{_now()}] === ⏹ 사용자가 실행을 중지했습니다. ==="
                yield f"__STOPPED__{run_id}"
                return
            if ("OS" not in adoms) and not item_id:
                yield f"[{_now()}] [안내] 이 노드는 OS 도메인 미배정 → OS 프로브 생략(대상 아님)"
            yield f"[{_now()}] 항목 판정 수집 중(OS=프로브 · 비-OS=개별 CLI 일괄)..."
            results = _collect_results(inv, tgt, scope, adoms)
            # 표시
            for r in results:
                c = CATALOG_BY_ID.get(r["item_id"], {})
                cc = c.get("check_command") or "(플레이북 기반 점검)"
                yield f"[{r['item_id']}] $ {cc}"
                icon = {"pass": "[양호]", "fail": "[취약]", "unknown": "[진단불가]"}.get(r["status"], "[진단불가]")
                yield f"    → 판정: {icon}  ({r.get('actual','')})"
            db.save_results(run_id, results)
            _save_compliance_snapshot()
            summ = _summarize(results)
            errored = _errored_list(_errst["errored"])
            if pb_rc != 0:
                summ["playbook_failed"] = pb_rc     # 이력/알림에 실패 표기용
            if errored:
                summ["errored_roles"] = errored
            finished = db.utcnow()
            if not item_id:
                _save_reports(run_id, cmd_text, "real", "audit", results, None, started, finished,
                              domain=domain, errored=errored)
            run_status_val = "warning" if pb_rc != 0 else "success"
            db.finish_run(run_id, run_status_val, summ)
            if pb_rc != 0:
                db.add_notification("audit", f"점검 완료(일부 실패) · {_scope}",
                                    f"플레이북 rc={pb_rc} · 양호 {summ['pass']} · 취약 {summ['fail']} · 진단불가 {summ['unknown']} / 총 {summ['total']}",
                                    "history", "error")
            else:
                db.add_notification("audit", f"점검 완료 · {_scope}",
                                    f"양호 {summ['pass']} · 취약 {summ['fail']} · 진단불가 {summ['unknown']} / 총 {summ['total']}",
                                    "dashboard", "success" if summ['fail'] == 0 else "warn")
            yield ""
            yield f"[{_now()}] === 점검 완료: 양호 {summ['pass']} · 취약 {summ['fail']} · 진단불가 {summ['unknown']} / 총 {summ['total']}{' · ⚠ 플레이북 일부 실패' if pb_rc else ''} ==="
            if not item_id:
                yield f"[{_now()}] 요약 보고서·정책 보고서(md)가 생성되었습니다."
            yield f"__DONE__{run_id}"
        except Exception as e:
            db.finish_run(run_id, "failed", {"error": str(e)})
            db.add_notification("audit", f"점검 실패 · {_scope}", str(e)[:200], "history", "error")
            yield f"[{_now()}] [오류] 점검 실패: {e}"
            yield f"__ERROR__{run_id}"
    return run_id, _tee_save_log(run_id, "audit", node_name, log_role, started, _threaded(gen))


# ============================ 조치 (REMEDIATION) — real 전용 ============================
def run_remediation(item_id=None, domain=None):
    if (item_id or domain) and not _domain_applicable(item_id, domain):
        dk = CATALOG_BY_ID.get(item_id, {}).get("domain") if item_id else domain
        return _not_applicable_stream(_scope_label(item_id, domain), dk)
    if not _node_verified():
        return _unverified_stream()
    _scope = _scope_label(item_id, domain)
    node_name = _host_label()
    if not _acquire_run("조치(Remediation)", node_name, _scope):
        return None, _busy_stream()
    if item_id:
        cmd_text = f'조치(항목): {item_id} — {CATALOG_BY_ID[item_id]["title"]}'
    elif domain:
        cmd_text = _play_cmd(True, _domain_tag(domain), node_name)
    else:
        cmd_text = _play_cmd(True, None, node_name)
    run_id = db.create_run("remediation", "real", cmd_text)
    started = db.utcnow(); log_role = _scope_role(item_id, domain)

    def gen():
        yield f"[{_now()}] === 보안 조치(Remediation) 시작 · {_scope} ==="
        yield f"$ {cmd_text}"
        yield ""
        before_map = {k: v["status"] for k, v in db.latest_results().items()}
        try:
            inv, tgt = _real_inventory()
            env = _ansible_env({"ANSIBLE_CALLBACKS_ENABLED": "security_report",
                   "AISE_REPORT_DIR": str(config.ANSIBLE_DIR / "reports")})
            rc = 0
            pb_cmd = ["ansible-playbook", "-i", inv, config.MASTER_PLAYBOOK, "--limit", tgt, "-e", "apply_policy=true"]
            yield f"[{_now()}] 대상 노드: {tgt} (해당 노드에만 적용 · --limit {tgt})"
            tag = _item_tag(item_id) if item_id else _domain_tag(domain) if domain else None
            if tag:
                pb_cmd += ["--tags", tag]
                yield f"[{_now()}] 해당 도메인 role만 실행 → --tags {tag}"
            # 기본 비활성(게이트) 항목 자동 해제 (고위험 게이트 제외)
            gate_vars = _gate_extra_vars(item_id, domain)
            if gate_vars:
                pb_cmd += gate_vars
                yield f"[{_now()}] 게이트 자동 해제: {' '.join(gate_vars[1::2])}"
            _errst = {"role": None, "errored": {}}
            for line in _stream_subprocess(pb_cmd, env):
                if line.startswith("__RC__"):
                    rc = int(line[6:]); continue
                _err_track(line, _errst)
                yield line
            if _errst["errored"]:
                yield ""
                yield f"[{_now()}] ⚠ 오류 발생 role/도메인 (아래 role 조치 중 실패가 감지됨 · 도메인 격리로 이후 도메인은 계속 실행됨):"
                for e in _errored_list(_errst["errored"]):
                    yield f"    ✕ [{e['domain']}] {e['domain_name']} — role: {e['role']}"
            if _is_aborted():
                db.finish_run(run_id, "stopped", {"aborted": True})
                db.add_notification("remediation", f"조치 중지 · {_scope}", "사용자가 실행을 중지했습니다.", "history", "warn")
                yield f"[{_now()}] === ⏹ 사용자가 실행을 중지했습니다. (일부만 적용되었을 수 있음) ==="
                yield f"__STOPPED__{run_id}"
                return
            if rc != 0:
                # 노드에 없는 서비스의 role play 는 실패할 수 있음(그룹 무관 전 role 실행 정책).
                # 전체 조치를 중단하지 않고 경고만 남긴 뒤 적용 가능한 항목의 사후 재점검을 진행.
                yield f"[{_now()}] [경고] 일부 play가 비정상 종료(rc={rc}) — 대상 노드에 없는 서비스의 role일 수 있습니다. 적용 가능한 항목 기준으로 재점검을 계속합니다."
            yield f"[{_now()}] 조치 완료. 사후 재점검 수행(OS=프로브 · 비-OS=개별 CLI)..."
            if item_id:
                r_scope = [item_id]
            elif domain:
                r_scope = set(_domain_scope(domain))
            else:
                r_scope = None
            after_results = _collect_results(inv, tgt, r_scope, _active_domains())
            db.save_results(run_id, after_results)
            _save_compliance_snapshot()

            summ = _summarize(after_results)
            errored = _errored_list(_errst["errored"])
            if errored:
                summ["errored_roles"] = errored
            finished = db.utcnow()
            rep_domain = domain or (CATALOG_BY_ID.get(item_id, {}).get("domain") if item_id else None)
            _save_reports(run_id, cmd_text, "real", "remediation", after_results, before_map, started, finished,
                          domain=rep_domain, errored=errored)
            db.finish_run(run_id, "success", summ)
            db.add_notification("remediation", f"조치 완료 · {_scope}",
                                f"양호 {summ['pass']}/{summ['total']} · 취약 {summ['fail']}", "dashboard", "success")
            yield ""
            yield f"[{_now()}] === 조치 완료. 요약·정책 보고서 생성됨. (양호 {summ['pass']}/{summ['total']}) ==="
            yield f"__DONE__{run_id}"
        except Exception as e:
            db.finish_run(run_id, "failed", {"error": str(e)})
            db.add_notification("remediation", f"조치 실패 · {_scope}", str(e)[:200], "history", "error")
            yield f"[{_now()}] [오류] 조치 실패: {e}"
            yield f"__ERROR__{run_id}"
    return run_id, _tee_save_log(run_id, "remediation", node_name, log_role, started, _threaded(gen))
