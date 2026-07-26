# -*- coding: utf-8 -*-
import sqlite3
import json
from datetime import datetime, timezone
from . import config


def utcnow():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_conn():
    conn = sqlite3.connect(config.DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);

CREATE TABLE IF NOT EXISTS clauses (
    id TEXT PRIMARY KEY, title TEXT, area TEXT, source TEXT, grade TEXT,
    tasks_file TEXT, standard_values TEXT, policy_version TEXT
);

CREATE TABLE IF NOT EXISTS items (
    id TEXT PRIMARY KEY, clause TEXT, domain TEXT, category TEXT, title TEXT, requirement TEXT,
    description TEXT, check_command TEXT, expected TEXT, severity TEXT, source TEXT,
    reference TEXT, remediation TEXT, script_path TEXT, auto_fixable INTEGER, check_via TEXT, sort_order INTEGER
);

CREATE TABLE IF NOT EXISTS nodes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_name TEXT, name TEXT, host TEXT, ssh_user TEXT, ssh_port INTEGER DEFAULT 22,
    auth_type TEXT DEFAULT 'password',   -- key | password
    secret_enc TEXT,                     -- 암호화된 패스워드(Fernet) / NULL
    key_path TEXT,                       -- SSH 개인키 경로 / NULL
    os_info TEXT, enabled INTEGER DEFAULT 1, created_at TEXT,
    domains TEXT,                        -- 배정 도메인 JSON 배열 (예: ["OS","OSP","CEPH"])
    health_status TEXT DEFAULT 'unchecked',  -- unchecked(점검안됨) | verified(연결확인) | failed(연결실패)
    last_checked TEXT                    -- 마지막 연결 테스트 시각
);

CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_type TEXT, mode TEXT, status TEXT, command_text TEXT,
    policy_version TEXT, node_id INTEGER, node_name TEXT,
    started_at TEXT, finished_at TEXT,
    log_path TEXT, summary TEXT
);

CREATE TABLE IF NOT EXISTS results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER REFERENCES runs(id), item_id TEXT, node_id INTEGER,
    status TEXT, actual TEXT, detail TEXT, checked_at TEXT
);

CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER REFERENCES runs(id), kind TEXT,  -- summary_html | policy_md
    filename TEXT, content TEXT, created_at TEXT
);

CREATE TABLE IF NOT EXISTS mock_state (node_id INTEGER, item_id TEXT, status TEXT, PRIMARY KEY(node_id, item_id));

CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id INTEGER, kind TEXT, level TEXT,
    title TEXT, message TEXT, link_view TEXT,
    read INTEGER DEFAULT 0, created_at TEXT
);

CREATE TABLE IF NOT EXISTS compliance_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    node_id INTEGER, compliance INTEGER,
    pass_n INTEGER, fail_n INTEGER, unknown_n INTEGER, total_n INTEGER,
    created_at TEXT
);
"""


def _seed_status(idx, item, nid):
    """노드별로 취약 '밀도'가 다르게 시드 → 대시보드가 노드마다 확연히 다름.
    노드 nid에 따라 취약 비율을 1/3~1/6으로 달리한다."""
    k = 3 + (nid % 4)                     # 3,4,5,6 → 취약률 1/3 ~ 1/6
    return "fail" if ((idx * 13 + nid * 29) % k == 0) else "pass"


# ---------------- settings (self-creating) ----------------
def get_setting(key, default=None):
    conn = get_conn()
    conn.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)")
    row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    conn.close()
    return row["value"] if row else default


def set_setting(key, value):
    conn = get_conn()
    conn.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)")
    conn.execute("INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)", (key, str(value)))
    conn.commit(); conn.close()


# ---------------- 노드 그룹(대역 정리문서 기준) ----------------
# 대역 정리문서에서 도출한 기본 노드 그룹. 추가/삭제가 자유롭게 settings 에 JSON 으로 저장된다.
DEFAULT_NODE_GROUPS = ["operation_servers", "backup_servers", "test_servers",
                       "network_devices"]


def get_node_groups():
    """관리 중인 노드 그룹 목록(순서 유지). 최초 호출 시 문서 기본값으로 시드."""
    raw = get_setting("node_groups_json")
    if raw:
        try:
            groups = json.loads(raw)
            if isinstance(groups, list):
                return [str(g) for g in groups if str(g).strip()]
        except Exception:
            pass
    set_setting("node_groups_json", json.dumps(DEFAULT_NODE_GROUPS))
    return list(DEFAULT_NODE_GROUPS)


def set_node_groups(groups):
    clean, seen = [], set()
    for g in (groups or []):
        g = str(g).strip()
        if g and g not in seen:
            seen.add(g); clean.append(g)
    set_setting("node_groups_json", json.dumps(clean))
    return clean


def add_node_group(name):
    name = str(name or "").strip()
    if not name:
        return get_node_groups()
    groups = get_node_groups()
    if name not in groups:
        groups.append(name)
        set_node_groups(groups)
    return get_node_groups()


def remove_node_group(name):
    """그룹 삭제. 사용 중인 노드가 있으면 (False, 사용노드수) 반환."""
    name = str(name or "").strip()
    conn = get_conn()
    used = conn.execute("SELECT COUNT(*) AS c FROM nodes WHERE group_name=?", (name,)).fetchone()["c"]
    conn.close()
    if used:
        return False, int(used)
    groups = [g for g in get_node_groups() if g != name]
    set_node_groups(groups)
    return True, 0


# ---------------- 관리자 패스워드 (정책 변경 게이트) ----------------
import os
import hashlib

# 최초 관리자 패스워드. 환경변수 AISE_ADMIN_PW 로 재정의 가능(배포 시 반드시 변경 권장).
DEFAULT_ADMIN_PW = os.environ.get("AISE_ADMIN_PW", "aolda-admin")


def _hash_pw(pw):
    return hashlib.sha256(("aise$" + pw).encode()).hexdigest()


def verify_admin(pw):
    stored = get_setting("admin_pw_hash")
    if not stored:  # 최초: 기본값
        stored = _hash_pw(DEFAULT_ADMIN_PW)
        set_setting("admin_pw_hash", stored)
    return _hash_pw(pw) == stored


def change_admin(current, new):
    if not verify_admin(current):
        return False
    if not new or len(new) < 4:
        return False
    set_setting("admin_pw_hash", _hash_pw(new))
    return True


# ---------------- init & seed ----------------
def sync_catalog():
    """활성 팩의 조항·항목을 clauses/items 테이블에 동기화. 활성 팩에 없는 항목은 정리(팩 격리)."""
    from .catalog import CATALOG, CLAUSES
    from . import policy
    ver = policy.get_active_version()
    conn = get_conn(); cur = conn.cursor()
    # 활성 팩에 없는 항목/조항 제거 → 이전 팩 항목이 섞여 보이지 않게
    active_ids = [c["id"] for c in CATALOG]
    if active_ids:
        ph = ",".join("?" * len(active_ids))
        cur.execute(f"DELETE FROM items WHERE id NOT IN ({ph})", active_ids)
    active_clauses = [c["id"] for c in CLAUSES]
    if active_clauses:
        ph = ",".join("?" * len(active_clauses))
        cur.execute(f"DELETE FROM clauses WHERE id NOT IN ({ph})", active_clauses)
    for c in CLAUSES:
        cur.execute("""INSERT OR REPLACE INTO clauses(id,title,area,source,grade,tasks_file,standard_values,policy_version)
                       VALUES(?,?,?,?,?,?,?,?)""",
                    (c["id"], c.get("title"), c.get("area"), c.get("source"), c.get("grade"),
                     c.get("tasks_file"), json.dumps(c.get("standard_values", {}), ensure_ascii=False), ver))
    for i, it in enumerate(CATALOG):
        cur.execute("""INSERT OR REPLACE INTO items
            (id,clause,domain,category,title,requirement,description,check_command,expected,severity,
             source,reference,remediation,script_path,auto_fixable,check_via,sort_order)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (it["id"], it["clause"], it.get("domain", "OS"), it["category"], it["title"], it["requirement"],
             it["description"], it["check_command"], it["expected"], it["severity"],
             it["source"], it["reference"], it["remediation"], it["script_path"],
             1 if it["auto_fixable"] else 0, it.get("check_via", "probe"), i))
    conn.commit(); conn.close()


def _ensure_columns(cur):
    """기존 DB 호환: results.node_id 컬럼 추가, mock_state 노드별 스키마로 재생성."""
    cols = [r["name"] for r in cur.execute("PRAGMA table_info(results)").fetchall()]
    if "node_id" not in cols:
        cur.execute("ALTER TABLE results ADD COLUMN node_id INTEGER")
    mcols = [r["name"] for r in cur.execute("PRAGMA table_info(mock_state)").fetchall()]
    if "node_id" not in mcols:
        cur.execute("DROP TABLE IF EXISTS mock_state")
        cur.execute("CREATE TABLE mock_state (node_id INTEGER, item_id TEXT, status TEXT, PRIMARY KEY(node_id, item_id))")
    rcols = [r["name"] for r in cur.execute("PRAGMA table_info(runs)").fetchall()]
    for col in ("node_id", "node_name"):
        if col not in rcols:
            cur.execute(f"ALTER TABLE runs ADD COLUMN {col} {'INTEGER' if col=='node_id' else 'TEXT'}")
    ncols = [r["name"] for r in cur.execute("PRAGMA table_info(nodes)").fetchall()]
    if "domains" not in ncols:
        cur.execute("ALTER TABLE nodes ADD COLUMN domains TEXT")
    # 연결 검증 상태: 신규/기존 노드 모두 '점검 안 됨(unchecked)'으로 초기화(패스워드 미입력 상황).
    if "health_status" not in ncols:
        cur.execute("ALTER TABLE nodes ADD COLUMN health_status TEXT DEFAULT 'unchecked'")
        cur.execute("UPDATE nodes SET health_status='unchecked'")
    if "last_checked" not in ncols:
        cur.execute("ALTER TABLE nodes ADD COLUMN last_checked TEXT")


# ---------------- 문서 기반 노드 시드 (대역 정리문서) ----------------
ALL_DOMAINS = ["OS", "NET", "KVM", "CEPH", "STG", "OSP", "DB", "DKR", "K8S"]
_CONVERGED = ["OS", "OSP", "CEPH", "KVM", "DB", "DKR", "K8S"]   # 운영/테스트 서버 융합형
NODE_SEED_VERSION = "doc-2026-v2"
# (name, host=제어대역 IP, group_name(표시용), os_info, domains)
DOC_NODES = [
    ("router-01",     "192.168.1.1",    "network_devices",   "MikroTik RouterOS",           ["NET"]),
    ("switch-01",     "192.168.1.2",    "network_devices",   "MikroTik RouterOS",           ["NET"]),
    ("switch-02",     "192.168.1.3",    "network_devices",   "MikroTik RouterOS",           ["NET"]),
    ("ops-server-1",  "192.168.1.11",   "operation_servers", "Ubuntu (OpenStack/Ceph)",     _CONVERGED),
    ("ops-server-2",  "192.168.1.12",   "operation_servers", "Ubuntu (OpenStack/Ceph)",     _CONVERGED),
    ("ops-server-3",  "192.168.1.13",   "operation_servers", "Ubuntu (OpenStack/Ceph)",     _CONVERGED),
    ("backup-server", "192.168.1.14",   "backup_servers",    "Ubuntu (Backup/Storage)",     ["OS", "STG", "CEPH"]),
    ("test-server-1", "192.168.119.254", "test_servers",     "Ubuntu (Test OpenStack/Ceph)", _CONVERGED),
    ("test-server-2", "192.168.119.250", "test_servers",     "Ubuntu (Test OpenStack/Ceph)", _CONVERGED),
    ("gpu-server",    "192.168.119.251", "test_servers",     "Ubuntu (GPU)",                ["OS", "DKR", "K8S"]),
]


def _reseed_nodes_doc(force=False):
    """대역 정리문서 기반 노드 재시드(1회, node_seed_v 플래그).
    기존 노드를 모두 비우고 문서 노드로 교체. 계정 admin·패스워드 빈값(콘솔에서 입력).
    ※ 테스트용 Managed_Node 는 시드하지 않는다(운영 배포용 초기 상태)."""
    if not force and get_setting("node_seed_v") == NODE_SEED_VERSION:
        return
    conn = get_conn(); cur = conn.cursor()
    cur.execute("DELETE FROM nodes")
    for name, host, grp, osi, doms in DOC_NODES:
        cur.execute("""INSERT INTO nodes(group_name,name,host,ssh_user,ssh_port,auth_type,secret_enc,os_info,enabled,created_at,domains)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                    (grp, name, host, "admin", 22, "password", None, osi, 1, utcnow(), json.dumps(doms)))
    conn.commit()
    # 기본 활성 노드: 운영 서버(융합형, OS 포함) 우선 → 없으면 첫 노드
    first = (cur.execute("SELECT id FROM nodes WHERE group_name='operation_servers' ORDER BY id LIMIT 1").fetchone()
             or cur.execute("SELECT id FROM nodes ORDER BY id LIMIT 1").fetchone())
    conn.close()
    set_setting("node_seed_v", NODE_SEED_VERSION)
    if first:
        set_setting("active_node_id", first["id"])
    try:
        from . import nodes as _n
        _n.rebuild_infra_inventory()
    except Exception:
        pass


def init_db(reset=False):
    conn = get_conn(); cur = conn.cursor()
    cur.executescript(SCHEMA)
    _ensure_columns(cur)
    if reset:
        cur.execute("DELETE FROM results"); cur.execute("DELETE FROM reports")
        cur.execute("DELETE FROM runs"); cur.execute("DELETE FROM mock_state")
        cur.execute("DELETE FROM notifications")
    conn.commit(); conn.close()
    sync_catalog()
    # 문서 기반 노드 재시드(플래그로 1회). 문서 노드만 시드(테스트 Managed_Node 제외).
    _reseed_nodes_doc()
    # 실제(real) 전용 콘솔이므로 데모용 mock_state 는 시드하지 않는다(초기 상태 = 미점검).


def _seed_nodes_from_inventory():
    """backend/ansible_assets/inventory/hosts.ini 를 파싱해 노드 레지스트리에 시드."""
    import os
    path = config.INVENTORY
    if not os.path.exists(path):
        return
    OS_MAP = {"kvm": "KVM", "ceph": "Ceph", "storage": "Storage", "osp": "OpenStack",
              "db": "MariaDB/MySQL", "docker": "Docker", "k8s": "Kubernetes", "rtr": "MikroTik RouterOS"}
    group = None
    conn = get_conn()
    for line in open(path, encoding="utf-8"):
        s = line.strip()
        if not s or s.startswith("#") or s.startswith(";"):
            continue
        if s.startswith("["):
            g = s.strip("[]")
            if ":" in g:  # [k8s_nodes:children], [all:vars] 등 스킵
                group = None
            else:
                group = g
            continue
        if group is None:
            continue
        parts = s.split()
        name = parts[0]
        kv = {}
        for p in parts[1:]:
            if "=" in p:
                k, v = p.split("=", 1); kv[k] = v
        host = kv.get("ansible_host", "")
        user = kv.get("ansible_user", "")
        port = int(kv.get("ansible_port", 22))
        pw = kv.get("ansible_password")
        auth = "password" if pw else "key"
        os_info = next((v for k, v in OS_MAP.items() if name.startswith(k)), "Ubuntu")
        if name == "Managed_Node":
            os_info = "Azure VM Ubuntu"
        secret = None
        if pw:
            from . import nodes as _n
            secret = _n.encrypt(pw)
        conn.execute("""INSERT INTO nodes(group_name,name,host,ssh_user,ssh_port,auth_type,secret_enc,os_info,enabled,created_at)
                        VALUES(?,?,?,?,?,?,?,?,?,?)""",
                     (group, name, host, user, port, auth, secret, os_info, 1, utcnow()))
    conn.commit(); conn.close()


# ---------------- mock_state (노드별) ----------------
def _active_node_id():
    from . import nodes
    n = nodes.get_active_node()
    return n["id"] if n else 0


def set_mock_state(mapping, node_id=None):
    nid = node_id if node_id is not None else _active_node_id()
    conn = get_conn()
    for k, v in mapping.items():
        conn.execute("INSERT OR REPLACE INTO mock_state(node_id,item_id,status) VALUES(?,?,?)", (nid, k, v))
    conn.commit(); conn.close()


def get_mock_state(node_id=None):
    nid = node_id if node_id is not None else _active_node_id()
    conn = get_conn()
    rows = conn.execute("SELECT item_id,status FROM mock_state WHERE node_id=?", (nid,)).fetchall()
    conn.close()
    # 해당 노드 시드가 없으면 즉석 생성(신규 노드 대비)
    if not rows:
        from .catalog import CATALOG
        seed = {c["id"]: _seed_status(idx, c, nid or 0) for idx, c in enumerate(CATALOG)}
        set_mock_state(seed, node_id=nid)
        return seed
    return {r["item_id"]: r["status"] for r in rows}


# ---------------- runs / results / reports ----------------
def create_run(run_type, mode, command_text, log_path=""):
    from . import policy, nodes
    n = nodes.get_active_node()
    conn = get_conn()
    cur = conn.execute(
        "INSERT INTO runs(run_type,mode,status,command_text,policy_version,node_id,node_name,started_at,log_path) VALUES(?,?,?,?,?,?,?,?,?)",
        (run_type, mode, "running", command_text, policy.get_active_version(),
         (n["id"] if n else None), (n["name"] if n else None), utcnow(), log_path))
    conn.commit(); rid = cur.lastrowid; conn.close()
    return rid


def finish_run(run_id, status, summary=None):
    conn = get_conn()
    conn.execute("UPDATE runs SET status=?, finished_at=?, summary=? WHERE id=?",
                 (status, utcnow(), json.dumps(summary or {}, ensure_ascii=False), run_id))
    conn.commit(); conn.close()


def save_results(run_id, results, node_id=None):
    nid = node_id if node_id is not None else _active_node_id()
    conn = get_conn(); ts = utcnow()
    for r in results:
        conn.execute("INSERT INTO results(run_id,item_id,node_id,status,actual,detail,checked_at) VALUES(?,?,?,?,?,?,?)",
                     (run_id, r["item_id"], r.get("node_id", nid), r["status"], r.get("actual", ""), r.get("detail", ""), ts))
    conn.commit(); conn.close()


def save_report(run_id, kind, filename, content):
    conn = get_conn()
    conn.execute("INSERT INTO reports(run_id,kind,filename,content,created_at) VALUES(?,?,?,?,?)",
                 (run_id, kind, filename, content, utcnow()))
    conn.commit(); conn.close()


def get_reports(run_id):
    conn = get_conn()
    rows = conn.execute("SELECT id,kind,filename FROM reports WHERE run_id=? ORDER BY id", (run_id,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_report(report_id):
    conn = get_conn()
    r = conn.execute("SELECT * FROM reports WHERE id=?", (report_id,)).fetchone()
    conn.close()
    return dict(r) if r else None


# ---------------- 알림(notifications) — 노드별 ----------------
def add_notification(kind, title, message, link_view="dashboard", level="info", node_id=None):
    nid = node_id if node_id is not None else _active_node_id()
    conn = get_conn()
    conn.execute("""INSERT INTO notifications(node_id,kind,level,title,message,link_view,read,created_at)
                    VALUES(?,?,?,?,?,?,0,?)""",
                 (nid, kind, level, title, message, link_view, utcnow()))
    conn.commit(); conn.close()


def list_notifications(node_id=None, limit=80):
    """전체 노드의 알림을 통합해 반환(각 알림에 발생 노드명 join).
    node_id 를 명시하면 해당 노드만 필터(하위호환)."""
    conn = get_conn()
    if node_id is not None:
        rows = conn.execute("""SELECT n.*, nd.name AS node_name
                               FROM notifications n LEFT JOIN nodes nd ON nd.id = n.node_id
                               WHERE n.node_id=? ORDER BY n.id DESC LIMIT ?""",
                            (node_id, limit)).fetchall()
        unread = conn.execute("SELECT COUNT(*) c FROM notifications WHERE node_id=? AND read=0",
                              (node_id,)).fetchone()["c"]
    else:
        rows = conn.execute("""SELECT n.*, nd.name AS node_name
                               FROM notifications n LEFT JOIN nodes nd ON nd.id = n.node_id
                               ORDER BY n.id DESC LIMIT ?""", (limit,)).fetchall()
        unread = conn.execute("SELECT COUNT(*) c FROM notifications WHERE read=0").fetchone()["c"]
    conn.close()
    return [dict(r) for r in rows], unread


def delete_notification(notif_id):
    conn = get_conn()
    conn.execute("DELETE FROM notifications WHERE id=?", (int(notif_id),))
    conn.commit(); conn.close()


def clear_notifications(node_id=None):
    """통합 알림: node_id 미지정 시 전체 삭제, 지정 시 해당 노드만."""
    conn = get_conn()
    if node_id is None:
        conn.execute("DELETE FROM notifications")
    else:
        conn.execute("DELETE FROM notifications WHERE node_id=?", (node_id,))
    conn.commit(); conn.close()


def mark_notification_read(notif_id):
    """단일 알림 읽음 처리(항목 클릭 시)."""
    conn = get_conn()
    conn.execute("UPDATE notifications SET read=1 WHERE id=?", (int(notif_id),))
    conn.commit(); conn.close()


def mark_notifications_read(node_id=None):
    """통합 알림: node_id 미지정 시 전체 읽음, 지정 시 해당 노드만."""
    conn = get_conn()
    if node_id is None:
        conn.execute("UPDATE notifications SET read=1")
    else:
        conn.execute("UPDATE notifications SET read=1 WHERE node_id=?", (node_id,))
    conn.commit(); conn.close()


def add_compliance_snapshot(node_id, compliance, p, f, u, total):
    """점검/조치 완료 시 노드 전체 준수율 스냅샷 저장(추세용)."""
    conn = get_conn()
    conn.execute("""INSERT INTO compliance_history(node_id,compliance,pass_n,fail_n,unknown_n,total_n,created_at)
                    VALUES(?,?,?,?,?,?,?)""",
                 (node_id, compliance, p, f, u, total, utcnow()))
    conn.commit(); conn.close()


def list_compliance_history(node_id, limit=40):
    conn = get_conn()
    rows = conn.execute("""SELECT * FROM compliance_history WHERE node_id=?
                           ORDER BY id ASC LIMIT ?""", (node_id, limit)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def latest_results(node_id=None):
    """활성(또는 지정) 노드의 항목별 최신 결과. 노드마다 상태가 다르다."""
    nid = node_id if node_id is not None else _active_node_id()
    conn = get_conn()
    rows = conn.execute("""
        SELECT r.* FROM results r
        JOIN (SELECT item_id, MAX(id) mid FROM results WHERE node_id=? GROUP BY item_id) t ON r.id = t.mid
    """, (nid,)).fetchall()
    conn.close()
    return {r["item_id"]: dict(r) for r in rows}
