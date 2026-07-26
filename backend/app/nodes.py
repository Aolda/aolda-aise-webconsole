# -*- coding: utf-8 -*-
"""
노드 레지스트리 + 자격증명 보관 + 동적 인벤토리 생성
- SSH 키 방식(권장): 개인키 경로만 저장(비밀 미저장).
- 패스워드 방식: Fernet로 암호화해 DB에 저장(at-rest 암호화). 실행 시에만 복호화.
  * 실서버에서는 Ansible Vault로 교체 가능(동일 인터페이스).
- 동적 인벤토리: 활성 노드로 inventory.generated.ini 를 생성(0600)해 ansible 실행에 사용.
"""
import os
import stat
import json
from . import config, database as db

try:
    from cryptography.fernet import Fernet
    _HAVE_CRYPTO = True
except Exception:
    _HAVE_CRYPTO = False


def _fernet():
    if not _HAVE_CRYPTO:
        return None
    f = config.SECRET_KEY_FILE
    if not f.exists():
        key = Fernet.generate_key()
        f.write_bytes(key)
        os.chmod(f, 0o600)
    return Fernet(f.read_bytes())


def encrypt(secret: str) -> str:
    fn = _fernet()
    if fn is None or secret is None:
        return ""
    return fn.encrypt(secret.encode()).decode()


def decrypt(token: str) -> str:
    fn = _fernet()
    if fn is None or not token:
        return ""
    try:
        return fn.decrypt(token.encode()).decode()
    except Exception:
        return ""


ALL_DOMAINS = ["OS", "NET", "KVM", "CEPH", "STG", "OSP", "DB", "DKR", "K8S"]


def _domain_group_map():
    """도메인 키 → ansible 노드 그룹 (catalog 기준)."""
    from .catalog import DOMAIN_BY_KEY
    return {k: v.get("node_group") for k, v in DOMAIN_BY_KEY.items() if v.get("node_group")}


def node_domains(node):
    """노드의 배정 도메인 리스트. 비어 있으면 group_name/OS 로 추론(안전 기본값)."""
    raw = node.get("domains")
    if raw:
        try:
            doms = json.loads(raw) if isinstance(raw, str) else list(raw)
            if doms:
                return [d for d in doms if d in ALL_DOMAINS]
        except Exception:
            pass
    # 추론: group_name 이 도메인 그룹이면 그 도메인 + (네트워크 장비가 아니면) OS
    g = node.get("group_name")
    inv = {v: k for k, v in _domain_group_map().items()}
    dk = inv.get(g)
    out = []
    if dk == "NET":
        return ["NET"]
    if dk:
        out.append(dk)
    if "OS" not in out:
        out.insert(0, "OS")
    return out or ["OS"]


def _mask(node):
    """자격증명은 응답에서 마스킹 (평문/암호문 절대 노출 안 함). domains 를 리스트로 정규화."""
    d = dict(node)
    d.pop("secret_enc", None)
    d["has_secret"] = bool(node.get("secret_enc"))
    d["domains"] = node_domains(node)
    return d


def list_nodes(mask=True):
    conn = db.get_conn()
    rows = conn.execute("SELECT * FROM nodes ORDER BY group_name, id").fetchall()
    conn.close()
    return [_mask(dict(r)) if mask else dict(r) for r in rows]


def get_node(node_id, mask=True):
    conn = db.get_conn()
    r = conn.execute("SELECT * FROM nodes WHERE id=?", (node_id,)).fetchone()
    conn.close()
    if not r:
        return None
    return _mask(dict(r)) if mask else dict(r)


def _clean_domains(doms):
    if not doms:
        return []
    if isinstance(doms, str):
        try:
            doms = json.loads(doms)
        except Exception:
            doms = [d.strip() for d in doms.split(",")]
    return [d for d in doms if d in ALL_DOMAINS]


def add_node(data):
    auth = data.get("auth_type", "password")
    secret_enc = encrypt(data.get("password", "")) if auth == "password" and data.get("password") else None
    doms = _clean_domains(data.get("domains")) or ["OS"]
    conn = db.get_conn()
    cur = conn.execute("""INSERT INTO nodes(group_name,name,host,ssh_user,ssh_port,auth_type,secret_enc,key_path,os_info,enabled,created_at,domains)
                          VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
        (data.get("group_name", "os_nodes"), data.get("name"), data.get("host"),
         data.get("ssh_user"), int(data.get("ssh_port", 22)), auth, secret_enc,
         data.get("key_path"), data.get("os_info", ""), 1 if data.get("enabled", True) else 0,
         db.utcnow(), json.dumps(doms)))
    conn.commit(); nid = cur.lastrowid; conn.close()
    rebuild_infra_inventory()
    return nid


def update_node(node_id, data):
    cur = get_node(node_id, mask=False)
    if not cur:
        return False
    auth = data.get("auth_type", cur["auth_type"])
    secret_enc = cur["secret_enc"]
    if data.get("password"):
        secret_enc = encrypt(data["password"])
    doms = _clean_domains(data.get("domains")) if "domains" in data else node_domains(cur)
    conn = db.get_conn()
    # 값 수정 시에는 연결 상태를 무조건 '점검 안 됨(unchecked)'으로 리셋 → 재연결 테스트 필요
    conn.execute("""UPDATE nodes SET group_name=?,name=?,host=?,ssh_user=?,ssh_port=?,auth_type=?,
                    secret_enc=?,key_path=?,os_info=?,enabled=?,domains=?,
                    health_status='unchecked', last_checked=NULL WHERE id=?""",
        (data.get("group_name", cur["group_name"]), data.get("name", cur["name"]),
         data.get("host", cur["host"]), data.get("ssh_user", cur["ssh_user"]),
         int(data.get("ssh_port", cur["ssh_port"])), auth, secret_enc,
         data.get("key_path", cur["key_path"]), data.get("os_info", cur["os_info"]),
         1 if data.get("enabled", cur["enabled"]) else 0, json.dumps(doms or ["OS"]), node_id))
    conn.commit(); conn.close()
    rebuild_infra_inventory()
    return True


def delete_node(node_id):
    conn = db.get_conn()
    conn.execute("DELETE FROM nodes WHERE id=?", (node_id,))
    conn.commit(); conn.close()
    rebuild_infra_inventory()


def set_health(node_id, status):
    """연결 테스트 결과로 노드 상태 갱신. status: verified | failed | unchecked."""
    if status not in ("verified", "failed", "unchecked"):
        status = "unchecked"
    conn = db.get_conn()
    conn.execute("UPDATE nodes SET health_status=?, last_checked=? WHERE id=?",
                 (status, db.utcnow(), node_id))
    conn.commit(); conn.close()
    return status


# master 플레이북(security-policy-2026.yml)이 참조하는 전체 인벤토리 그룹.
# 노드가 등록되지 않은 그룹도 '빈 그룹'으로 선언해 두면 Ansible 이 그룹을 인식하므로
# "[WARNING]: Could not match supplied host pattern, ignoring: <group>" 경고가 사라진다.
# (해당 play 는 대상 호스트가 없어 자연스럽게 건너뜀 → 점검 결과에는 영향 없음)
PLAYBOOK_GROUPS = ["os_nodes", "network_devices", "compute_nodes", "ceph_nodes",
                   "storage_nodes", "openstack_nodes", "db_nodes", "docker_nodes", "k8s_nodes"]


def generate_inventory(group="os_nodes"):
    """활성 노드로 동적 인벤토리(0600) 생성. real 실행에서 사용.
    master 플레이북이 참조하는 나머지 그룹은 빈 그룹으로 선언 → host-pattern 경고 방지."""
    nodes = [n for n in list_nodes(mask=False) if n["enabled"] and n["group_name"] == group]
    lines = [f"[{group}]"]
    for n in nodes:
        parts = [n["name"], f"ansible_host={n['host']}", f"ansible_user={n['ssh_user']}",
                 f"ansible_port={n['ssh_port']}"]
        if n["auth_type"] == "password":
            pw = decrypt(n["secret_enc"])
            if pw:
                parts.append(f"ansible_password={pw}")
                parts.append(f"ansible_become_password={pw}")
        elif n["auth_type"] == "key" and n["key_path"]:
            parts.append(f"ansible_ssh_private_key_file={n['key_path']}")
        lines.append(" ".join(parts))
    lines += ["", f"[{group}:vars]",
              "ansible_python_interpreter=/usr/bin/python3",
              "ansible_ssh_common_args=-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"]
    # 나머지 그룹을 빈 그룹으로 선언(노드 미등록 도메인 play 의 경고 제거)
    for g in PLAYBOOK_GROUPS:
        if g != group:
            lines += ["", f"[{g}]"]
    path = config.GENERATED_INVENTORY
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)  # 0600
    return path, len(nodes)


def _node_line(n):
    """인벤토리 host 라인 생성(자격증명 포함)."""
    parts = [n["name"], f"ansible_host={n['host']}", f"ansible_user={n['ssh_user']}",
             f"ansible_port={n['ssh_port']}"]
    if n["auth_type"] == "password":
        pw = decrypt(n["secret_enc"])
        if pw:
            parts.append(f"ansible_password={pw}")
            parts.append(f"ansible_become_password={pw}")
    elif n["auth_type"] == "key" and n["key_path"]:
        parts.append(f"ansible_ssh_private_key_file={n['key_path']}")
    return " ".join(parts)


def generate_active_inventory():
    """활성(현재 연결) 노드를 '배정된 도메인' 그룹에만 소속시켜 실행용 동적 인벤토리(0600) 생성.
    → 배정 도메인 role play 만 실행되고, 미배정 도메인 play 는 대상 없음으로 자연 skip(=대상 아님).
    실제 대상은 --limit <노드> 로 그 노드 하나만. 반환: (인벤토리 경로, 노드명, 배정도메인그룹리스트)."""
    n = get_active_node()
    if not n:
        return config.INVENTORY, "os_nodes", []
    full = get_node(n["id"], mask=False)
    line = _node_line(full)
    gmap = _domain_group_map()
    assigned_groups = [gmap[d] for d in node_domains(full) if d in gmap]
    lines = []
    for g in PLAYBOOK_GROUPS:
        lines.append(f"[{g}]")
        if g in assigned_groups:
            lines.append(line)     # 배정 도메인 그룹에만 노드 포함
        lines.append("")
    lines += ["[all:vars]",
              "ansible_python_interpreter=/usr/bin/python3",
              "ansible_ssh_common_args=-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"]
    path = config.GENERATED_INVENTORY
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)  # 0600
    return path, n["name"], assigned_groups


def rebuild_infra_inventory():
    """통합 인프라 인벤토리(aolda-infra-2026.ini) 재작성.
    모든 노드를 '배정 도메인 그룹'에 배치. 시크릿은 제외(참조/열람용). 노드 변경 시마다 호출."""
    try:
        gmap = _domain_group_map()
        allnodes = [n for n in list_nodes(mask=False)]
        # 그룹별 멤버 수집
        members = {g: [] for g in PLAYBOOK_GROUPS}
        host_vars = {}   # name → "ansible_host=.. ansible_user=.."
        for n in allnodes:
            if not n.get("enabled"):
                continue
            hv = f"ansible_host={n['host']} ansible_user={n['ssh_user'] or 'admin'} ansible_port={n['ssh_port']}"
            if n.get("os_info") and "RouterOS" in (n["os_info"] or ""):
                hv += " ansible_network_os=routeros"
            host_vars[n["name"]] = hv
            for d in node_domains(n):
                g = gmap.get(d)
                if g and n["name"] not in members[g]:
                    members[g].append(n["name"])
        lines = ["# =====================================================================",
                 "# aolda-infra-2026.ini · Aolda 통합 인프라 인벤토리 (콘솔 자동 생성/갱신)",
                 "#   - 각 노드는 '배정된 도메인' 그룹에만 소속. 시크릿 미저장(실행 시 임시 인벤토리에서만 복호화).",
                 "#   - 접속(SSH)은 운영망 제어대역 IP 기준.",
                 "# =====================================================================", ""]
        DOMLABEL = {"os_nodes": "OS", "network_devices": "NET", "compute_nodes": "KVM",
                    "ceph_nodes": "CEPH", "storage_nodes": "STG", "openstack_nodes": "OSP",
                    "db_nodes": "DB", "docker_nodes": "DKR", "k8s_nodes": "K8S"}
        first = True
        for g in PLAYBOOK_GROUPS:
            lines.append(f"[{g}]    # {DOMLABEL.get(g, '')} 도메인")
            for name in members[g]:
                # 첫 등장 그룹에만 host_vars, 이후 그룹엔 이름만(ansible 병합)
                lines.append(f"{name} {host_vars[name]}")
            lines.append("")
        lines += ["[all:vars]",
                  "ansible_python_interpreter=/usr/bin/python3",
                  "ansible_ssh_common_args=-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null", ""]
        with open(config.INFRA_INVENTORY, "w") as f:
            f.write("\n".join(lines))
    except Exception:
        pass


def read_infra_inventory():
    try:
        with open(config.INFRA_INVENTORY) as f:
            return f.read()
    except Exception:
        rebuild_infra_inventory()
        try:
            with open(config.INFRA_INVENTORY) as f:
                return f.read()
        except Exception:
            return "# (인벤토리 없음)"


def enabled_targets(group="os_nodes"):
    return [n for n in list_nodes() if n["enabled"] and n["group_name"] == group]


# ---------------- 활성 노드 (상단 스위처) ----------------
def get_active_node():
    nid = db.get_setting("active_node_id")
    n = get_node(int(nid)) if nid else None
    if not n:
        allnodes = list_nodes()
        # 운영 서버(융합형) 우선, 없으면 첫 노드
        n = (next((x for x in allnodes if x.get("group_name") == "operation_servers"), None)
             or (allnodes[0] if allnodes else None))
        if n:
            db.set_setting("active_node_id", n["id"])
    return n


def set_active_node(node_id):
    n = get_node(int(node_id))
    if not n:
        return False
    db.set_setting("active_node_id", int(node_id))
    return True
