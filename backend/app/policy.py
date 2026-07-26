# -*- coding: utf-8 -*-
"""
정책 팩(Policy Pack) 관리 — 정의서/마스터 플레이북을 '데이터'로 분리해 버전별로 관리한다.
- 팩 = policy_packs/<version>.yaml  (조항 A.1.x + 2026 기준값 + 점검 항목)
- 활성 버전은 DB settings('active_policy_version')에 저장.
- ingest(): 새 정의서(md) + 마스터 플레이북(yml)에서 후보 팩을 생성.
- diff(): 현재 팩과 후보 팩을 비교(추가/변경/삭제).
- apply(): 후보 팩을 <version>.yaml로 저장하고 활성 버전으로 전환 → catalog.reload().
"""
import re
import yaml
from pathlib import Path
from . import config

PACKS_DIR = Path(__file__).resolve().parent / "policy_packs"
PACKS_DIR.mkdir(exist_ok=True)

# 마스터 플레이북 OS play의 변수명 → 조항 매핑 (기준값 자동 배치용)
VAR_TO_CLAUSE = {
    "sshd_permit_root_login": "A.1.1", "sshd_password_authentication": "A.1.1",
    "os_pass_max_days": "A.1.1", "pam_deny_count": "A.1.1", "pam_unlock_time": "A.1.1",
    "pam_pwquality_minlen": "A.1.1", "pam_pwquality_lcredit": "A.1.1",
    "pam_pwquality_ucredit": "A.1.1", "pam_pwquality_dcredit": "A.1.1",
    "pam_pwquality_ocredit": "A.1.1", "pam_pwquality_retry": "A.1.1",
    "os_scan_fstypes": "A.1.2", "os_scan_exclude_paths": "A.1.2", "allowed_ssh_ips": "A.1.2",
    "system_timezone": "A.1.3", "legacy_ntp_packages": "A.1.3",
    "package_timesyncd": "A.1.3", "service_timesyncd": "A.1.3", "apply_security_updates": "A.1.3",
    "unnecessary_packages": "A.1.4", "xinetd_vulnerable_services": "A.1.4",
    "standalone_services_to_disable": "A.1.4",
}


def list_versions():
    return sorted(p.stem for p in PACKS_DIR.glob("*.yaml"))


def load_pack(version):
    p = PACKS_DIR / f"{version}.yaml"
    if not p.exists():
        raise FileNotFoundError(f"정책 팩 없음: {version}")
    return yaml.safe_load(p.read_text(encoding="utf-8"))


def save_pack(pack):
    version = str(pack["version"])
    (PACKS_DIR / f"{version}.yaml").write_text(
        yaml.safe_dump(pack, allow_unicode=True, sort_keys=False, width=120), encoding="utf-8")
    return version


def delete_pack(version):
    """정책 팩(yaml)과 동반 문서(definition.md·playbook.yml)를 삭제한다."""
    version = str(version)
    removed = []
    for suffix in ("yaml", "definition.md", "playbook.yml"):
        p = PACKS_DIR / f"{version}.{suffix}"
        if p.exists():
            p.unlink(); removed.append(p.name)
    return removed


def rename_pack(version, title):
    """정책 팩의 표시 제목(title)만 수정한다."""
    pack = load_pack(version)
    pack["title"] = title
    save_pack(pack)
    return pack.get("title")


# ---------------- 인제스트: 정의서 md + 마스터 플레이북 yml → 후보 팩 ----------------
def _parse_master_playbook(yml_text):
    """OS play(hosts: os_nodes)의 vars에서 조항별 기준값을 추출한다(하위호환)."""
    dom_vars = _parse_master_playbook_all(yml_text)
    os_vars = dom_vars.get("os", {})
    by_clause = {}
    for k, v in os_vars.items():
        c = VAR_TO_CLAUSE.get(k)
        if c:
            by_clause.setdefault(c, {})[k] = v
    return by_clause


def _parse_master_playbook_all(yml_text):
    """마스터 플레이북의 '모든' play vars를 도메인 태그별로 추출한다.
    다음 주기(2027 등) 자동 적용의 핵심: 새 플레이북만 넣으면 전 도메인 기준값이 갱신된다."""
    try:
        plays = yaml.safe_load(yml_text)
    except Exception as e:
        raise ValueError(f"마스터 플레이북 YAML 파싱 실패: {e}")
    dom_vars = {}
    for play in (plays or []):
        if not isinstance(play, dict):
            continue
        tags = play.get("tags") or []
        if isinstance(tags, str):
            tags = [tags]
        vars_ = play.get("vars", {}) or {}
        # 내부 제어 변수는 기준값에서 제외
        clean = {k: v for k, v in vars_.items() if k not in ("apply_policy", "check_mode")}
        for t in tags:
            if t == "firewall":
                continue  # os play의 보조 태그
            dom_vars.setdefault(t, {}).update(clean)
    return dom_vars


def _parse_definition_md(md_text):
    """정의서에서 조항(### A.1.x) 제목·근거·적용등급을 추출한다."""
    clauses = {}
    # ### A.1.1 계정 및 인증 보안 정책
    for m in re.finditer(r"^###\s+(A\.1\.\d)\s+(.+)$", md_text, re.MULTILINE):
        cid, title = m.group(1), m.group(2).strip()
        clauses[cid] = {"id": cid, "title": title}
    # 각 조항 블록에서 근거/적용등급 추출
    blocks = re.split(r"^###\s+", md_text, flags=re.MULTILINE)
    for b in blocks:
        mid = re.match(r"(A\.1\.\d)", b)
        if not mid:
            continue
        cid = mid.group(1)
        src = re.search(r"\*\*근거\*\*\s*[—-]\s*(.+)", b)
        grade = re.search(r"\*\*적용 등급\*\*\s*[—-]\s*([^\n(.]+)", b)
        if cid in clauses:
            if src:
                clauses[cid]["source"] = src.group(1).strip().split(".")[0][:120]
            if grade:
                clauses[cid]["grade"] = grade.group(1).strip()
    return clauses


import re as _re
_ITEM_CODE_RE = _re.compile(r'^[A-Z0-9]{2,}-[A-Z]+-\d{2}$')
_CAT_LABEL = {"ACC": "계정·인증", "FILE": "파일·권한", "KEY": "키·시크릿", "SVC": "서비스·세션",
              "SYS": "시스템 기반", "COM": "통신·방화벽·TLS", "LOG": "로깅·감사", "PAT": "패치 관리"}


def _parse_definition_items(md_text, base_by_id):
    """정의서 MD의 항목표(| `코드` | 항목 | … |)를 파싱해 '이 팩만의' 항목 리스트를 만든다.
    알려진 코드는 base 팩의 점검 필드(check_command·remediation 등)를 승계한다."""
    items, seen = [], set()
    for line in md_text.splitlines():
        s = line.strip()
        if not s.startswith("|"):
            continue
        cells = [c.strip() for c in s.strip("|").split("|")]
        if not cells:
            continue
        code = cells[0].strip().strip("`").strip()
        if not _ITEM_CODE_RE.match(code) or code in seen:
            continue
        seen.add(code)
        title = cells[1].strip().strip("`") if len(cells) > 1 else code
        rowtext = " ".join(cells)
        if "게이트" in rowtext or "🔒" in rowtext:
            enforce = "gate"
        elif "점검만" in rowtext or "🔍" in rowtext:
            enforce = "audit"
        else:
            enforce = "full"
        configurable = ("🔧" in rowtext) or ("값 조정" in rowtext)
        dom = code.split("-")[0]
        cat = code.split("-")[1]
        b = base_by_id.get(code, {})
        it = dict(b)
        it.update(id=code, clause=code, title=title, domain=dom,
                  category=b.get("category") or _CAT_LABEL.get(cat, cat),
                  enforce=enforce, configurable=configurable)
        it.setdefault("requirement", title)
        it.setdefault("description", b.get("description", title))
        it.setdefault("check_command", b.get("check_command", ""))
        it.setdefault("expected", b.get("expected", ""))
        it.setdefault("severity", b.get("severity", "중"))
        it.setdefault("source", b.get("source", ""))
        it.setdefault("reference", b.get("reference", ""))
        it.setdefault("remediation", b.get("remediation", ""))
        it.setdefault("script_path", b.get("script_path", ""))
        it.setdefault("sub_area", None)
        it["auto_fixable"] = enforce != "audit"
        it.setdefault("check_via", b.get("check_via", "probe" if dom == "OS" else "playbook"))
        items.append(it)
    return items


def ingest(policy_md_text, master_yml_text, version):
    """새 팩 후보를 생성. 업로드한 정의서의 '항목표'로 이 팩만의 항목을 구성(팩 격리)."""
    base = get_active_pack()
    base_by_id = {i["id"]: i for i in base.get("items", [])}
    md_clauses = _parse_definition_md(policy_md_text)
    std_by_clause = _parse_master_playbook(master_yml_text)
    dom_values = _parse_master_playbook_all(master_yml_text)   # 전 도메인 기준값(태그별)

    # 조항 갱신/추가
    clauses = {c["id"]: dict(c) for c in base.get("clauses", [])}
    for cid, meta in md_clauses.items():
        cur = clauses.get(cid, {"id": cid, "area": meta.get("title", cid),
                                "tasks_file": "", "standard_values": {}})
        cur["title"] = meta.get("title", cur.get("title", cid))
        if meta.get("source"):
            cur["source"] = meta["source"]
        if meta.get("grade"):
            cur["grade"] = meta["grade"]
        if cid in std_by_clause:
            cur["standard_values"] = std_by_clause[cid]
        clauses[cid] = cur

    # 항목: 업로드한 정의서의 '항목표'에서 이 팩만의 항목을 파싱(팩 격리).
    # 표 파싱 결과가 없으면(자유형식 정의서) 안전하게 기존 항목을 유지.
    parsed = _parse_definition_items(policy_md_text, base_by_id)
    if parsed:
        items = parsed
        scaffolds = [i["id"] for i in items if not i.get("check_command")]  # 점검 CLI 없는 신규 항목
    else:
        items = [dict(i) for i in base.get("items", [])]
        scaffolds = []

    # 전 도메인 기준값을 각 도메인 메타에 부착(다음 주기 자동 적용)
    domains = [dict(d) for d in base.get("domains", [])]
    for d in domains:
        vals = dom_values.get(d.get("tag"))
        if vals:
            d["standard_values"] = vals

    candidate = dict(version=str(version),
                     title=f"{version} Aolda 인프라 통합 보안정책 — 전체 도메인",
                     playbook="security-policy-2026.yml", role="security-policy-2026 (다중 role)",
                     domains=domains,
                     clauses=list(clauses.values()), items=items)
    return candidate, {"scaffold_clauses": scaffolds}


def diff(current, candidate):
    """두 팩 비교 → 조항/항목/기준값 변경 요약."""
    cur_cl = {c["id"]: c for c in current.get("clauses", [])}
    can_cl = {c["id"]: c for c in candidate.get("clauses", [])}
    clause_added = [cid for cid in can_cl if cid not in cur_cl]
    clause_removed = [cid for cid in cur_cl if cid not in can_cl]
    std_changes = []
    for cid in can_cl:
        if cid in cur_cl:
            a, b = cur_cl[cid].get("standard_values", {}), can_cl[cid].get("standard_values", {})
            for k in set(a) | set(b):
                if a.get(k) != b.get(k):
                    std_changes.append({"clause": cid, "key": k,
                                        "from": a.get(k), "to": b.get(k)})
    cur_it = {i["id"]: i for i in current.get("items", [])}
    can_it = {i["id"]: i for i in candidate.get("items", [])}
    item_added = [i for i in can_it if i not in cur_it]
    item_removed = [i for i in cur_it if i not in can_it]
    return {"clause_added": clause_added, "clause_removed": clause_removed,
            "standard_value_changes": std_changes,
            "item_added": item_added, "item_removed": item_removed,
            "clause_total": len(can_cl), "item_total": len(can_it)}


# ---------------- 활성 버전 관리 ----------------
def get_active_version():
    from . import database as db
    v = db.get_setting("active_policy_version")
    if not v:
        v = config.DEFAULT_POLICY_VERSION
        db.set_setting("active_policy_version", v)
    return v


def set_active_version(version):
    from . import database as db
    if version not in list_versions():
        raise ValueError(f"존재하지 않는 팩: {version}")
    db.set_setting("active_policy_version", version)


def get_active_pack():
    return load_pack(get_active_version())
