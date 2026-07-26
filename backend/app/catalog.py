# -*- coding: utf-8 -*-
"""
카탈로그 — 활성 정책 팩(policy pack)에서 점검 항목·조항·도메인을 로드해 제공한다.
※ 원천: policy_packs/<version>.yaml. 전체 도메인(공통 OS·네트워크·KVM·Ceph·OpenStack·DB·Docker·K8s·Storage)을 포함.
   OS 도메인은 프로브 기반 정밀 점검(check_via=probe), 그 외는 master_security.yml 태그 기반(check_via=playbook).
"""
from . import policy

CATALOG = []          # 점검 항목 리스트
CATALOG_BY_ID = {}    # id -> item
CATEGORY = {}         # category명 집합용(도메인명) — 하위호환 유지
CLAUSES = []          # 조항 리스트
CLAUSE_BY_ID = {}
DOMAINS = []          # 도메인 메타 리스트
DOMAIN_BY_KEY = {}


def _build():
    pack = policy.get_active_pack()
    domains = pack.get("domains", [])
    clauses = pack.get("clauses", [])
    items = pack.get("items", [])
    clause_by_id = {c["id"]: c for c in clauses}
    domain_by_key = {d["key"]: d for d in domains}
    catalog = []
    for it in items:
        cid = it.get("clause", it.get("id"))
        dom = it.get("domain", "OS")
        category = it.get("category") or domain_by_key.get(dom, {}).get("name", dom)
        catalog.append({
            **it,
            "category_key": cid,
            "category": category,
            "clause": cid,
            "domain": dom,
            "domain_name": domain_by_key.get(dom, {}).get("name", dom),
            "clause_title": clause_by_id.get(cid, {}).get("title", ""),
            "check_via": it.get("check_via", "probe"),
        })
    category = {c["id"]: c.get("area", c["id"]) for c in clauses}
    return catalog, {i["id"]: i for i in catalog}, category, clauses, clause_by_id, domains, domain_by_key


def reload():
    global CATALOG, CATALOG_BY_ID, CATEGORY, CLAUSES, CLAUSE_BY_ID, DOMAINS, DOMAIN_BY_KEY
    cat, by_id, category, clauses, clause_by_id, domains, domain_by_key = _build()
    CATALOG[:] = cat
    CATALOG_BY_ID.clear(); CATALOG_BY_ID.update(by_id)
    CATEGORY.clear(); CATEGORY.update(category)
    CLAUSES[:] = clauses
    CLAUSE_BY_ID.clear(); CLAUSE_BY_ID.update(clause_by_id)
    DOMAINS[:] = domains
    DOMAIN_BY_KEY.clear(); DOMAIN_BY_KEY.update(domain_by_key)


def summary_counts():
    from collections import Counter
    return {
        "total": len(CATALOG),
        "by_category": Counter(c["category"] for c in CATALOG),
        "by_domain": Counter(c["domain_name"] for c in CATALOG),
        "by_severity": Counter(c["severity"] for c in CATALOG),
    }


reload()
