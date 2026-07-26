# -*- coding: utf-8 -*-
"""AISE OS Security Console — 백엔드 (Starlette + uvicorn)"""
import json
from starlette.applications import Starlette
from starlette.responses import JSONResponse, StreamingResponse, HTMLResponse, PlainTextResponse
from starlette.routing import Route, Mount
from starlette.staticfiles import StaticFiles
from starlette.middleware import Middleware
from starlette.middleware.cors import CORSMiddleware

from . import config, database as db, executor, policy, nodes, reporting, catalog, ai
from .catalog import CATALOG, CATALOG_BY_ID, CATEGORY, CLAUSES, CLAUSE_BY_ID, DOMAINS, summary_counts

db.init_db()
FRONTEND_DIR = config.BASE_DIR / "frontend"

ACCOUNT = {"username": "Aolda", "display_name": "아올다", "email": "Aolda@aolda.local",
           "role": "보안 관리자 (Security Admin)", "org": "Aolda Infra Security",
           "auth": "로컬 세션 (추후 SSO/계정 연동 예정)", "control_node": config.CONTROL_NODE["host"]}


# ----------------------------- 메타/설정 -----------------------------
async def get_config(request):
    # 관리 중인 노드 그룹(대역 정리문서 기준, 추가/삭제 가능) ∪ 실제 사용 중인 그룹
    node_groups = list(dict.fromkeys(db.get_node_groups() + [n["group_name"] for n in nodes.list_nodes()]))
    return JSONResponse({"mode": config.EXECUTION_MODE, "target": config.TARGET_NODE,
                         "control": config.CONTROL_NODE, "account": ACCOUNT,
                         "active_node": nodes.get_active_node(),
                         "nodes": nodes.list_nodes(),
                         "node_groups": node_groups,
                         "domains": DOMAINS,
                         "policy_version": policy.get_active_version(),
                         "policy_versions": policy.list_versions(),
                         "catalog": dict(summary_counts()["by_domain"])})


# ----------------------------- 관리자 패스워드 -----------------------------
async def admin_verify(request):
    data = await request.json()
    return JSONResponse({"ok": db.verify_admin(data.get("password", ""))})


async def admin_change_pw(request):
    data = await request.json()
    ok = db.change_admin(data.get("current", ""), data.get("new", ""))
    return JSONResponse({"ok": ok}, status_code=200 if ok else 400)


# ----------------------------- 정책 정의서/플레이북 뷰어 -----------------------------
async def policy_document(request):
    version = request.path_params["version"]
    kind = request.path_params["kind"]  # definition | playbook | mapping
    ext = {"definition": "definition.md", "playbook": "playbook.yml", "mapping": "mapping.md"}.get(kind, "definition.md")
    p = policy.PACKS_DIR / f"{version}.{ext}"
    if not p.exists():
        return PlainTextResponse(f"({version} {kind} 문서가 없습니다. 인제스트 시 함께 저장됩니다.)", status_code=404)
    return PlainTextResponse(p.read_text(encoding="utf-8"), media_type="text/plain; charset=utf-8")


async def get_account(request):
    return JSONResponse(ACCOUNT)


async def set_active_node(request):
    data = await request.json()
    ok = nodes.set_active_node(data.get("id"))
    return JSONResponse({"ok": ok, "active_node": nodes.get_active_node()})


async def recommend_item(request):
    iid = request.path_params["item_id"]
    c = CATALOG_BY_ID.get(iid)
    if not c:
        return JSONResponse({"error": "항목 없음"}, status_code=404)
    return JSONResponse(ai.recommend(c))


# ----------------------------- 항목/조항/대시보드 -----------------------------
def _active_domains():
    n = nodes.get_active_node()
    return nodes.node_domains(n) if n else []


def _item_view(c, r, adoms=None):
    applicable = (c.get("domain") in adoms) if adoms is not None else True
    st = r["status"] if r else "unchecked"
    if not applicable:
        st = "na"   # 이 노드의 점검 대상 아님(도메인 미배정)
    return {**c, "status": st, "applicable": applicable,
            "actual": (r["actual"] if r else ""),
            "detail": (r["detail"] if r else ""), "checked_at": (r["checked_at"] if r else None)}


async def list_items(request):
    domain = request.query_params.get("domain")
    category = request.query_params.get("category")
    clause = request.query_params.get("clause")
    status = request.query_params.get("status")
    latest = db.latest_results()
    adoms = _active_domains()
    items = []
    for c in CATALOG:
        item = _item_view(c, latest.get(c["id"]), adoms)
        if domain and item.get("domain") != domain:
            continue
        if category and item["category"] != category:
            continue
        if clause and item["clause"] != clause:
            continue
        if status and item["status"] != status:
            continue
        items.append(item)
    return JSONResponse(items)


async def get_item(request):
    item_id = request.path_params["item_id"]
    c = CATALOG_BY_ID.get(item_id)
    if not c:
        return JSONResponse({"error": "항목 없음"}, status_code=404)
    latest = db.latest_results().get(item_id)
    conn = db.get_conn()
    hist = conn.execute(
        "SELECT r.status,r.actual,r.detail,r.checked_at,ru.run_type,ru.mode,ru.id run_id "
        "FROM results r JOIN runs ru ON r.run_id=ru.id WHERE r.item_id=? ORDER BY r.id DESC LIMIT 10",
        (item_id,)).fetchall()
    conn.close()
    clause_meta = CLAUSE_BY_ID.get(c["clause"], {})
    adoms = _active_domains()
    applicable = c.get("domain") in adoms
    st = (latest["status"] if latest else "unchecked")
    if not applicable:
        st = "na"
    return JSONResponse({**c, "clause_meta": clause_meta, "applicable": applicable,
                         "status": st,
                         "actual": latest["actual"] if latest else "",
                         "detail": latest["detail"] if latest else "",
                         "history": [dict(h) for h in hist]})


async def list_clauses(request):
    return JSONResponse([dict(c) for c in CLAUSES])


async def dashboard(request):
    latest = db.latest_results()
    adoms = _active_domains()
    doms = {}          # 도메인별 집계
    tp = tf = tu = tc = na = 0
    for c in CATALOG:
        dn = c["domain_name"]
        applicable = c["domain"] in adoms
        d = doms.setdefault(dn, {"pass": 0, "fail": 0, "unknown": 0, "unchecked": 0, "na": 0,
                                 "total": 0, "domain": c["domain"], "applicable": applicable})
        d["total"] += 1
        if not applicable:
            d["na"] += 1; na += 1; continue
        r = latest.get(c["id"]); st = r["status"] if r else "unchecked"
        d[st] = d.get(st, 0) + 1
        if st == "pass": tp += 1
        elif st == "fail": tf += 1
        elif st == "unknown": tu += 1
        else: tc += 1
    total = len(CATALOG)
    judged = tp + tf + tu
    checked = judged                      # 준수율 분모(배정 도메인 중 판정된 항목)
    compliance = round(tp / judged * 100) if judged else 0
    conn = db.get_conn()
    runs = conn.execute("SELECT id,run_type,mode,status,started_at,summary,policy_version FROM runs ORDER BY id DESC LIMIT 6").fetchall()
    conn.close()
    activities = [{"id": r["id"], "run_type": r["run_type"], "mode": r["mode"], "status": r["status"],
                   "started_at": r["started_at"], "summary": json.loads(r["summary"] or "{}"),
                   "policy_version": r["policy_version"]} for r in runs]
    vuln_items = [{"id": c["id"], "title": c["title"], "category": c["domain_name"],
                   "clause": c["clause"], "severity": c["severity"]}
                  for c in CATALOG if latest.get(c["id"], {}).get("status") == "fail"]
    return JSONResponse({"compliance": compliance, "total": total, "checked": checked,
                         "pass": tp, "fail": tf, "unknown": tu, "unchecked": tc, "na": na,
                         "applicable_total": total - na,
                         "categories": doms, "activities": activities, "vuln_items": vuln_items,
                         "target": nodes.get_active_node(), "active_domains": adoms, "mode": config.EXECUTION_MODE,
                         "policy_version": policy.get_active_version(),
                         "code_coverage": {"total": total, "auto": sum(1 for c in CATALOG if c["auto_fixable"])}})


def _compliance(p, f, u):
    """준수율 = 양호 / (양호+취약+진단불가). 대시보드 전체 준수율과 동일 정의(미점검 제외)."""
    denom = p + f + u
    return round(p / denom * 100) if denom else None


async def monitoring(request):
    return JSONResponse(_monitoring_payload())


def _monitoring_payload():
    """상세 모니터링 시각화용 집계: 도메인별·조치등급별·추세·노드별·Top 취약."""
    latest = db.latest_results()
    adoms = _active_domains()
    # 도메인별
    doms = {}
    ENF = {"full": {"pass": 0, "fail": 0, "unknown": 0, "unchecked": 0, "total": 0},
           "gate": {"pass": 0, "fail": 0, "unknown": 0, "unchecked": 0, "total": 0},
           "audit": {"pass": 0, "fail": 0, "unknown": 0, "unchecked": 0, "total": 0}}
    ENF_LABEL = {"full": "강제(full)", "gate": "게이트(gate)", "audit": "점검만(audit)"}
    tp = tf = tu = tc = 0
    for c in CATALOG:
        dn = c["domain_name"]
        applicable = c["domain"] in adoms
        d = doms.setdefault(dn, {"pass": 0, "fail": 0, "unknown": 0, "unchecked": 0, "na": 0, "total": 0,
                                 "domain": c["domain"], "applicable": applicable})
        d["total"] += 1
        if not applicable:
            d["na"] += 1; continue
        r = latest.get(c["id"]); st = r["status"] if r else "unchecked"
        d[st] = d.get(st, 0) + 1
        e = c.get("enforce", "full")
        if e not in ENF: e = "full"
        ENF[e][st] = ENF[e].get(st, 0) + 1; ENF[e]["total"] += 1
        if st == "pass": tp += 1
        elif st == "fail": tf += 1
        elif st == "unknown": tu += 1
        else: tc += 1
    for dn, d in doms.items():
        d["compliance"] = _compliance(d["pass"], d["fail"], d["unknown"]) if d.get("applicable") else None
    enforce = [{"key": k, "label": ENF_LABEL[k], **v,
                "compliance": _compliance(v["pass"], v["fail"], v["unknown"])} for k, v in ENF.items()]
    # 추세(활성 노드의 '전체 준수율' 스냅샷, 시간순) — 특정 점검 범위가 아니라 노드 전체 기준
    n = nodes.get_active_node(); nid = n["id"] if n else None
    trend = [{"t": h["created_at"], "compliance": h["compliance"],
              "pass": h["pass_n"], "fail": h["fail_n"], "unknown": h["unknown_n"]}
             for h in db.list_compliance_history(nid, limit=40)]
    # 노드별 비교(각 노드의 '배정 도메인' 항목만 집계 → 배정 상태에 따라 동적으로 변함)
    node_comp = []
    for nd in nodes.list_nodes():
        if not nd.get("enabled"):
            continue
        nd_doms = set(nd.get("domains") or [])
        lr = db.latest_results(nd["id"])
        vals = [v for k, v in lr.items() if CATALOG_BY_ID.get(k, {}).get("domain") in nd_doms]
        p = sum(1 for v in vals if v["status"] == "pass")
        f = sum(1 for v in vals if v["status"] == "fail")
        u = sum(1 for v in vals if v["status"] == "unknown")
        node_comp.append({"id": nd["id"], "name": nd["name"], "group": nd["group_name"],
                          "domains": sorted(nd_doms), "host": nd.get("host"),
                          "compliance": _compliance(p, f, u), "pass": p, "fail": f, "unknown": u,
                          "checked": p + f + u, "active": bool(n and nd["id"] == n["id"])})
    # Top 취약(활성 노드)
    top = [{"id": c["id"], "title": c["title"], "domain": c["domain_name"],
            "enforce": c.get("enforce", "full"), "severity": c.get("severity", "")}
           for c in CATALOG if latest.get(c["id"], {}).get("status") == "fail"]
    na_total = sum(d["na"] for d in doms.values())
    # 활성 노드의 마지막 점검(audit) 시각 — 보고서 '마지막 점검 시간' 표기용
    last_audit = None
    if nid:
        conn = db.get_conn()
        row = conn.execute("SELECT started_at FROM runs WHERE run_type='audit' AND node_id=? ORDER BY id DESC LIMIT 1",
                           (nid,)).fetchone()
        conn.close()
        last_audit = row["started_at"] if row else None
    if not last_audit and trend:
        last_audit = trend[-1]["t"]
    return {
        "overall": {"compliance": _compliance(tp, tf, tu), "pass": tp, "fail": tf,
                    "unknown": tu, "unchecked": tc, "na": na_total, "total": len(CATALOG)},
        "domains": [{"name": k, **v} for k, v in doms.items()],
        "enforce": enforce, "trend": trend, "nodes": node_comp, "top_vuln": top,
        "active_node": (n or {}).get("name"), "active_node_host": (n or {}).get("host"),
        "active_domains": adoms, "last_audit": last_audit,
    }


async def monitoring_pdf(request):
    from starlette.responses import Response
    mon = _monitoring_payload()
    html = reporting.build_monitoring_html(mon)
    pdf = reporting.render_pdf(html)
    node = (mon.get("active_node") or "node").replace(" ", "_")
    stamp = reporting.kst_stamp(mon.get("last_audit") or db.utcnow())   # KST 파일명
    fname = f"{node}.monitoring.{stamp}"
    if pdf is None:
        # 폴백: 자체 완결 HTML 다운로드
        return HTMLResponse(html, headers={"Content-Disposition": f'attachment; filename="{fname}.html"'})
    return Response(pdf, media_type="application/pdf",
                   headers={"Content-Disposition": f'attachment; filename="{fname}.pdf"'})


async def infra_inventory(request):
    """통합 인프라 인벤토리(aolda-infra-2026.ini) 텍스트 반환(열람/다운로드)."""
    txt = nodes.read_infra_inventory()
    if request.query_params.get("download"):
        return PlainTextResponse(txt, media_type="text/plain; charset=utf-8",
                                 headers={"Content-Disposition": 'attachment; filename="aolda-infra-2026.ini"'})
    return PlainTextResponse(txt, media_type="text/plain; charset=utf-8")


async def run_status(request):
    """현재 실행 중인 작업(있으면). 프론트 동시실행 차단/배너용."""
    cur = executor.run_status()
    return JSONResponse({"busy": bool(cur), "current": cur})


async def run_stop(request):
    """실행 콘솔 '중지' — 진행 중인 점검/조치를 강제 종료."""
    ok = executor.stop_run()
    return JSONResponse({"ok": bool(ok)})


async def domain_presence(request):
    """실행 전 대상 노드에 해당 도메인 서비스가 존재하는지 확인."""
    data = await request.json()
    res = executor.check_domain_presence(item_id=data.get("item_id"), domain=data.get("domain"))
    return JSONResponse(res)


# ----------------------------- 실행 (SSE) -----------------------------
def _sse(gen):
    def event_stream():
        for line in gen:
            yield f"data: {json.dumps({'line': line}, ensure_ascii=False)}\n\n"
    return StreamingResponse(event_stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


async def audit_stream(request):
    domain = request.query_params.get("domain") or None
    _, gen = executor.run_audit(domain=domain); return _sse(gen)


async def audit_item_stream(request):
    iid = request.path_params["item_id"]
    if iid not in CATALOG_BY_ID:
        return JSONResponse({"error": "항목 없음"}, status_code=404)
    _, gen = executor.run_audit(item_id=iid); return _sse(gen)


async def remediate_stream(request):
    domain = request.query_params.get("domain") or None
    _, gen = executor.run_remediation(domain=domain); return _sse(gen)


async def remediate_item_stream(request):
    iid = request.path_params["item_id"]
    if iid not in CATALOG_BY_ID:
        return JSONResponse({"error": "항목 없음"}, status_code=404)
    _, gen = executor.run_remediation(item_id=iid); return _sse(gen)


# ----------------------------- 실행 이력 / 보고서 -----------------------------
async def list_runs(request):
    show_all = request.query_params.get("all") in ("1", "true")
    conn = db.get_conn()
    cols = "id,run_type,mode,status,command_text,policy_version,node_id,node_name,started_at,finished_at,summary"
    if show_all:
        rows = conn.execute(f"SELECT {cols} FROM runs ORDER BY id DESC LIMIT 500").fetchall()
    else:
        n = nodes.get_active_node()
        nid = n["id"] if n else None
        rows = conn.execute(f"SELECT {cols} FROM runs WHERE node_id=? ORDER BY id DESC LIMIT 50", (nid,)).fetchall()
    result = []
    for r in rows:
        reps = db.get_reports(r["id"])
        result.append({**dict(r), "summary": json.loads(r["summary"] or "{}"), "reports": reps})
    conn.close()
    return JSONResponse(result)


def _pdf_or_fallback(html, pdf_name, fallback_resp):
    """HTML → PDF(WeasyPrint). 실패 시 fallback_resp 반환(HTML 폴백)."""
    from starlette.responses import Response
    pdf = reporting.render_pdf(html)
    if pdf is None:
        return fallback_resp
    return Response(pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{pdf_name}"'})


async def get_report(request):
    rid = int(request.path_params["report_id"])
    rep = db.get_report(rid)
    if not rep:
        return PlainTextResponse("보고서 없음", status_code=404)
    dl = request.query_params.get("download")
    fmt = request.query_params.get("format")
    if rep["kind"] == "summary_html":
        base = (rep["filename"] or f"summary_{rep['run_id']}").rsplit(".", 1)[0]
        if fmt == "pdf":
            return _pdf_or_fallback(rep["content"], base + ".pdf",
                                    HTMLResponse(rep["content"],
                                                 headers={"Content-Disposition": f'attachment; filename="{base}.html"'}))
        if dl:
            return HTMLResponse(rep["content"],
                                headers={"Content-Disposition": f'attachment; filename="{base}.html"'})
        return HTMLResponse(rep["content"])
    if rep["kind"] == "log":
        # 실행 로그 — 항상 순수 텍스트로. download=1 이면 첨부.
        headers = {"Content-Disposition": f'attachment; filename="{rep["filename"]}"'} if dl else {}
        return PlainTextResponse(rep["content"], media_type="text/plain; charset=utf-8", headers=headers)
    # policy_md
    base = (rep["filename"] or f"report_{rep['run_id']}").rsplit(".", 1)[0]
    if fmt == "pdf":
        html = reporting.md_to_html(rep["content"])
        return _pdf_or_fallback(html, base + ".pdf",
                                PlainTextResponse(rep["content"], media_type="text/markdown; charset=utf-8",
                                                  headers={"Content-Disposition": f'attachment; filename="{rep["filename"]}"'}))
    if dl:
        return PlainTextResponse(rep["content"], media_type="text/markdown; charset=utf-8",
                                 headers={"Content-Disposition": f'attachment; filename="{rep["filename"]}"'})
    return HTMLResponse(reporting.md_to_html(rep["content"]))


# ----------------------------- 노드 레지스트리 -----------------------------
async def nodes_list(request):
    return JSONResponse(nodes.list_nodes())


async def nodes_create(request):
    data = await request.json()
    nid = nodes.add_node(data)
    db.add_notification("node", "노드 추가됨", f"{data.get('name','노드')} ({data.get('host','')})", "nodes", "success", node_id=nid)
    return JSONResponse({"id": nid}, status_code=201)


async def nodes_update(request):
    nid = int(request.path_params["node_id"])
    data = await request.json()
    ok = nodes.update_node(nid, data)
    return JSONResponse({"ok": ok}, status_code=200 if ok else 404)


async def nodes_delete(request):
    nid = int(request.path_params["node_id"])
    nodes.delete_node(nid)
    return JSONResponse({"ok": True})


# ----------------------------- 노드 그룹 관리 -----------------------------
async def node_groups_list(request):
    used = {}
    for n in nodes.list_nodes():
        g = n.get("group_name")
        used[g] = used.get(g, 0) + 1
    groups = list(dict.fromkeys(db.get_node_groups() + list(used.keys())))
    managed = db.get_node_groups()
    return JSONResponse({"groups": [{"name": g, "count": used.get(g, 0),
                                     "managed": g in managed} for g in groups]})


async def node_groups_create(request):
    data = await request.json()
    name = (data.get("name") or "").strip()
    if not name:
        return JSONResponse({"error": "그룹명을 입력하세요."}, status_code=400)
    groups = db.add_node_group(name)
    return JSONResponse({"ok": True, "groups": groups}, status_code=201)


async def node_groups_delete(request):
    name = request.path_params["name"]
    ok, used = db.remove_node_group(name)
    if not ok:
        return JSONResponse({"error": f"'{name}' 그룹을 사용 중인 노드가 {used}개 있어 삭제할 수 없습니다.",
                             "in_use": used}, status_code=409)
    return JSONResponse({"ok": True, "groups": db.get_node_groups()})


async def nodes_test(request):
    nid = int(request.path_params["node_id"])
    n = nodes.get_node(nid, mask=False)
    if not n:
        return JSONResponse({"error": "노드 없음"}, status_code=404)
    import subprocess
    inv, _ = nodes.generate_inventory(n["group_name"])
    try:
        p = subprocess.run(["ansible", n["name"], "-i", inv, "-m", "ping"],
                           capture_output=True, text=True, timeout=30, cwd=str(config.ANSIBLE_DIR))
        ok = "SUCCESS" in p.stdout or p.returncode == 0
        status = nodes.set_health(nid, "verified" if ok else "failed")
        db.add_notification("node", f"연결 테스트 {'성공' if ok else '실패'} · {n['name']}",
                            (p.stdout or p.stderr)[-160:], "nodes", "success" if ok else "error", node_id=nid)
        return JSONResponse({"ok": ok, "health_status": status, "output": (p.stdout or p.stderr)[-800:]})
    except Exception as e:
        status = nodes.set_health(nid, "failed")
        db.add_notification("node", f"연결 테스트 실패 · {n['name']}", str(e)[:160], "nodes", "error", node_id=nid)
        return JSONResponse({"ok": False, "health_status": status, "output": str(e)})


# ----------------------------- 정책 팩 (버전/인제스트/diff/적용) -----------------------------
async def policy_info(request):
    active = policy.get_active_version()
    pack = policy.get_active_pack()
    packs = []
    for v in policy.list_versions():
        try:
            pk = policy.load_pack(v)
            packs.append({"version": v, "title": pk.get("title", v),
                          "item_count": len(pk.get("items", [])), "active": (v == active)})
        except Exception:
            packs.append({"version": v, "title": v, "item_count": 0, "active": (v == active)})
    return JSONResponse({"active": active, "versions": policy.list_versions(), "packs": packs,
                         "clauses": pack.get("clauses", []), "item_count": len(pack.get("items", []))})


async def policy_ingest(request):
    """새 정의서(md)+마스터 플레이북(yml) 텍스트로 후보 팩 생성 → 현재와 diff 반환 (적용 전)."""
    data = await request.json()
    version = str(data.get("version", "")).strip()
    md = data.get("definition_md", "")
    yml = data.get("master_yaml", "")
    mapping = data.get("mapping_md", "")
    if not version or not md or not yml or not mapping:
        return JSONResponse({"error": "version·정의서·마스터 플레이북·매핑표가 모두 필요합니다."}, status_code=400)
    try:
        candidate, meta = policy.ingest(md, yml, version)
        d = policy.diff(policy.get_active_pack(), candidate)
        return JSONResponse({"diff": d, "meta": meta, "candidate": candidate,
                             "definition_md": md, "master_yaml": yml, "mapping_md": mapping})
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=400)


async def policy_apply(request):
    """후보 팩 저장·활성화 (관리자 패스워드 필요) → catalog reload + 정의서/플레이북 보관."""
    data = await request.json()
    if not db.verify_admin(data.get("password", "")):
        return JSONResponse({"error": "관리자 패스워드가 올바르지 않습니다."}, status_code=403)
    candidate = data.get("candidate")
    if not candidate or "version" not in candidate:
        return JSONResponse({"error": "candidate 팩 필요"}, status_code=400)
    try:
        ver = policy.save_pack(candidate)
        # 정의서/플레이북/매핑표 원문 보관(뷰어·다운로드용)
        if data.get("definition_md"):
            (policy.PACKS_DIR / f"{ver}.definition.md").write_text(data["definition_md"], encoding="utf-8")
        if data.get("master_yaml"):
            (policy.PACKS_DIR / f"{ver}.playbook.yml").write_text(data["master_yaml"], encoding="utf-8")
        if data.get("mapping_md"):
            (policy.PACKS_DIR / f"{ver}.mapping.md").write_text(data["mapping_md"], encoding="utf-8")
        policy.set_active_version(ver)
        catalog.reload(); db.sync_catalog()
        db.add_notification("policy", "정책 팩이 추가되었습니다",
                            f"버전 {ver} 적용 · 항목 {len(candidate.get('items', []))}개", "policy", "success", node_id=0)
        return JSONResponse({"ok": True, "active": ver, "item_count": len(candidate.get("items", []))})
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=400)


async def policy_switch(request):
    data = await request.json()
    if not db.verify_admin(data.get("password", "")):
        return JSONResponse({"error": "관리자 패스워드가 올바르지 않습니다."}, status_code=403)
    ver = str(data.get("version", ""))
    try:
        policy.set_active_version(ver)
        catalog.reload(); db.sync_catalog()
        db.add_notification("policy", "정책 버전 전환", f"활성 버전 {ver}", "policy", "info", node_id=0)
        return JSONResponse({"ok": True, "active": ver})
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=400)


async def policy_delete(request):
    """적용된 정책 팩 삭제(관리자 패스워드). 활성 버전·마지막 1개는 삭제 불가."""
    data = await request.json()
    if not db.verify_admin(data.get("password", "")):
        return JSONResponse({"error": "관리자 패스워드가 올바르지 않습니다."}, status_code=403)
    ver = str(data.get("version", ""))
    if ver == policy.get_active_version():
        return JSONResponse({"error": "활성 버전은 삭제할 수 없습니다. 다른 버전으로 전환 후 삭제하세요."}, status_code=400)
    if len(policy.list_versions()) <= 1:
        return JSONResponse({"error": "마지막 정책 팩은 삭제할 수 없습니다."}, status_code=400)
    try:
        removed = policy.delete_pack(ver)
        db.add_notification("policy", "정책 팩 삭제", f"버전 {ver} 삭제됨", "policy", "warn", node_id=0)
        return JSONResponse({"ok": True, "removed": removed, "versions": policy.list_versions()})
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=400)


async def policy_rename(request):
    """정책 팩 제목 수정(관리자 패스워드)."""
    data = await request.json()
    if not db.verify_admin(data.get("password", "")):
        return JSONResponse({"error": "관리자 패스워드가 올바르지 않습니다."}, status_code=403)
    ver = str(data.get("version", "")); title = str(data.get("title", "")).strip()
    if not title:
        return JSONResponse({"error": "제목이 필요합니다."}, status_code=400)
    try:
        newt = policy.rename_pack(ver, title)
        if ver == policy.get_active_version():
            catalog.reload()
        return JSONResponse({"ok": True, "title": newt})
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=400)


# ----------------------------- 알림(notifications) — 노드별 -----------------------------
async def notif_list(request):
    items, unread = db.list_notifications()
    return JSONResponse({"items": items, "unread": unread})


async def notif_delete(request):
    db.delete_notification(int(request.path_params["notif_id"]))
    return JSONResponse({"ok": True})


async def notif_clear(request):
    db.clear_notifications()
    return JSONResponse({"ok": True})


async def notif_read(request):
    db.mark_notifications_read()
    return JSONResponse({"ok": True})


async def notif_read_one(request):
    db.mark_notification_read(int(request.path_params["notif_id"]))
    return JSONResponse({"ok": True})


routes = [
    Route("/api/config", get_config),
    Route("/api/account", get_account),
    Route("/api/active-node", set_active_node, methods=["POST"]),
    Route("/api/items", list_items),
    Route("/api/items/{item_id}", get_item),
    Route("/api/items/{item_id}/recommend", recommend_item, methods=["POST"]),
    Route("/api/clauses", list_clauses),
    Route("/api/dashboard", dashboard),
    Route("/api/monitoring", monitoring),
    Route("/api/monitoring/pdf", monitoring_pdf),
    Route("/api/run-status", run_status),
    Route("/api/run/stop", run_stop, methods=["POST"]),
    Route("/api/domain-presence", domain_presence, methods=["POST"]),
    Route("/api/audit/stream", audit_stream),
    Route("/api/audit/item/{item_id}/stream", audit_item_stream),
    Route("/api/remediate/stream", remediate_stream),
    Route("/api/remediate/item/{item_id}/stream", remediate_item_stream),
    Route("/api/runs", list_runs),
    Route("/api/reports/{report_id}", get_report),
    # 노드 레지스트리
    Route("/api/nodes", nodes_list),
    Route("/api/nodes", nodes_create, methods=["POST"]),
    Route("/api/nodes/{node_id}", nodes_update, methods=["PUT"]),
    Route("/api/nodes/{node_id}", nodes_delete, methods=["DELETE"]),
    Route("/api/nodes/{node_id}/test", nodes_test, methods=["POST"]),
    Route("/api/node-groups", node_groups_list),
    Route("/api/node-groups", node_groups_create, methods=["POST"]),
    Route("/api/node-groups/{name}", node_groups_delete, methods=["DELETE"]),
    Route("/api/infra-inventory", infra_inventory),
    # 정책 팩
    Route("/api/policy", policy_info),
    Route("/api/policy/ingest", policy_ingest, methods=["POST"]),
    Route("/api/policy/apply", policy_apply, methods=["POST"]),
    Route("/api/policy/switch", policy_switch, methods=["POST"]),
    Route("/api/policy/delete", policy_delete, methods=["POST"]),
    Route("/api/policy/rename", policy_rename, methods=["POST"]),
    Route("/api/notifications", notif_list),
    Route("/api/notifications/clear", notif_clear, methods=["POST"]),
    Route("/api/notifications/read", notif_read, methods=["POST"]),
    Route("/api/notifications/{notif_id}/read", notif_read_one, methods=["POST"]),
    Route("/api/notifications/{notif_id}/delete", notif_delete, methods=["POST"]),
    Route("/api/policy/{version}/{kind}", policy_document),
    # 관리자 패스워드
    Route("/api/admin/verify", admin_verify, methods=["POST"]),
    Route("/api/admin/password", admin_change_pw, methods=["POST"]),
]

if FRONTEND_DIR.exists():
    routes.append(Mount("/", app=StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend"))

middleware = [Middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])]
app = Starlette(routes=routes, middleware=middleware)
