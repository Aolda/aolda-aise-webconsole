# -*- coding: utf-8 -*-
"""
보고서 생성 — 2종 병행
1) summary_html : 실행 요약(조치 전후 비교·KPI·항목별 변화) — HTML
2) policy_md    : GitHub 콜백(security_report.py)과 동일한 형식의 정책 보고서 — Markdown
                  정의서 제8조 '증적 및 보고서' 규격(개요/통계/정책별 세부현황) 준수
"""
from datetime import datetime, timezone
from . import config, database as db
from .catalog import CATALOG, CATALOG_BY_ID, CATEGORY


# ============================ PDF 렌더 (WeasyPrint) ============================
def render_pdf(html, base_url=None):
    """HTML(인라인 CSS/SVG) → PDF bytes. WeasyPrint 미설치 시 None(=HTML 폴백)."""
    try:
        from weasyprint import HTML  # noqa
    except Exception:
        return None
    try:
        return HTML(string=html, base_url=base_url or ".").write_pdf()
    except Exception:
        return None


def _status_color(s):
    return {"pass": "#27A567", "fail": "#E5484D", "unknown": "#E8A13C"}.get(s, "#98A2B3")


def _sev_color(s):
    return {"상": "#E5484D", "중": "#E8A13C", "하": "#64748B"}.get(s, "#64748B")


# ============================ 1) 요약 HTML ============================
_CSS = """
body{font-family:'Noto Sans KR',sans-serif;background:#F6F8FA;color:#1E2B3C;padding:32px;max-width:980px;margin:auto}
h1{color:#2B5C8F} .meta{background:#fff;border:1px solid #E4EAF1;border-radius:12px;padding:16px 20px;margin-bottom:16px}
.kpi{display:flex;gap:12px;margin:16px 0}.kpi div{flex:1;background:#fff;border:1px solid #E4EAF1;border-radius:12px;padding:16px;text-align:center}
.kpi b{font-size:28px;display:block}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #E4EAF1;border-radius:12px;overflow:hidden}
th,td{text-align:left;padding:10px 12px;border-bottom:1px solid #EEF2F6;font-size:13px;vertical-align:top}
th{background:#F6F8FA;color:#64748B} code{background:#0F1720;color:#E2E8F0;padding:2px 8px;border-radius:6px;font-family:monospace;font-size:12px}
.mono{font-family:monospace;font-size:12px;color:#64748B}
"""


def build_summary_html(run_id, cmd_text, mode, run_type, results, before_map=None, scope=None,
                       filename=None, started=None, host="-", domain_name="전체 도메인",
                       errored=None):
    apply_mode = (run_type == "remediation")
    after = {r["item_id"]: r for r in results}
    ver = db.get_setting("active_policy_version", "-")
    rows = ""
    fixed = changed = 0
    for c in CATALOG:
        if scope and c["id"] not in scope:
            continue
        iid = c["id"]
        a = after.get(iid, {}).get("status", "-")
        if apply_mode and before_map is not None:
            b = before_map.get(iid, "-")
            if b == "fail" and a == "pass":
                trans = "✅ 조치됨 (취약→양호)"; fixed += 1; changed += 1
            elif b != a:
                trans = f"{b}→{a}"; changed += 1
            else:
                trans = "유지"
            rows += f"""<tr><td class="mono">{iid}</td><td>{c['title']}</td><td>{c['clause']} · {CATEGORY.get(c['clause'],'')}</td>
              <td><span style="color:{_status_color(a)};font-weight:700">{a}</span></td><td>{trans}</td>
              <td class="mono">{c['script_path']}</td></tr>"""
        else:
            label = {"pass": "양호", "fail": "취약", "unknown": "진단불가", "-": "미점검"}.get(a, a)
            rows += f"""<tr><td class="mono">{iid}</td><td>{c['title']}</td><td>{c['domain']} · {c.get('category','')}</td>
              <td><span style="color:{_status_color(a)};font-weight:700">{label}</span></td>
              <td>{c['requirement']}<div class="mono">$ {c['check_command'] or '('+c['domain']+' role 기반)'}</div></td></tr>"""
    total = sum(1 for c in CATALOG if not scope or c["id"] in scope)
    pass_n = sum(1 for c in CATALOG if (not scope or c["id"] in scope) and after.get(c["id"], {}).get("status") == "pass")
    fail_n = sum(1 for c in CATALOG if (not scope or c["id"] in scope) and after.get(c["id"], {}).get("status") == "fail")
    ts = db.utcnow()
    title = "보안 조치 요약 보고서" if apply_mode else "보안 점검 요약 보고서"
    typ = "조치(Remediation, apply)" if apply_mode else "점검(Audit, check)"
    if apply_mode:
        kpi = f'<div style="color:#27A567"><b>{pass_n}</b>양호</div><div style="color:#E5484D"><b>{fail_n}</b>취약</div><div style="color:#2B5C8F"><b>{fixed}</b>이번 조치로 개선</div><div><b>{changed}</b>상태 변경</div>'
        thead = "<th>코드</th><th>점검 항목</th><th>조항</th><th>조치 후 상태</th><th>변화</th><th>조치 스크립트</th>"
    else:
        judged = pass_n + fail_n
        comp = round(pass_n / judged * 100) if judged else 0
        kpi = (f'<div style="color:#27A567"><b>{pass_n}</b>양호</div><div style="color:#E5484D"><b>{fail_n}</b>취약</div>'
               f'<div style="color:#2B5C8F"><b>{comp}%</b>준수율(판정 {judged}건 기준)</div><div><b>{judged}/{total}</b>점검/대상</div>')
        thead = "<th>코드</th><th>점검 항목</th><th>조항</th><th>상태</th><th>요구사항 / 점검 CLI</th>"
    fname = filename or f"SUMMARY.security-policy-2026.{run_id}.html"
    last_check = _kst(started) if started else _kst(ts)
    err_block = ""
    if errored:
        items = "".join(f"<li><b>[{e['domain']}] {e['domain_name']}</b> — role: <code>{e['role']}</code></li>" for e in errored)
        err_block = (f'<div class="meta" style="border-color:#FAD4D5;background:#FDEBEC">'
                     f'<div style="color:#B4231F;font-weight:700">⚠ 실행 중 오류가 발생한 role/도메인</div>'
                     f'<ul style="margin:8px 0 0;padding-left:18px;color:#7A1B18">{items}</ul>'
                     f'<div style="font-size:12px;color:#98514E;margin-top:6px">해당 role 실행 중 실패가 감지되었습니다. 도메인 격리(block/rescue)로 이후 도메인은 정상 계속되었습니다.</div></div>')
    return f"""<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8"><title>AISE {title} #{run_id}</title>
<style>{_CSS}</style></head><body>
<h1>{title} <span style="color:#64748B;font-size:16px">#{run_id}</span></h1>
<div class="meta">
<div>마지막 점검 시간: <b>{last_check}</b> · 유형: <b>{typ}</b> · 정책: <b>{ver}</b></div>
<div>실행 대상: <b>{host}</b> · 실행 도메인: <b>{domain_name}</b></div>
<div>보고서 파일명: <b>{fname}</b></div>
<div>실행 명령: <code>{cmd_text}</code></div></div>
{err_block}
<div class="kpi">{kpi}</div>
<table><thead><tr>{thead}</tr></thead><tbody>{rows}</tbody></table>
</body></html>"""


# ============================ 3) 상세 모니터링 보고서 HTML (PDF 렌더용) ============================
def _comp_color(v):
    if v is None:
        return "#98A2B3"
    return "#27A567" if v >= 80 else ("#E8A13C" if v >= 50 else "#E5484D")


def _status_bar_html(d):
    p, f, u, c = d.get("pass", 0), d.get("fail", 0), d.get("unknown", 0), d.get("unchecked", 0)
    den = (p + f + u + c) or 1
    seg = lambda w, col: f'<span style="display:inline-block;height:10px;width:{w:.2f}%;background:{col}"></span>'
    return ('<span style="display:flex;height:10px;border-radius:5px;overflow:hidden;background:#EEF2F6;width:100%">'
            + seg(p / den * 100, "#27A567") + seg(f / den * 100, "#E5484D")
            + seg(u / den * 100, "#E8A13C") + seg(c / den * 100, "#98A2B3") + '</span>')


def _donut_svg(v):
    v = v or 0
    r = 52; import math
    circ = 2 * math.pi * r
    off = circ * (1 - v / 100)
    col = _comp_color(v)
    return (f'<svg width="140" height="140" viewBox="0 0 140 140">'
            f'<circle cx="70" cy="70" r="{r}" fill="none" stroke="#EEF2F6" stroke-width="14"/>'
            f'<circle cx="70" cy="70" r="{r}" fill="none" stroke="{col}" stroke-width="14" stroke-linecap="round"'
            f' stroke-dasharray="{circ:.1f}" stroke-dashoffset="{off:.1f}" transform="rotate(-90 70 70)"/>'
            f'<text x="70" y="66" text-anchor="middle" font-size="26" font-weight="800" fill="{col}">{v}%</text>'
            f'<text x="70" y="86" text-anchor="middle" font-size="10" fill="#64748B">준수율</text></svg>')


def _trend_svg(pts):
    if not pts or len(pts) < 2:
        return '<div style="color:#64748B;font-size:12px;padding:24px;text-align:center">추세 데이터가 부족합니다(점검 2회 이상 필요).</div>'
    W, H, pl, pr, pt, pb = 640, 200, 34, 16, 22, 26
    n = len(pts); iw = W - pl - pr; ih = H - pt - pb
    X = lambda i: pl + (iw / 2 if n == 1 else iw * i / (n - 1))
    Y = lambda v: pt + ih * (1 - v / 100)
    top, bot = pt, pt + ih
    line = " ".join(f"{X(i):.1f},{Y(p['compliance']):.1f}" for i, p in enumerate(pts))
    area = f"{pl},{bot} " + line + f" {X(n-1):.1f},{bot}"
    grid = "".join(f'<line x1="{pl}" y1="{Y(g):.1f}" x2="{W-pr}" y2="{Y(g):.1f}" stroke="#EEF2F6"/>'
                   f'<text x="{pl-5}" y="{Y(g)+3:.1f}" text-anchor="end" font-size="9" fill="#94A3B8">{g}</text>'
                   for g in (0, 25, 50, 75, 100))
    marks = ""
    for i, p in enumerate(pts):
        x, y = X(i), Y(p["compliance"]); col = _comp_color(p["compliance"])
        ly = y - 8
        if ly < top + 9:
            ly = y + 15
        if ly > bot - 2:
            ly = bot - 2
        marks += (f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3" fill="#3D7EBB" stroke="#fff" stroke-width="1.5"/>'
                  f'<text x="{x:.1f}" y="{ly:.1f}" text-anchor="middle" font-size="10" font-weight="700" fill="{col}">{p["compliance"]}</text>')
    return (f'<svg width="100%" viewBox="0 0 {W} {H}" preserveAspectRatio="xMidYMid meet">{grid}'
            f'<polygon points="{area}" fill="#3D7EBB" opacity="0.08"/>'
            f'<polyline points="{line}" fill="none" stroke="#3D7EBB" stroke-width="2.5" stroke-linejoin="round"/>{marks}</svg>')


_MON_CSS = """
*{box-sizing:border-box}
body{font-family:'Noto Sans KR',sans-serif;background:#fff;color:#1E2B3C;padding:28px;margin:0}
h1{font-size:20px;margin:0 0 4px;color:#1E2B3C}
.sub{font-size:12px;color:#64748B;margin-bottom:18px}
.card{background:#fff;border:1px solid #E4EAF1;border-radius:12px;padding:16px;margin-bottom:14px;break-inside:avoid;page-break-inside:avoid}
.card h2{font-size:14px;margin:0 0 12px;color:#2B5C8F}
.row{display:flex;align-items:center;gap:10px;margin-bottom:8px;font-size:12px}
.row .nm{width:190px;flex-shrink:0}
.row .val{width:120px;text-align:right;flex-shrink:0;font-weight:700}
.legend{display:flex;gap:14px;font-size:11px;color:#64748B;margin-top:8px;flex-wrap:wrap}
.sq{display:inline-block;width:9px;height:9px;border-radius:2px;margin-right:3px;vertical-align:middle}
.flex{display:flex;gap:16px;align-items:center}
@page{size:A4;margin:12mm}
"""


def build_monitoring_html(mon):
    o = mon.get("overall", {})
    node = mon.get("active_node") or "-"
    last = _kst(mon.get("last_audit")) if mon.get("last_audit") else "-"
    legend = ('<div class="legend">'
              '<span><span class="sq" style="background:#27A567"></span>양호</span>'
              '<span><span class="sq" style="background:#E5484D"></span>취약</span>'
              '<span><span class="sq" style="background:#E8A13C"></span>진단불가</span>'
              '<span><span class="sq" style="background:#98A2B3"></span>미점검</span></div>')
    # 1) 전체
    sec1 = (f'<div class="card"><h2>전체 준수율 / 상태 분포</h2><div class="flex">'
            f'<div>{_donut_svg(o.get("compliance"))}</div>'
            f'<div style="flex:1">{_status_bar_html(o)}'
            f'<div style="font-size:12px;color:#64748B;margin-top:8px">총 {o.get("total",0)}개 · '
            f'양호 {o.get("pass",0)} · 취약 {o.get("fail",0)} · 진단불가 {o.get("unknown",0)} · 미점검 {o.get("unchecked",0)} · 대상아님 {o.get("na",0)}</div>'
            f'{legend}</div></div></div>')
    # 2) 도메인별
    drows = ""
    for d in sorted(mon.get("domains", []), key=lambda x: (x.get("compliance") if x.get("compliance") is not None else -1)):
        if d.get("applicable") is False:
            drows += f'<div class="row"><div class="nm">{d.get("name")} ({d.get("total",0)})</div><div style="flex:1;color:#98A2B3;font-size:11px">🚫 대상 아님</div><div class="val" style="color:#98A2B3">-</div></div>'
            continue
        comp = d.get("compliance")
        drows += (f'<div class="row"><div class="nm">{d.get("name")} ({d.get("total",0)})</div>'
                  f'<div style="flex:1">{_status_bar_html(d)}</div>'
                  f'<div class="val" style="color:{_comp_color(comp)}">{"점검 전" if comp is None else str(comp)+"%"}</div></div>')
    sec2 = f'<div class="card"><h2>도메인별 준수율</h2>{drows}</div>'
    # 3) 조치 등급별
    erows = ""
    for e in mon.get("enforce", []):
        comp = e.get("compliance")
        erows += (f'<div class="row"><div class="nm">{e.get("label")} ({e.get("total",0)})</div>'
                  f'<div style="flex:1">{_status_bar_html(e)}</div>'
                  f'<div class="val" style="color:{_comp_color(comp)}">{"-" if comp is None else str(comp)+"%"}</div></div>')
    sec3 = f'<div class="card"><h2>조치 등급별 분포</h2>{erows}</div>'
    # 4) 추세
    sec4 = f'<div class="card"><h2>준수율 추세 (현재 노드 점검 이력순)</h2>{_trend_svg(mon.get("trend", []))}</div>'
    # 5) 노드별 비교
    nrows = ""
    for nd in sorted(mon.get("nodes", []), key=lambda x: (x.get("compliance") if x.get("compliance") is not None else -1), reverse=True):
        comp = nd.get("compliance")
        w = comp or 0
        nrows += (f'<div class="row"><div class="nm" style="{"font-weight:700;color:#2B5C8F" if nd.get("active") else ""}">{nd.get("name")}{" ●" if nd.get("active") else ""}</div>'
                  f'<div style="flex:1"><span style="display:flex;height:14px;border-radius:7px;overflow:hidden;background:#EEF2F6">'
                  f'<span style="display:inline-block;height:14px;width:{w}%;background:{_comp_color(comp)}"></span></span></div>'
                  f'<div class="val" style="color:{_comp_color(comp)}">{"미점검" if comp is None else str(comp)+"% (취약 "+str(nd.get("fail",0))+")"}</div></div>')
    sec5 = f'<div class="card"><h2>노드별 준수율 비교</h2>{nrows}</div>'
    return (f'<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8"><title>AISE 상세 보안 모니터링 — {node}</title>'
            f'<style>{_MON_CSS}</style></head><body>'
            f'<h1>AISE 상세 보안 모니터링</h1>'
            f'<div class="sub">현재 노드: {node}'
            + (f' ({mon.get("active_node_host")})' if mon.get("active_node_host") else '')
            + f' · 마지막 점검 시간: {last}</div>'
            f'{sec1}{sec2}{sec3}{sec4}{sec5}</body></html>')


# ============================ 2) 정책 보고서 MD (GitHub 콜백 형식) ============================
def kst_stamp(ts_utc):
    """UTC ISO → KST YYYYMMDD_HHMMSS (파일명용)."""
    from datetime import timedelta
    try:
        dt = datetime.strptime(ts_utc, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return (dt + timedelta(hours=9)).strftime("%Y%m%d_%H%M%S")
    except Exception:
        return (ts_utc or "").replace(":", "").replace("-", "").replace("T", "_").replace("Z", "")


def _kst(ts_utc):
    try:
        dt = datetime.strptime(ts_utc, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        from datetime import timedelta
        return (dt + timedelta(hours=9)).strftime("%Y-%m-%d %H:%M:%S KST")
    except Exception:
        return ts_utc


def build_policy_md(run_id, cmd_text, mode, run_type, results, before_map=None,
                    host="-", user="-", os_info="-",
                    inventory="동적 인벤토리(현재 연결 노드 --limit)", started="", finished="", filename=None,
                    scope=None, role_label="security-policy-2026 (전 도메인 다중 role)", domain_name="전체 도메인",
                    errored=None):
    apply_policy = (run_type == "remediation")
    ver = db.get_setting("active_policy_version", "-")
    if scope:
        results = [r for r in results if r["item_id"] in scope]
    after = {r["item_id"]: r for r in results}

    # 통계
    total = len(results)
    if apply_policy and before_map is not None:
        completed = sum(1 for r in results if before_map.get(r["item_id"]) == "pass")
        needed = sum(1 for r in results if before_map.get(r["item_id"]) == "fail")
        successful = sum(1 for r in results if before_map.get(r["item_id"]) == "fail" and r["status"] == "pass")
        failed = sum(1 for r in results if r["status"] == "fail")
    else:
        completed = sum(1 for r in results if r["status"] == "pass")
        needed = sum(1 for r in results if r["status"] in ("fail", "unknown"))

    L = []
    L += ["# 보안조치 결과 보고서", "", "## 1. 보고서 개요", "", "### 가. 보안조치 기본정보", "",
          "|항목|내용|", "|-|-|",
          f"|실행 시작시간|{_kst(started)}|",
          f"|실행 종료시간|{_kst(finished)}|",
          f"|조치 자동적용 여부|{str(apply_policy).lower()}|",
          f"|실행 대상|{host}|",
          f"|실행 방식|{inventory}|",
          f"|실행 사용자|{user}|",
          f"|대상 OS|{os_info}|",
          f"|정책 버전|{ver}|",
          f"|Ansible playbook|security-policy-2026.yml|",
          f"|실행 도메인|{domain_name}|",
          f"|실행 role 목록|{role_label}|",
          f"|보고서 파일명|{filename or ('REPORT.security-policy-2026.'+str(run_id)+'.md')}|",
          "", "### 나. 보안조치 통계", ""]
    if apply_policy:
        L += ["|총 검사 정책 수|조치 완료 정책 수|조치 필요 정책 수|조치 성공 정책 수|조치 실패 정책 수|",
              "|-|-|-|-|-|", f"|{total}|{completed}|{needed}|{successful}|{failed}|"]
    else:
        L += ["|총 검사 정책 수|조치 완료 정책 수|조치 필요 정책 수|", "|-|-|-|",
              f"|{total}|{completed}|{needed}|"]
    # 실행 중 오류가 발생한 role/도메인 (있을 때만)
    if errored:
        L += ["", "### 다. 실행 중 오류가 발생한 role/도메인", "",
              "> 아래 role 실행 중 실패가 감지되었습니다. 도메인 격리(block/rescue)로 이후 도메인은 정상 계속되었습니다.", "",
              "|도메인|도메인명|오류 role|", "|-|-|-|"]
        for e in errored:
            L.append(f"|{e['domain']}|{e['domain_name']}|{e['role']}|")
    # ---- 2. 정책 별 세부현황 : 도메인(role)별 하위 섹션(가./나./…)으로 분리 ----
    from .catalog import DOMAINS, DOMAIN_BY_KEY
    STC_KO = {"pass": "양호", "fail": "취약", "unknown": "진단불가", "unchecked": "점검전", "na": "대상아님"}
    by_dom = {}
    for r in results:
        dk = CATALOG_BY_ID.get(r["item_id"], {}).get("domain", "OS")
        by_dom.setdefault(dk, []).append(r)
    order = [d["key"] for d in DOMAINS if d["key"] in by_dom] or list(by_dom.keys())
    KOR = "가나다라마바사아자차카타파하"
    L += ["", "## 2. 정책 별 세부현황", ""]
    if not order:
        L += ["_판정된 항목이 없습니다._", ""]
    for i, dk in enumerate(order):
        dm = DOMAIN_BY_KEY.get(dk, {})
        role = (dm.get("role") or dk)
        dname = dm.get("name", dk)
        label = KOR[i] if i < len(KOR) else str(i + 1)
        rows = by_dom[dk]
        c_pass = sum(1 for r in rows if r["status"] == "pass")
        c_fail = sum(1 for r in rows if r["status"] == "fail")
        c_unk = sum(1 for r in rows if r["status"] == "unknown")
        L += [f"### {label}. {role} — {dname}  ",
              f"양호 {c_pass} · 취약 {c_fail} · 진단불가 {c_unk} / 총 {len(rows)}", "",
              "|조치항목 이름|조치 대상여부(true/false)|정책 적용결과(true/false)|판정|", "|-|-|-|-|"]
        for r in rows:
            c = CATALOG_BY_ID.get(r["item_id"], {})
            name = f"{c.get('title', r['item_id'])} [{r['item_id']}]"
            if apply_policy and before_map is not None:
                target = before_map.get(r["item_id"]) == "fail"
                applied = target and r["status"] == "pass"
            else:
                target = r["status"] in ("fail", "unknown")
                applied = False
            L.append(f"|{name}|{str(target).lower()}|{str(applied).lower()}|{STC_KO.get(r['status'], r['status'])}|")
        L += [""]
    L += ["", f"> 실행 명령: `{cmd_text}` · 정책 버전: {ver}", ""]
    return "\n".join(L)


def md_to_html(md):
    """간단 Markdown(표) → HTML 렌더 (외부 의존 없이)."""
    out = []
    in_table = False
    for line in md.splitlines():
        s = line.rstrip()
        if s.startswith("|"):
            cells = [c.strip() for c in s.strip("|").split("|")]
            if set("".join(cells)) <= set("-: "):
                continue  # 구분선
            tag = "td"
            if not in_table:
                out.append('<table style="border-collapse:collapse;width:100%;margin:8px 0">'); in_table = True
                tag = "th"
            style = "border:1px solid #E4EAF1;padding:6px 10px;font-size:13px;text-align:left" + \
                    (";background:#F6F8FA;color:#64748B" if tag == "th" else "")
            out.append("<tr>" + "".join(f'<{tag} style="{style}">{c}</{tag}>' for c in cells) + "</tr>")
        else:
            if in_table:
                out.append("</table>"); in_table = False
            if s.startswith("# "):
                out.append(f'<h1 style="color:#2B5C8F">{s[2:]}</h1>')
            elif s.startswith("## "):
                out.append(f'<h2 style="color:#2B5C8F">{s[3:]}</h2>')
            elif s.startswith("### "):
                out.append(f'<h3>{s[4:]}</h3>')
            elif s.startswith("> "):
                out.append(f'<blockquote style="color:#64748B;border-left:3px solid #E4EAF1;padding-left:10px">{s[2:]}</blockquote>')
            elif s:
                out.append(f"<p>{s}</p>")
    if in_table:
        out.append("</table>")
    return f'<div style="font-family:\'Noto Sans KR\',sans-serif;color:#1E2B3C;padding:24px;max-width:900px;margin:auto">' + "\n".join(out) + "</div>"
