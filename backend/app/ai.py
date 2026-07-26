# -*- coding: utf-8 -*-
"""
AI 권장 조치 추천 — 구현(자동 조치 role)이 없는 정책 항목에 대해 권장 조치 명령/절차를 제안한다.
- ANTHROPIC_API_KEY 가 설정돼 있으면 Claude로 생성.
- 없으면(오프라인/데모) 항목 메타데이터 기반의 규칙형 추천을 반환.
반환은 항상 { source, summary, commands[], note } 형태.
"""
import os
import json
import urllib.request

MODEL = os.environ.get("AISE_AI_MODEL", "claude-3-5-sonnet-20241022")


def _rule_based(item):
    """오프라인 규칙형 추천 — 항목 메타로 안전한 권장안을 구성."""
    dom = item.get("domain_name", item.get("domain", ""))
    tag = None
    # 도메인 태그 추정
    dom_tag = {"공통 OS": "os", "네트워크 장비": "network", "KVM 가상화": "kvm",
               "Ceph 스토리지": "ceph", "OpenStack": "openstack", "OpenStack DB": "db",
               "Docker": "docker", "Kubernetes": "k8s", "Storage 노드": "storage"}
    tag = dom_tag.get(dom, "os")
    try:
        from . import nodes as _nodes
        _an = _nodes.get_active_node()
        node = _an["name"] if _an else "<노드>"
    except Exception:
        node = "<노드>"
    cmds = [
        f"# 1) 무변경 점검(dry-run)으로 위반 여부 확인 (현재 연결된 노드 대상)",
        f"ansible-playbook security-policy-2026.yml --limit {node} --tags {tag} -e \"apply_policy=false\"",
        f"# 2) 확인 후 조치 적용(해당 도메인 role만, 해당 노드에만 실행)",
        f"ansible-playbook security-policy-2026.yml --limit {node} --tags {tag} -e \"apply_policy=true\"",
    ]
    if item.get("check_command") and not item["check_command"].startswith("ansible-playbook"):
        cmds = [f"# 현재 상태 점검(read-only)", item["check_command"], ""] + cmds
    summary = (f"[{item.get('reference', item.get('id'))}] {item.get('title','')} — "
               f"'{item.get('requirement','')}' 기준을 충족하도록 {dom} 도메인 role({item.get('script_path','')})로 조치하는 것을 권장합니다. "
               f"운영 영향이 큰 항목은 반드시 --check --diff 로 사전 확인 후 적용하세요.")
    return {"source": "rule-based", "summary": summary, "commands": cmds,
            "note": "ANTHROPIC_API_KEY 설정 시 AI가 항목별 맞춤 명령을 생성합니다."}


def recommend(item):
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        return _rule_based(item)
    prompt = (
        "너는 리눅스/클라우드 인프라 보안 자동화 전문가야. 아래 보안 점검 항목에 대해 "
        "실무자가 바로 쓸 수 있는 '권장 조치 명령어와 절차'를 제안해줘. 파괴적 작업은 사전 점검(--check/dry-run)을 "
        "먼저 안내하고, read-only 점검 명령과 조치 명령을 구분해줘. 한국어로.\n\n"
        f"항목ID: {item.get('id')}\n제목: {item.get('title')}\n도메인: {item.get('domain_name')}\n"
        f"보안 요구사항: {item.get('requirement')}\n설명: {item.get('description')}\n"
        f"점검 기준: {item.get('expected')}\n조치 role 경로: {item.get('script_path')}\n\n"
        "JSON으로만 답해: {\"summary\": \"...\", \"commands\": [\"...\"], \"note\": \"...\"}"
    )
    body = json.dumps({
        "model": MODEL, "max_tokens": 800,
        "messages": [{"role": "user", "content": prompt}],
    }).encode()
    req = urllib.request.Request(
        "https://api.anthropic.com/v1/messages", data=body,
        headers={"content-type": "application/json", "x-api-key": key,
                 "anthropic-version": "2023-06-01"})
    try:
        with urllib.request.urlopen(req, timeout=40) as r:
            data = json.loads(r.read())
        text = data["content"][0]["text"]
        # JSON 블록 추출
        s = text[text.find("{"): text.rfind("}") + 1]
        obj = json.loads(s)
        obj["source"] = "claude"
        obj.setdefault("commands", [])
        return obj
    except Exception as e:
        out = _rule_based(item)
        out["note"] = f"AI 호출 실패로 규칙형 추천을 제공합니다: {e}"
        return out
