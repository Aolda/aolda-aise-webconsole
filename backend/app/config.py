# -*- coding: utf-8 -*-
import os
from pathlib import Path

# 프로젝트 루트 (aise-web-console/)
BASE_DIR = Path(__file__).resolve().parents[2]

# ── ansible/ = aolda-aise-sac 레포 (드롭인, .gitignore 대상) ──
# 콘솔은 이 디렉토리를 참조·실행만 하며, GitHub push 시 제외된다.
# 레포 업데이트: setup_ansible.sh 로 git clone/pull.
SAC_DIR = Path(os.environ.get("AISE_SAC_DIR", str(BASE_DIR / "ansible")))
ANSIBLE_DIR = SAC_DIR  # ansible 실행 cwd (roles_path/콜백)
ROLES_PATH = str(SAC_DIR / "roles")
CALLBACK_PLUGINS = str(SAC_DIR / "plugins" / "callback")

# ── 콘솔 전용 ansible 자산 (콘솔 repo에 커밋, 레포 교체와 무관) ──
# 마스터 플레이북: 콘솔 소유 security-policy-2026.yml (전 도메인 오케스트레이션, roles는 레포 참조)
ASSETS_DIR = BASE_DIR / "backend" / "ansible_assets"
MASTER_PLAYBOOK = str(ASSETS_DIR / "security-policy-2026.yml")
INVENTORY = str(ASSETS_DIR / "inventory" / "security-policy-2026.ini")
AUDIT_PROBE = str(ASSETS_DIR / "audit_probe.sh")

# 데이터 저장 경로
DATA_DIR = BASE_DIR / "backend" / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = str(DATA_DIR / "aise.db")
LOG_DIR = DATA_DIR / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)

# 실행 모드: 'mock'(시뮬레이션, 인프라 없이 데모) 또는 'real'(실제 ansible 실행)
# real 전용. (mock 모드 폐지 — 항상 실제 Ansible 실행)
EXECUTION_MODE = "real"

# 활성 정책 팩 기본 버전 (DB settings에 저장, ingest로 전환 가능)
DEFAULT_POLICY_VERSION = os.environ.get("AISE_POLICY_VERSION", "2026")

# 자격증명 암호화 키 (Fernet). 파일이 없으면 생성(0600). 실서버는 Ansible Vault로 교체 가능.
SECRET_KEY_FILE = DATA_DIR / "secret.key"

# 동적 인벤토리 생성 위치 (노드 레지스트리 → real 실행 시 사용, 활성 노드 1개 + 크리덴셜, 0600)
GENERATED_INVENTORY = str(DATA_DIR / "inventory.generated.ini")
# 통합 인프라 인벤토리(모든 노드 · 배정 도메인 그룹 · 시크릿 제외) — 노드 변경 시 자동 갱신
INFRA_INVENTORY = str(DATA_DIR / "aolda-infra-2026.ini")

# 기본 대상 노드 표기(노드 레지스트리가 비어 있을 때만 사용되는 폴백 라벨).
# 실제 대상은 콘솔 [노드 관리]에서 등록한 노드로 동적 결정된다.
TARGET_NODE = {"name": os.environ.get("AISE_TARGET_NAME", "(노드 미선택)"),
               "host": os.environ.get("AISE_TARGET_HOST", ""),
               "group": "operation_servers", "os": ""}
# 컨트롤 노드(콘솔이 실행되는 Ansible Control Node) 표기 — 환경변수로 지정.
CONTROL_NODE = {"host": os.environ.get("AISE_CONTROL_HOST", ""),
                "user": os.environ.get("AISE_CONTROL_USER", "")}
