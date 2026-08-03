# AISE Security Console

**Aolda 인프라 통합 보안 컴플라이언스·자동화 웹 콘솔** — 웹에서 **점검(Audit)** 과 **조치(Remediation)** 를 클릭으로 수행하고, 결과를 **보고서**로 확인합니다. **9개 도메인**(공통 OS · 네트워크 · KVM · Ceph · Storage · OpenStack · DB · Docker · Kubernetes)을 마스터 플레이북 `security-policy-2026.yml`로 오케스트레이션하며, **실제(real) Ansible/SSH 실행**을 기반으로 합니다.

> "Security as Code" — 사람의 기억이 아니라 코드가 규정 준수를 강제합니다. 점검으로 구성 표류(drift)를 탐지하고, 조치로 안전 기본값을 강제 복구합니다.

---

## 목차
- [주요 기능](#주요-기능)
- [아키텍처](#아키텍처)
- [빠른 시작](#빠른-시작-docker)
- [조치 role 레포(ansible/) 준비](#조치-role-레포ansible-준비)
- [환경변수](#환경변수)
- [디렉토리 구조](#디렉토리-구조)
- [정책 팩(2026)](#정책-팩2026)
- [보안](#보안)
- [초기 상태 · 데이터](#초기-상태--데이터)
- [문서](#문서)

---

## 주요 기능

- **점검(Audit)**: OS 프로브 + 도메인별 개별 CLI + 마스터 플레이북 dry-run으로 132개 항목을 읽기 전용 판정(양호/취약/진단불가).
- **조치(Remediation)**: 검증된 Ansible role로 취약 설정을 안전값으로 강제 적용 후 자동 재점검.
- **노드 관리**: 노드 그룹 자유 추가/삭제, 도메인별 배정, **연결 상태 3단계**(점검 안 됨/연결 확인/연결 실패), 신규 등록 시 연결 테스트 강제, 자격증명 암호화 보관.
- **동적 인벤토리**: 노드 레지스트리에서 인벤토리를 자동 생성(`--limit`으로 현재 노드에만 실행).
- **도메인 격리**: `block/rescue`로 한 도메인이 실패해도 다음 도메인이 계속 실행. 오류 발생 role/도메인을 콘솔·보고서에 명시.
- **보고서 3종**: 요약(HTML) · 정책(Markdown) · 상세 모니터링(**서버 렌더 PDF**). 모든 시각 KST.
- **모니터링 시각화**: 도넛·도메인별·조치등급별·준수율 추세·노드별 비교.
- **정책 팩 버전 관리**: 정의서·플레이북 인제스트 → diff → 전환(관리자 게이트).
- **실행 제어**: 실행 락(동시 1개), 실행 중지, 연결 상태 게이트, 도메인 존재 사전 확인.

---

## 아키텍처

```
[브라우저] ──HTTPS──▶ [AISE 콘솔 = Ansible Control Node]
                          Starlette + uvicorn · SQLite · SSE
                          │
                          ├─ ansible-playbook ──SSH──▶ [대상 노드]
                          └─ audit_probe.sh / 개별 CLI ─▶ [대상 노드]

ansible/                = aolda-aise-sac 레포(조치 role, 드롭인·런타임 clone)
backend/ansible_assets/ = 콘솔 소유 자산(마스터 플레이북·프로브·인벤토리 템플릿)
```

콘솔은 role의 **이름·태그·변수 계약**에만 의존합니다 → **role 구현이 바뀌어도 콘솔은 그대로 동작**합니다.

---

## 빠른 시작 (Docker)

```bash
docker compose up -d --build
# 접속: https://<호스트>:8000   (자체서명 → 브라우저 '고급 → 계속')
```

- 이미지에 Python · Ansible · sshpass · WeasyPrint(PDF) · CJK 폰트가 포함됩니다.
- 데이터(SQLite·암호키·생성 인벤토리·로그)는 `./backend/data` 볼륨에 영속화됩니다.

로컬 실행(개발):
```bash
pip install -r backend/requirements.txt
./setup_ansible.sh          # ansible/ 레포 준비
cd backend && AISE_MODE=real python3 -m uvicorn app.main:app --host 0.0.0.0 --port 8000
```

---

## 조치 role 레포(ansible/) 준비

`ansible/` 디렉토리는 **이 저장소에 포함되지 않습니다**(`.gitignore`). 조치 role은 별도 레포에서 가져옵니다.

```bash
./setup_ansible.sh          # https://github.com/Aolda/aolda-aise-sac.git → ansible/ 로 clone/pull
```

- Docker 진입점(`docker-entrypoint.sh`)이 `ansible/roles`가 없으면 자동 clone을 시도합니다.
- private 레포면 마운트: `-v /host/aolda-aise-sac:/app/ansible` (compose에 예시 주석).
- 레포/브랜치는 `AISE_SAC_REPO` / `AISE_SAC_BRANCH`로 변경.

---

## 환경변수

| 변수 | 기본값 | 설명 |
|------|--------|------|
| `PORT` | 8000 | 서비스 포트 |
| `AISE_MODE` | real | 실행 모드(real 고정) |
| `AISE_HTTPS` | true | HTTPS(자체서명) on/off |
| `AISE_ADMIN_PW` | aolda-admin | 최초 관리자 패스워드 — **배포 시 반드시 변경** |
| `AISE_SAC_REPO` | Aolda/aolda-aise-sac | 조치 role 레포 URL |
| `AISE_SAC_BRANCH` | main | 레포 브랜치 |
| `AISE_CONTROL_HOST` / `AISE_CONTROL_USER` | (빈값) | 계정 화면의 Control Node 주소·계정. **자동 감지되지 않으므로 `AISE_CONTROL_HOST=<새 주소>`를 반드시 지정해야 해당 주소가 컨트롤 노드로 표시된다(미설정 시 `-`).** |
| `AISE_POLICY_VERSION` | 2026 | 기본 활성 정책 버전 |

---

## 디렉토리 구조

```
aolda-aise-webconsole/
├── Dockerfile · docker-compose.yml · docker-entrypoint.sh
├── setup_ansible.sh · run.sh
├── README.md
├── docs/                         # 문서(명세서·관리자/사용자 가이드 + 이미지)
├── frontend/
│   └── index.html                # 단일 파일 프론트엔드
└── backend/
    ├── requirements.txt
    ├── app/
    │   ├── main.py               # 라우팅(Starlette)
    │   ├── executor.py           # 점검/조치 엔진 · SSE · 도메인 격리
    │   ├── nodes.py              # 노드 레지스트리 · 동적 인벤토리 · 자격증명 암호화
    │   ├── database.py           # SQLite · 시드 · 노드그룹
    │   ├── reporting.py          # 보고서(요약HTML·정책MD·모니터링PDF)
    │   ├── policy.py             # 정책 팩 인제스트/전환
    │   ├── catalog.py            # 도메인·항목 카탈로그
    │   └── policy_packs/         # 2026.yaml / definition.md / playbook.yml / mapping.md
    └── ansible_assets/
        ├── security-policy-2026.yml   # 콘솔 소유 마스터 플레이북(9 play)
        ├── audit_probe.sh             # OS 점검 프로브
        └── inventory/                 # 인벤토리 템플릿(자격증명 없음)

# ansible/  ← 별도 레포(aolda-aise-sac). .gitignore 대상, 런타임 준비.
# backend/data/  ← 런타임 데이터(SQLite·키·로그). .gitignore 대상.
```

---

## 정책 팩(2026)

점검 항목·기준값은 **정책 팩**으로 관리됩니다(코드 수정 없이 교체 가능). 2026 팩이 기본 활성이며 4개 파일로 구성됩니다: `2026.yaml`(카탈로그) · `2026.definition.md`(정의서) · `2026.playbook.yml`(기준값) · `2026.mapping.md`(매칭표). 갱신·생성 방법은 [관리자 가이드](docs/02_AdministratorGuide.md) 참고.

---

## 보안

- **자격증명**: SSH 키 우선. 패스워드는 Fernet로 at-rest 암호화(`backend/data/secret.key`), 화면·API·인벤토리에 절대 재노출하지 않습니다.
- **관리자 게이트**: 정책 전환/삭제 등은 관리자 패스워드로 보호. 최초값은 `AISE_ADMIN_PW`(미지정 시 `aolda-admin`) — **공개 배포 전 반드시 변경**.
- **읽기 전용 점검**: 프로브·CLI 점검은 상태를 변경하지 않습니다. 변경은 검증된 Ansible role 조치에서만 발생.
- `allowed_ssh_ips` 등 접속 허용 대역은 운영망 기준값(`10.110.0.0/16`, `10.113.0.0/16`)만 포함합니다.

---

## 초기 상태 · 데이터

- 배포 직후 대역 정리문서 기준 노드가 **계정 admin·패스워드 빈값**으로 시드됩니다. [노드 관리]에서 실제 자격증명을 입력하고 연결 테스트로 `연결 확인` 상태를 만든 뒤 사용하세요.
- 실행 이력·결과는 처음엔 비어 있습니다(clean slate). 모든 상태는 `backend/data/`에 저장되며 백업/초기화가 쉽습니다.

---

## 문서

- [명세서](docs/01_specification.md) — 전체 기능·로직·옵션별 동작
- [관리자 가이드](docs/02_AdministratorGuide.md) — 정책 업데이트·형식·배포/운영
- [사용자 가이드](docs/03_UserGuide.md) — 화면별 사용법(그림 포함)
