# AISE Security Console — 관리자 가이드

> 대상: 정책을 갱신하고 콘솔을 운영하는 **보안 관리자**
> 핵심: **정책 정의서 · 플레이북 · 매칭표**의 형식과, 새 버전을 **동일 구조로 만드는 방법**을 아주 상세히 설명한다.

---

## 1. 정책 팩(policy pack) 개념

콘솔의 "무엇을 점검/조치하는가"는 코드가 아니라 **정책 팩** 파일로 정의된다. 팩을 갈아끼우면 콘솔의 점검 항목·기준값이 통째로 바뀐다. 팩은 버전 문자열(예: `2026`)로 식별되며, 4개 파일로 구성된다.

경로: `backend/app/policy_packs/`

| 파일 | 역할 | 콘솔이 파싱? |
|------|------|--------------|
| `<버전>.yaml` | **카탈로그** — 콘솔이 실제로 읽는 항목 데이터(자동 생성) | ✅ (런타임 소스) |
| `<버전>.definition.md` | **정책 정의서** — 사람이 작성하는 항목표(인제스트 입력) | ✅ (인제스트가 파싱) |
| `<버전>.playbook.yml` | **마스터 플레이북 뷰** — 도메인별 기준값(vars) | ✅ (기준값 파싱) |
| `<버전>.mapping.md` | **매칭표** — 항목↔role↔tag 사람용 문서 | ❌ (열람용) |

> `<버전>.yaml`은 인제스트 시 정의서+플레이북으로부터 **자동 생성**된다. 관리자가 직접 손대는 파일은 **정의서(definition.md)** 와 **플레이북(playbook.yml)** 이다.

---

## 2. 파일 형식 (그대로 따라야 하는 규격)

### 2.1 정책 정의서 `<버전>.definition.md`

인제스트 파서가 **표의 각 행**을 항목으로 읽는다. 규칙:

- 항목 코드는 반드시 **`도메인-분류-일련`** 형식: 대문자 도메인, 대문자 분류, 2자리 숫자. 정규식 `^[A-Z0-9]{2,}-[A-Z]+-\d{2}$`.
  - 예) `OS-ACC-01`, `CEPH-KEY-02`, `K8S-ACC-01`
- 코드는 표 **첫 번째 셀**에 백틱으로 감싸 적는다: `` `OS-ACC-01` ``.
- 표 형식(헤더 순서는 자유지만 1열=코드, 2열=항목명 권장):

```markdown
## OS · 공통 OS (33개 항목)

| 코드 | 점검 항목 | 적용값 | 조치등급 | 값수정 | 분류 |
|---|---|---|---|---|---|
| `OS-ACC-01` | root 계정 원격 접속 제한 | PermitRootLogin no | 🟢 강제 | 🔧 가능 | 계정·인증 |
| `OS-FILE-02` | /etc/shadow 소유자·권한 | /etc/shadow <=640 root | 🟢 강제 | 🔒 고정 | 파일·권한 |
```

**조치등급(enforce)은 행의 키워드로 자동 판정**된다:

| 행에 포함된 문자열 | 판정 등급 |
|---|---|
| `게이트` 또는 `🔒` | `gate` (기본 비활성) |
| `점검만` 또는 `🔍` | `audit` (자동조치 없음) |
| 그 외(예: `🟢 강제`) | `full` (강제) |
| `🔧` 또는 `값 조정` 포함 | `configurable=true` (값 조정 가이드) |

> 코드의 `분류`(가운데 토큰)는 자동으로 한글 라벨이 붙는다: ACC=계정·인증, FILE=파일·권한, KEY=키·시크릿, SVC=서비스·세션, SYS=시스템 기반, COM=통신·방화벽·TLS, LOG=로깅·감사, PAT=패치 관리.

**항목의 점검 CLI/조치 스크립트 승계**: 이미 활성 팩에 존재하는 코드는 기존 팩의 `check_command`·`remediation` 등 점검 필드를 **자동 승계**한다. 새 코드는 점검 CLI 없이 스캐폴드로 생성되며(진단불가로 표시), 실제 점검이 되려면 해당 도메인 role/프로브가 그 코드를 다뤄야 한다.

(선택) 조항 헤더도 인식된다: `### A.1.1 계정 및 인증 보안 정책` + `**근거** — …` + `**적용 등급** — …`.

### 2.2 마스터 플레이북 `<버전>.playbook.yml`

도메인별 **기준값(vars)** 을 담는다. 각 play는 하나의 도메인이며 `hosts:`는 그 도메인의 Ansible 그룹, `tags:`는 도메인 태그다.

```yaml
- name: '[OS] 공통 OS·호스트 방화벽 보안 정책'
  hosts: os_nodes           # 도메인 Ansible 그룹
  become: true
  tags: [os, firewall]      # 도메인 태그(--tags 로 선택 실행)
  vars:
    apply_policy: false     # true 면 실제 조치
    sshd_permit_root_login: 'no'   # 정의서 기준값과 글자 단위 일치
    os_pass_max_days: 90
    # 🔒 게이트 항목은 enable_*/*_confirmed 가 기본 false (이중 잠금)
  # roles: 는 콘솔 소유 마스터 플레이북(security-policy-2026.yml)이 담당
```

> 이 파일은 정책 팩의 **기준값 뷰**다. 실제 실행에 쓰이는 파일은 콘솔 소유의 `backend/ansible_assets/security-policy-2026.yml`이며, 두 파일의 도메인/tag/vars 구조는 동일하게 유지한다.

### 2.3 매칭표 `<버전>.mapping.md`

항목 코드 → role·tag·노드그룹·조치등급을 한눈에 보는 **사람용 문서**(파서가 읽지 않음). 형식:

```markdown
## OS · 공통 OS (33)

- **Role**: `os-security` · **Tag**: `os` · **노드그룹**: `os_nodes`

| 코드 | 항목 | 분류 | Role | Tag | 조치등급 | 값수정 |
|---|---|---|---|---|---|---|
| `OS-ACC-01` | root 계정 원격 접속 제한 | 계정·인증 | os-security | os | 🟢 강제 | 🔧 가능 |
```

---

## 3. 정책 업데이트 방법 (실전)

### 방법 A — 콘솔 UI 인제스트 (권장)

1. **정의서(md)와 플레이북(yml) 준비**: 위 2.1·2.2 형식에 맞춰 작성.
2. 콘솔 **[정책 관리]** → **새 정책 팩 인제스트** 영역에서 정의서(.md)·플레이북(.yml) 업로드하고 새 버전명 입력.
3. 콘솔이 두 파일을 파싱해 `<버전>.yaml` 후보를 만들고 **변경 diff**(추가/삭제/변경 항목)를 보여준다.
4. diff 확인 후 **적용**. → 팩이 저장되고 카탈로그가 갱신된다.
5. **[정책 관리] → 활성 정책 버전 → 전환(관리자)**: 관리자 패스워드 입력 후 활성 버전 변경.

> 인제스트/전환/삭제는 `POST /api/policy/ingest`, `/api/policy/switch`, `/api/policy/delete`로도 가능하다.

### 방법 B — 파일 직접 배치

`backend/app/policy_packs/`에 `<버전>.definition.md`·`<버전>.playbook.yml`(+선택 `<버전>.mapping.md`)을 넣고 콘솔에서 인제스트하면 `<버전>.yaml`이 생성된다. `<버전>.yaml`을 직접 편집하는 것은 권장하지 않는다(정의서를 진실 원천으로 유지).

---

## 4. "동일 구조"를 새로 만드는 법 — 단계별

### 4.1 기존 도메인에 **새 항목** 추가

1. `definition.md`의 해당 도메인 표에 새 행 추가:
   `| \`DKR-ACC-07\` | 새 점검 항목 | 기준값 | 🟢 강제 | 🔧 가능 | 계정·인증 |`
2. 실제 점검이 되게 하려면 둘 중 하나:
   - 그 항목의 `check_command`(개별 CLI)를 카탈로그가 갖도록 하거나(비-OS),
   - 해당 도메인 role(`docker-security`)의 태스크가 그 코드를 다루도록 한다.
3. `mapping.md`에도 같은 행을 추가(문서 일관성).
4. 인제스트 → diff에 "추가됨"으로 표시 → 적용 → 전환.

### 4.2 **새 도메인** 추가 (예: `MSG` 메시지큐)

1. **role 준비**: `ansible/roles/`(aolda-aise-sac 레포)에 새 role 디렉토리 생성(예: `mq-security`).
2. **마스터 플레이북**(`backend/ansible_assets/security-policy-2026.yml`)에 play 추가:
   ```yaml
   - name: '[MSG] 메시지큐 보안 정책'
     hosts: mq_nodes
     tags: [mq]
     tasks:
       - name: "도메인 격리 실행(실패해도 다음 도메인 계속)"
         block:
           - ansible.builtin.import_role: { name: mq-security }
         rescue:
           - ansible.builtin.debug: { msg: "[격리] 계속 진행" }
           - meta: clear_host_errors
   ```
3. **카탈로그 도메인 매핑**(`backend/app/catalog.py`의 DOMAINS)에 `MSG` 도메인 추가: `key/name/tag/node_group/role`.
4. **executor의 ROLE_DOMAIN**(`backend/app/executor.py`)에 `"mq-security": "MSG"` 추가(오류 role 명시용).
5. `definition.md`·`mapping.md`에 `MSG-*` 항목표 추가 → 인제스트.
6. 노드 관리에서 노드에 `MSG` 도메인 배정 → 동적 인벤토리 `mq_nodes` 그룹 자동 생성.

### 4.3 기준값(임계치) 변경 (예: 패스워드 최소 길이 8→12)

1. `definition.md`의 `OS-ACC-05` 행 `적용값`을 `minlen >= 12`로 수정.
2. `playbook.yml`의 OS play `vars: pam_pwquality_minlen: 12`로 수정.
3. `backend/ansible_assets/security-policy-2026.yml`도 동일하게 수정.
4. 인제스트 → 전환.

---

## 5. ansible/ 레포(조치 role)와의 관계 — **이름 계약**

콘솔은 role의 **내부 구현이 아니라 이름·태그·변수 계약**에만 의존한다. 따라서:

- ✅ **role의 태스크 구현이 바뀌어도 콘솔은 영향 없음.** (조치 방식·명령이 바뀌어도 무방)
- ⚠ role **디렉토리 이름**, 도메인 **태그**, `apply_policy`/게이트 **변수 이름**을 바꾸면 마스터 플레이북과 `ROLE_DOMAIN` 매핑을 함께 갱신해야 한다.

현재 계약된 role 이름(15개): `os-security`, `os_firewall`, `network_hardening`, `kvm-account-audit`, `ceph-security-baseline`, `storage-security-baseline`, `keystone-security`, `nova-security`, `neutron-security`, `cinder-security`, `glance-security`, `horizon-security`, `db-security`, `docker-security`, `k8s-security`.

**레포 업데이트 절차**:
```bash
./setup_ansible.sh        # aolda-aise-sac 를 ansible/ 로 clone/pull
# 또는 컨테이너 진입점이 자동 clone (docker-entrypoint.sh)
```
- 기본 레포: `https://github.com/Aolda/aolda-aise-sac.git` (환경변수 `AISE_SAC_REPO`/`AISE_SAC_BRANCH`로 변경).
- private 레포면 `docker run -v /host/aolda-aise-sac:/app/ansible ...` 로 마운트.

---

## 6. 배포 · 운영

### 6.1 실행 (Docker)

```bash
docker compose up -d --build      # 빌드 + 기동
# 접속: https://<호스트>:8000  (자체서명 인증서 → 브라우저 '고급→계속')
```

### 6.2 주요 환경변수

| 변수 | 기본값 | 설명 |
|------|--------|------|
| `PORT` | 8000 | 서비스 포트 |
| `AISE_MODE` | real | 실행 모드(real 고정) |
| `AISE_HTTPS` | true | HTTPS(자체서명) on/off |
| `AISE_ADMIN_PW` | aolda-admin | **최초 관리자 패스워드(배포 시 반드시 변경)** |
| `AISE_SAC_REPO` | Aolda/aolda-aise-sac | 조치 role 레포 |
| `AISE_SAC_BRANCH` | main | 레포 브랜치 |
| `AISE_CONTROL_HOST`/`AISE_CONTROL_USER` | (빈값) | 컨트롤 노드 표기(계정 화면) |

### 6.3 관리자 패스워드 변경

콘솔 **[프로필/관리자]** 에서 현재 패스워드로 인증 후 변경(`POST /api/admin/password`). 최초값은 `AISE_ADMIN_PW` 환경변수로 주입한다. **공개 배포 전 반드시 변경**할 것.

### 6.4 데이터 백업 / 초기화

- 모든 상태는 `backend/data/`(SQLite `aise.db`, `secret.key`, 생성 인벤토리, 로그)에 있고 호스트 볼륨으로 영속화된다.
- **백업**: `backend/data/` 폴더 복사.
- **초기화**(실행 이력·결과 전체 삭제): 컨테이너 정지 후 `backend/data/aise.db` 삭제하고 재기동하면 노드 시드부터 새로 생성된다. (⚠ `secret.key`를 함께 지우면 기존 암호화 자격증명 복호화 불가 → 노드 자격증명 재입력 필요)

### 6.5 노드 초기 상태

배포 직후 콘솔에는 대역 정리문서 기준 노드(operation/backup/test/network 그룹)가 **계정 admin·패스워드 빈값**으로 시드된다. 관리자는 [노드 관리]에서 각 노드의 실제 자격증명을 입력하고 **연결 테스트로 `연결 확인` 상태**로 만든 뒤 점검/조치를 실행한다.
