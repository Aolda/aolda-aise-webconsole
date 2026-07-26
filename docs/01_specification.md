# AISE Security Console — 기능 명세서

> Aolda 인프라 통합 보안 컴플라이언스·자동화 콘솔
> 본 문서는 콘솔이 **어떤 로직으로 동작하는지**, **어떤 옵션을 선택하면 어떻게 동작하는지**를 기능 단위로 서술합니다.

---

## 1. 개요

AISE Security Console은 Aolda 인프라(OS·네트워크·가상화·스토리지·클라우드 네이티브)의 보안 취약점을 **2026 통합 보안정책 정의서**를 기준으로 **점검(Audit)** 하고, **Ansible IaC**로 **조치(Remediation)** 하는 웹 콘솔이다. 모든 실행은 시뮬레이션이 아닌 **실제(real) Ansible/SSH 실행**이다.

### 1.1 아키텍처

```
[브라우저]  ──HTTPS──▶  [AISE 콘솔 컨테이너 (Ansible Control Node)]
                              │  Starlette + uvicorn (backend/app)
                              │  SQLite (backend/data/aise.db)
                              │  프론트엔드 정적 서빙 (frontend/index.html)
                              │
                              ├─ ansible-playbook ──SSH──▶ [대상 노드들]
                              └─ audit_probe.sh / 개별 CLI ──SSH──▶ [대상 노드]

[ansible/ = aolda-aise-sac 레포]  ← 조치 role 원천 (드롭인, 런타임 clone/mount)
[backend/ansible_assets/]         ← 콘솔 소유 자산(마스터 플레이북·프로브·인벤토리 템플릿)
```

- **백엔드**: Python(Starlette+uvicorn), SQLite(표준 sqlite3), SSE 실시간 로그 스트리밍, Fernet 자격증명 암호화, PyYAML.
- **프론트엔드**: 단일 `frontend/index.html`(Tailwind CDN + 커스텀 CSS, FontAwesome, marked.js, 인라인 SVG 차트).
- **Ansible**: 콘솔이 소유한 마스터 플레이북 `security-policy-2026.yml`(9개 play), 조치 role은 `ansible/`(외부 레포)에서 참조.

### 1.2 실행 모드

- `AISE_MODE=real` 고정(데모/mock 모드 폐지). 항상 실제 Ansible이 실행된다.
- `AISE_HTTPS=true`(기본): 컨테이너가 자체서명 인증서를 생성해 HTTPS로 기동. `false`면 HTTP.

---

## 2. 도메인 모델 (9개)

콘솔의 모든 점검·조치·보고서는 **도메인** 단위로 조직된다.

| 키 | 이름 | 태그(tag) | Ansible 그룹 | 조치 role |
|----|------|-----------|--------------|-----------|
| OS | 공통 OS | os | os_nodes | os-security, os_firewall |
| NET | 네트워크 장비 | network | network_devices | network_hardening |
| KVM | KVM 가상화 | kvm | compute_nodes | kvm-account-audit |
| CEPH | Ceph 스토리지 | ceph | ceph_nodes | ceph-security-baseline |
| STG | Storage | storage | storage_nodes | storage-security-baseline |
| OSP | OpenStack Core | openstack | openstack_nodes | keystone/nova/cinder/glance/neutron/horizon-security |
| DB | OpenStack DB | db | db_nodes | db-security |
| DKR | Docker | docker | docker_nodes | docker-security |
| K8S | Kubernetes | k8s | k8s_nodes | k8s-security |

- **태그**: `ansible-playbook --tags <tag>`로 특정 도메인만 실행할 때 사용.
- **Ansible 그룹**: 동적 인벤토리에서 해당 도메인이 배정된 노드가 자동 편성되는 그룹. 마스터 플레이북의 각 play `hosts:`가 이 그룹을 대상으로 한다.

정책 항목(2026 정책 기준 총 132항목)은 각각 하나의 도메인에 속하며, 항목 코드는 `<도메인>-<분류>-<일련>` 형식(예: `OS-ACC-01`, `CEPH-KEY-02`)이다.

---

## 3. 노드 관리

### 3.1 노드 레지스트리

노드는 `nodes` 테이블에 저장되며 필드는 그룹명·이름·호스트(IP)·SSH 계정·포트·인증방식·**배정 도메인(JSON)**·연결 상태이다.

- **인증방식**: `key`(SSH 개인키 경로, 권장) 또는 `password`(Fernet로 at-rest 암호화 저장, 화면·API에 절대 재노출 안 함).
- **배정 도메인(domains)**: 이 노드에서 점검/조치할 도메인 목록. **단일 진실 원천(single source of truth)** 으로, 동적 인벤토리 그룹·N/A 판정·준수율·보고서를 모두 구동한다.

### 3.2 노드 그룹

노드 그룹은 관리·표시용 분류(group_name)이다. 대역 정리문서 기준 기본값은 `operation_servers`, `backup_servers`, `test_servers`, `network_devices`이며, **노드 관리 화면에서 자유롭게 추가·삭제**할 수 있다(settings에 JSON 저장).

- 그룹 추가: 이름 입력 → `POST /api/node-groups`.
- 그룹 삭제: `DELETE /api/node-groups/{name}`. **사용 중인 노드가 있으면 삭제 불가(409)**.
- 노드 추가/수정 폼의 그룹 드롭다운은 이 목록을 읽는다(신규 그룹 즉시 반영).

### 3.3 연결 상태(health_status) — 3단계

| 상태 | 표시 | 의미 |
|------|------|------|
| `unchecked` | ⚠ 점검 안 됨(회색) | 아직 연결 확인 전 |
| `verified` | ✔ 연결 확인(초록) | 연결 테스트 성공 |
| `failed` | ✕ 연결 실패(빨강) | 연결 테스트 실패 |

동작 규칙:
- **신규 노드 등록 시 연결 테스트가 자동 강제**된다. 그 결과로 상태가 `verified`/`failed`로 정해진다.
- **노드 값을 수정하면 무조건 `unchecked`로 리셋**된다(자격증명·호스트 변경 시 재검증 필요).
- **점검·조치는 활성 노드가 `verified`일 때만 실행된다.** 아니면 "연결 상태가 확인되어야 수행 가능"하다는 안내 모달을 띄우고 실행을 차단한다(프론트+백엔드 이중 가드).

### 3.4 동적 인벤토리

콘솔은 정적 인벤토리를 쓰지 않고, 노드 레지스트리로부터 인벤토리를 **자동 생성**한다.

- `inventory.generated.ini`(0600): 실행 시점의 **활성 노드 1개 + 복호화된 자격증명**. `--limit <노드>`로 해당 노드에만 실행.
- `aolda-infra-2026.ini`: 모든 노드를 **배정 도메인 그룹**에만 편성한 통합 인벤토리(시크릿 미포함). 노드 추가/수정/삭제 시 자동 갱신. [노드 관리 → 통합 인벤토리]에서 열람 가능.

---

## 4. 점검(Audit) 로직

점검은 대상 노드의 실제 상태를 **읽기 전용**으로 판정한다. 세 경로를 결합한다.

1. **OS 프로브(`audit_probe.sh`)**: 33개 OS 항목을 한 번의 스크립트 실행으로 판정.
2. **비-OS 개별 CLI 일괄**: OS 이외 도메인 항목은 각 항목 고유의 `check_command`를 대상 노드에서 실행, 종료코드로 판정(한 번의 ansible 호출에 배치, `AISE::<id>::<rc>` 마커).
3. **마스터 플레이북 dry-run(check 모드)**: `-e "apply_policy=false"`로 변경 없이 실행하여 정책 보고서(md)를 생성. 판정 자체는 1·2가 담당하므로 플레이북 실패가 판정에 영향을 주지 않는다.

### 4.1 판정 계약(verdict)

개별 CLI의 종료코드 → 판정:

| 종료코드 | 판정 | 표시 |
|----------|------|------|
| 0 | pass | 양호(초록) |
| 1 | fail | 취약(빨강) |
| 2 / 126 / 127 / (무응답) | unknown | 진단불가(주황) |

- 명령 마지막의 `exit N`이 RC 마커를 삼키지 않도록 base64 서브셸 래핑을 사용한다.
- `na`(대상 아님)는 노드에 해당 도메인이 배정되지 않은 항목의 상태로, 판정 대상에서 제외된다.

### 4.2 실행 범위

- **전체 점검**: 활성 노드의 배정 도메인 전 항목.
- **도메인 점검**: 특정 도메인만(`--tags <tag>`).
- **개별 항목 점검**: 항목 1개만. 비-OS 항목은 그 항목 고유 CLI를 실행해 판정.

### 4.3 도메인 존재 사전 확인(preflight)

점검/조치 실행 직전, 대상 노드에 해당 도메인 서비스가 실제 존재하는지 감지(`ceph` 바이너리, `/etc/keystone`, `mysql` 등)한다. 존재가 확인되지 않으면 "○○ 도메인이 존재한다고 확인되지 않습니다. 계속 진행하시겠습니까?" 확인 창을 띄운다.

---

## 5. 조치(Remediation) 로직

조치는 마스터 플레이북을 `-e "apply_policy=true"`로 실행해 대상 노드의 설정을 실제로 변경한다.

- **범위**: 전체 / 도메인(`--tags`) / 개별 항목(`--tags <item_tag>`).
- **게이트 자동 해제**: 기본 비활성(🔒 게이트) 항목은 조치 시 `-e` 변수로 자동 해제한다. 단, 전체 DROP·패치/재부팅·TLS 전환 등 **고위험 게이트는 안전을 위해 자동 해제하지 않는다**.
- **조치 후 재점검(after-check)**: 조치 완료 후 `_collect_results`(프로브 + 개별 CLI)로 재판정하여 "조치 전→후" 변화를 보고서에 반영.

### 5.1 조치 등급(enforce) — 3종

각 정책 항목은 조치 강도를 가진다.

| 등급 | 표시 | 의미 |
|------|------|------|
| full | 🟢 강제 | 조치 시 즉시 안전값으로 강제 적용 |
| gate | 🔒 게이트 | 기본 비활성. 조치 시 자동 해제(고위험 제외) |
| audit | 🔍 점검만 | 자동 조치 없음. AI 권장 조치를 수동 가이드로 제시 |

---

## 6. 도메인 격리(block/rescue)

마스터 플레이북은 9개 play(도메인)를 순차 실행한다. **한 도메인의 role이 실패해도 다음 도메인이 중단되지 않도록**, 각 play의 role 실행을 `block/rescue`로 감쌌다.

- 도메인 role 실행 중 오류 발생 → `rescue`가 오류를 흡수하고 `meta: clear_host_errors`로 호스트 실패 상태를 초기화 → 다음 도메인 play가 정상 진행.
- 결과적으로 순정 노드에서 서비스가 없어 특정 도메인(예: Ceph 클러스터 미구성)이 실패해도 전체 실행은 완주한다(`failed=0`, `rescued=N`).

> ⚠ `meta: clear_host_errors`만으로는 이미 실패한 호스트가 **다음** play에서 되살아나지 않는다(Ansible이 실패 호스트를 이후 play에서 제외). 그래서 **block/rescue**로 애초에 호스트를 실패 상태로 만들지 않는 것이 핵심이다.

### 6.1 오류 role/도메인 명시

점검·조치 중 `fatal:`/`FAILED!`가 감지되면 콘솔이 **어떤 role·도메인에서 실패했는지** 추적하여:
- **실행 콘솔**: `✕ [CEPH] Ceph 스토리지 — role: ceph-security-baseline` 형태로 표시.
- **요약·정책 보고서**: "실행 중 오류가 발생한 role/도메인" 표/블록으로 명시.

---

## 7. N/A(대상 아님) 모델

노드에 배정되지 않은 도메인의 항목은 `na` 상태로 흐른다.

- 보안 항목 목록: N/A 배지 + 실행 버튼 비활성.
- 점검·조치: N/A 도메인은 실행되지 않고 안내(`__NA__`).
- 준수율: **적용 가능(applicable) 항목** 기준으로만 계산(N/A 제외).
- 보고서: N/A 도메인 항목은 요약·정책 보고서에서 제외.

---

## 8. 준수율 계산

```
준수율(%) = 양호(pass) / (양호 + 취약 + 진단불가)  × 100
```

- 분모는 **판정된(judged) 항목**만. 미점검·N/A는 제외.
- 도메인별·조치등급별·노드별로 각각 산출된다.
- 점검 완료마다 활성 노드의 전체 준수율 스냅샷을 `compliance_history`에 저장 → 추세 그래프의 데이터가 된다.

---

## 9. 실행 제어

- **실행 락(run lock)**: 동시에 하나의 명령만 실행. 다른 실행이 진행 중이면 배너 표시 + 신규 실행 차단.
- **실행 중지(stop)**: 실행 콘솔의 "실행 중지" 버튼 → 진행 중 subprocess를 종료(`__STOPPED__`).
- **SSE 마커**: `__BUSY__`/`__STOPPED__`/`__DONE__`/`__ERROR__`/`__NA__`로 클라이언트 상태 전이.

---

## 10. 보고서 (요약·정책·모니터링 + 실행 로그)

점검/조치 1회 실행마다 **요약 보고서 + 정책 보고서 + 실행 로그**가 생성되어 `reports` 테이블에 저장된다. 실행 콘솔의 완료 화면과 실행 이력의 "보고서" 열에서 각각 열람·다운로드한다.

### 10.1 요약 보고서 (summary, HTML)
- 실행 개요(마지막 점검 시간·유형·정책·대상·도메인) + KPI(양호/취약/준수율/개선) + 항목별 상태·변화 표.
- 파일명: `SUMMARY.<role>.<KST시각>.html`. 실행 콘솔/이력에서 **HTML 다운로드**.

### 10.2 정책 보고서 (policy, Markdown)
- 정의서 제8조 '증적 및 보고서' 규격: 1. 개요(기본정보·통계) / 2. 정책 별 세부현황(도메인별 가·나·다… 하위섹션) / (오류 발생 role·도메인).
- 파일명: `REPORT.<role>.<KST시각>.md`. 실행 콘솔/이력에서 **MD 다운로드**.

### 10.3 실행 로그 (log, 텍스트)
- 점검/조치 실행의 **실제 Ansible 출력 원문**을 그대로 저장한 텍스트 파일. `_tee_save_log`가 스트리밍 로그를 모아 `kind='log'` 보고서로 저장한다.
- 파일명 규격: `LOG.<유형>.<노드>.<role/도메인>.<KST시각>.log` (예: `LOG.audit.<노드>.security-policy-2026.20260726_161513.log`, `LOG.remediate.<노드>.…`).
- **다운로드 위치**:
  - **실행 콘솔 완료 화면**: 하단 **실행 로그** 버튼(창 열람) + 옆의 **다운로드(⤓) 아이콘**(파일 저장).
  - **실행 이력**: 각 실행 행의 "보고서" 열 **로그 ⤓** 링크(지난 실행 로그도 상시 다운로드 가능).
- 제공 방식: `GET /api/reports/{id}` 는 순수 텍스트로 열람, `?download=1` 이면 첨부(attachment)로 저장. 조치 대상·rescue된 오류 role 등이 담겨 **문제 추적·증적 보관**에 사용된다.

### 10.4 상세 보안 모니터링 (monitoring, PDF)
- 전체 도넛·상태분포·도메인별·조치등급별·준수율 추세·노드별 비교 시각화.
- **서버 렌더 PDF**(WeasyPrint): 콘솔 디자인 그대로 PDF 저장. 파일명 `<노드명>.monitoring.<KST시각>.pdf`.
- WeasyPrint 미설치 환경에서는 자체완결 HTML로 자동 폴백.

> 모든 보고서의 시각은 **KST(한국 시간)** 로 표기된다. "모드: REAL" 등 실행 모드 표기는 보고서에서 제외된다.

---

## 11. 모니터링 시각화

[대시보드 → 전체 준수율 클릭] 또는 상세 모니터링에서:
- **전체 도넛** + 상태분포 막대(양호/취약/진단불가/미점검).
- **도메인별 준수율** 막대(4색 분리), N/A 도메인은 "대상 아님".
- **조치 등급별 분포**.
- **준수율 추세** 꺾은선: 각 점에 수치(축 내부에 표기), 노드 점검 이력순.
- **노드별 준수율 비교**: 각 노드의 배정 도메인 기준으로 동적 산출.

---

## 12. 알림(Notifications)

- 점검/조치/노드/정책 이벤트를 노드 라벨과 함께 통합 목록으로 관리.
- 알림 클릭 시 해당 화면(+노드)으로 이동하며 **클릭 시 읽음 처리**.
- "모두 읽음" / "모두 삭제" 지원.

---

## 13. 정책 팩 관리

정책은 **정책 팩(policy pack)** 으로 버전 관리된다. 2026 팩이 기본 활성.

- 구성: `<버전>.yaml`(카탈로그) + `<버전>.definition.md`(정의서) + `<버전>.playbook.yml`(플레이북 뷰) + `<버전>.mapping.md`(매칭표).
- **인제스트**(`/api/policy/ingest`): 정의서(md)+플레이북(yml)을 업로드해 새 버전 생성. 적용 전 **변경 diff** 확인.
- **전환**(`/api/policy/switch`): 활성 버전 변경(관리자 패스워드 게이트).
- 정책 변경·삭제는 관리자 패스워드 게이트로 보호된다. (자세한 형식·생성법은 **관리자 가이드** 참조)

---

## 14. 보안

- **자격증명**: SSH 키 우선. 패스워드는 Fernet로 at-rest 암호화(`secret.key`), 화면·API·통합 인벤토리에 절대 노출 안 함.
- **관리자 게이트**: 정책 전환/삭제 등 민감 작업은 관리자 패스워드로 보호. 최초값은 환경변수 `AISE_ADMIN_PW`로 지정(미지정 시 기본값 `aolda-admin`, **배포 시 반드시 변경 권장**).
- **읽기 전용 점검**: 프로브·CLI 점검은 상태를 변경하지 않는다. 변경은 검증된 Ansible role을 통한 조치에서만 발생.

---

## 15. API 요약

| 분류 | 엔드포인트 |
|------|-----------|
| 메타/설정 | `GET /api/config`, `/api/account`, `/api/active-node`(POST) |
| 대시보드/항목 | `GET /api/dashboard`, `/api/items`, `/api/items/{id}`, `/api/items/{id}/recommend` |
| 모니터링 | `GET /api/monitoring`, `/api/monitoring/pdf` |
| 점검(SSE) | `GET /api/audit/stream`, `/api/audit/item/{id}/stream` |
| 조치(SSE) | `GET /api/remediate/stream`, `/api/remediate/item/{id}/stream` |
| 실행 제어 | `GET /api/run-status`, `POST /api/run/stop`, `POST /api/domain-presence` |
| 이력/보고서 | `GET /api/runs`, `/api/reports/{id}`(`?download=1`) |
| 노드 | `GET/POST /api/nodes`, `PUT/DELETE /api/nodes/{id}`, `POST /api/nodes/{id}/test`, `GET /api/infra-inventory` |
| 노드 그룹 | `GET/POST /api/node-groups`, `DELETE /api/node-groups/{name}` |
| 알림 | `GET /api/notifications`, read/clear/delete |
| 정책 | `GET /api/policy`, ingest/apply/switch/rename/delete, `/api/policy/{version}/{kind}` |
| 관리자 | `POST /api/admin/verify`, `/api/admin/password` |

---

## 16. 데이터 모델(SQLite)

주요 테이블: `nodes`(레지스트리+도메인+연결상태), `results`(점검 결과, 노드별), `runs`(실행 이력), `reports`(보고서), `compliance_history`(준수율 스냅샷), `notifications`, `settings`(활성 정책·노드그룹·관리자 해시 등), `catalog`(정책 항목).

- `backend/data/`(DB·키·생성 인벤토리·로그)는 호스트 볼륨으로 영속화되며 GitHub·이미지에서 제외된다.
