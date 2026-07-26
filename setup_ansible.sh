#!/bin/bash
# =====================================================================
# aolda-aise-sac 레포를 ansible/ 디렉토리로 가져온다(드롭인).
# 콘솔은 ansible/ 를 참조·실행만 하며, 이 디렉토리는 .gitignore 대상이다.
# 콘솔 전용 자산(프로브·데모·인벤토리)은 backend/ansible_assets/ 에 있어 교체 영향을 받지 않는다.
# =====================================================================
set -e
cd "$(dirname "$0")"
REPO="${AISE_SAC_REPO:-https://github.com/Aolda/aolda-aise-sac.git}"
BRANCH="${AISE_SAC_BRANCH:-main}"
if [ -d ansible/.git ]; then
  echo "기존 ansible/ 업데이트(git pull, $BRANCH)..."
  git -C ansible fetch origin "$BRANCH" && git -C ansible checkout "$BRANCH" && git -C ansible pull
else
  echo "ansible/ 로 clone: $REPO ($BRANCH)"
  rm -rf ansible && git clone -b "$BRANCH" "$REPO" ansible
fi
# 콘솔 실행에 필요한 콜백 플러그인 보장(레포에 있으면 그대로 사용)
[ -f ansible/master_security.yml ] || echo "[안내] ansible/master_security.yml 미존재 → config가 playbooks/ 하위 마스터 플레이북을 자동 탐색합니다."
echo "완료. AISE_MODE=real ./run.sh 로 실제 실행하세요."
