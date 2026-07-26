#!/bin/bash
# =====================================================================
# AISE Security Console 실행 스크립트 (real 전용)
# ---------------------------------------------------------------------
# 사용법:
#   ./run.sh                 # http://0.0.0.0:8000 로 기동 (실제 Ansible 점검/조치)
#   PORT=9000 ./run.sh       # 포트 지정
#
# 사전 준비(Control Node = Ubuntu):
#   sudo apt update && sudo apt install -y python3-pip ansible sshpass git
#   pip3 install -r backend/requirements.txt
#   ./setup_ansible.sh       # aolda-aise-sac 레포를 ansible/ 로 준비
#
# ※ Docker 로 올릴 경우 run.sh 대신:  docker compose up -d --build
# =====================================================================
set -e
cd "$(dirname "$0")"

PORT="${PORT:-8000}"
export AISE_MODE=real
export ANSIBLE_HOST_KEY_CHECKING="${ANSIBLE_HOST_KEY_CHECKING:-False}"

echo "=================================================="
echo " AISE Security Console (real)"
echo "  - 접속 주소 : http://0.0.0.0:$PORT"
echo "  - 실제 Ansible 점검/조치가 수행됩니다."
echo "=================================================="

command -v ansible >/dev/null || { echo "[오류] ansible 미설치: sudo apt install -y ansible sshpass"; exit 1; }
command -v sshpass >/dev/null || echo "[경고] sshpass 미설치 시 패스워드 SSH 실패: sudo apt install -y sshpass"
[ -d ansible/roles ] || echo "[경고] ansible/ 미준비 → ./setup_ansible.sh 실행 필요"

# HTTPS 자체서명 인증서 (없으면 생성)
TLS_DIR="backend/data/tls"; CRT="$TLS_DIR/server.crt"; KEY="$TLS_DIR/server.key"
if [ "${AISE_HTTPS:-true}" = "true" ]; then
  mkdir -p "$TLS_DIR"
  [ -f "$CRT" ] && [ -f "$KEY" ] || openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
    -keyout "$KEY" -out "$CRT" -subj "/C=KR/O=Aolda/CN=aise-console" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null || true
fi

cd backend
if [ -f "data/tls/server.crt" ] && [ -f "data/tls/server.key" ]; then
  echo "  → https://0.0.0.0:$PORT (자체서명 인증서)"
  exec python3 -m uvicorn app.main:app --host 0.0.0.0 --port "$PORT" \
       --ssl-certfile data/tls/server.crt --ssl-keyfile data/tls/server.key
else
  exec python3 -m uvicorn app.main:app --host 0.0.0.0 --port "$PORT"
fi
