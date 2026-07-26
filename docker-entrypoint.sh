#!/bin/bash
# =====================================================================
# AISE Security Console 컨테이너 진입점 (real 전용)
#   1) ansible/ 드롭인 레포 준비(마운트 없으면 clone 시도)
#   2) uvicorn 서버 기동
# =====================================================================
set -e
cd /app

# --- ansible 레포(조치 role 원천) 준비 ---
# ansible/ 를 볼륨으로 마운트했으면 그대로 사용, 아니면 setup_ansible.sh 로 clone.
if [ ! -d ansible/roles ]; then
  echo "[entrypoint] ansible/ 없음 → 레포 clone 시도 (${AISE_SAC_REPO:-기본 저장소})"
  ./setup_ansible.sh || {
    echo "[entrypoint][경고] ansible 레포 준비 실패."
    echo "  → private 레포라면 docker run 시 -v /host/aolda-aise-sac:/app/ansible 로 마운트하세요."
  }
else
  echo "[entrypoint] ansible/ 마운트 감지 — 그대로 사용."
fi

# --- HTTPS 인증서 준비 (자체서명, 없으면 생성) ---
TLS_DIR=/app/backend/data/tls
CRT="$TLS_DIR/server.crt"; KEY="$TLS_DIR/server.key"
if [ "${AISE_HTTPS:-true}" = "true" ]; then
  mkdir -p "$TLS_DIR"
  if [ ! -f "$CRT" ] || [ ! -f "$KEY" ]; then
    echo "[entrypoint] 자체서명 TLS 인증서 생성"
    openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
      -keyout "$KEY" -out "$CRT" \
      -subj "/C=KR/O=Aolda/CN=aise-console" \
      -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null || \
      echo "[entrypoint][경고] openssl 인증서 생성 실패 — HTTP로 폴백"
  fi
fi

cd backend
if [ -f "$CRT" ] && [ -f "$KEY" ]; then
  echo "[entrypoint] AISE Security Console 기동 (HTTPS, :${PORT:-8000})"
  echo "  → https://<호스트>:${PORT:-8000}  (자체서명: 브라우저 경고는 '고급 → 계속'으로 진행)"
  exec python3 -m uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-8000}" \
       --ssl-certfile "$CRT" --ssl-keyfile "$KEY"
else
  echo "[entrypoint] AISE Security Console 기동 (HTTP, :${PORT:-8000})"
  exec python3 -m uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-8000}"
fi
