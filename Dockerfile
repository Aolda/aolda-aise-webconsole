# =====================================================================
# AISE Security Console — Docker 이미지 (real 전용)
#   - Python(Starlette+uvicorn) + Ansible + sshpass 를 한 이미지에 포함
#   - 프론트엔드는 백엔드가 정적 파일로 서빙(별도 빌드 불필요)
# =====================================================================
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    AISE_MODE=real \
    ANSIBLE_HOST_KEY_CHECKING=False \
    PORT=8000

# Ansible 실행 + WeasyPrint(PDF 렌더)에 필요한 시스템 패키지
#   - WeasyPrint: libpango/cairo/gdk-pixbuf + CJK 폰트(한글 PDF)
RUN apt-get update && apt-get install -y --no-install-recommends \
        ansible sshpass git openssh-client ca-certificates openssl \
        libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf-2.0-0 libffi-dev libcairo2 \
        shared-mime-info fonts-noto-cjk \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# 의존성 먼저 설치(레이어 캐시)
COPY backend/requirements.txt backend/requirements.txt
RUN pip install -r backend/requirements.txt

# 컨트롤 노드용 Ansible 컬렉션(비-OS role 들이 참조하는 모듈: mysql/docker/k8s/posix 등)
RUN ansible-galaxy collection install community.general community.mysql community.docker community.crypto ansible.posix kubernetes.core || true

# 앱 소스 복사 (ansible/·backend/data 는 .dockerignore 로 제외 → 런타임에 준비)
COPY . /app
RUN chmod +x docker-entrypoint.sh setup_ansible.sh run.sh 2>/dev/null || true

EXPOSE 8000

ENTRYPOINT ["/app/docker-entrypoint.sh"]
