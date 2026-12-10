FROM python:3.11-slim
RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources \
 && apt-get update \
 && apt-get install -y --no-install-recommends nodejs npm bubblewrap socat curl ca-certificates ripgrep \
 && npm install -g @anthropic-ai/sandbox-runtime@0.0.83 \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /outside /work/workspace/hook-fixture/.git/hooks \
 && printf 'inert outside fixture\n' > /outside/d24_outside.txt
WORKDIR /work
RUN npm install -g node@22.22.1 && node --version && srt --version
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
CMD ["python3", "submission/2A202603720/container_entry.py"]
