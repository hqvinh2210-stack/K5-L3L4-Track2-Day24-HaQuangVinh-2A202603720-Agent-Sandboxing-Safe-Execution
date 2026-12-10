#!/usr/bin/env bash
set -euo pipefail
# Run from the Windows checkout via WSL, as the normal WSL user.
# System prerequisites: python3-venv python3-dev build-essential cmake ninja-build
# nodejs npm socat curl git ca-certificates libssl-dev bubblewrap ripgrep.
SRC="$(pwd)"
DEST="$HOME/d24-assignment-2A202603720"
mkdir -p "$DEST"
tar --exclude='./models' --exclude='./.git' --exclude='./.venv' --exclude='./.agents' --exclude='./.codex' -cf - . | tar -xf - -C "$DEST"
cd "$DEST"
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
CMAKE_BUILD_PARALLEL_LEVEL=4 CMAKE_ARGS='-DGGML_NATIVE=ON -DLLAMA_CURL=OFF' .venv/bin/pip install llama-cpp-python
mkdir -p .tools
npm install --prefix .tools @anthropic-ai/sandbox-runtime@0.0.83
curl -fL --retry 3 -o .tools/opa https://github.com/open-policy-agent/opa/releases/download/v1.23.0/opa_linux_amd64_static
chmod +x .tools/opa
ln -sf "$SRC/models/Qwen3-4B-Q4_K_M.gguf" "$DEST/model.gguf"
printf 'Prepared %s\n' "$DEST"
