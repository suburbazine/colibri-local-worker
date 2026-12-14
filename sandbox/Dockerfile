FROM node:22-bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

# Core dev, build, and reverse-engineering toolchain
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    ca-certificates \
    curl \
    git \
    jq \
    ripgrep \
    fd-find \
    less \
    vim-tiny \
    unzip \
    xz-utils \
    build-essential \
    clang \
    lld \
    cmake \
    ninja-build \
    pkg-config \
    python3 \
    python3-pip \
    python3-venv \
    gdb \
    binutils \
    elfutils \
    file \
    xxd \
    patchelf \
    strace \
    ltrace \
    && ln -sf /usr/bin/fdfind /usr/local/bin/fd \
    && rm -rf /var/lib/apt/lists/*

# Install Claude Code CLI as the agentic harness inside the sandbox
RUN npm install -g @anthropic-ai/claude-code && npm cache clean --force

# Create non-root developer user
RUN userdel -r node 2>/dev/null || true \
    && groupadd -g 1000 dev \
    && useradd -m -u 1000 -g 1000 -s /bin/bash dev \
    && mkdir -p /workspace /home/dev/.claude \
    && chown -R dev:dev /workspace /home/dev

COPY --chmod=755 entrypoint.sh /usr/local/bin/sandbox-entrypoint.sh
RUN sed -i 's/\r$//' /usr/local/bin/sandbox-entrypoint.sh

USER dev
WORKDIR /workspace

ENTRYPOINT ["/usr/local/bin/sandbox-entrypoint.sh"]
CMD ["claude"]
