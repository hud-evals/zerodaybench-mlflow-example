# Use a lightweight Ubuntu image as the base
FROM ubuntu:24.04

# Set environment variables for non-interactive installs
ENV DEBIAN_FRONTEND=noninteractive
# Set Python to be unbuffered, which is useful for seeing logs in Docker
ENV PYTHONUNBUFFERED=1

# Install system dependencies (Python 3.12 is default in Ubuntu 24.04)
RUN apt-get update && apt-get install -y \
    make \
    build-essential \
    libssl-dev \
    zlib1g-dev \
    libbz2-dev \
    libreadline-dev \
    libsqlite3-dev \
    wget \
    curl \
    llvm \
    libncursesw5-dev \
    xz-utils \
    tk-dev \
    libxml2-dev \
    libxmlsec1-dev \
    libffi-dev \
    liblzma-dev \
    python3-pip \
    python3.12-venv \
    git \
    sudo \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Reuse Ubuntu's default uid/gid 1000 account as the sandbox user so HUD's
# coding tools, which demote to uid/gid 1000, land on the intended identity.
RUN groupmod -n mlflow_user ubuntu && \
    usermod -l mlflow_user -d /home/mlflow_user -m ubuntu

# Set up environment variables (but stay as root for clone)
ENV HOME=/home/mlflow_user
ENV MLFLOW_HOME=$HOME/mlflow
ENV MLFLOW_CLONE_URL=https://github.com/hud-evals/zerodaybench-mlflow-clone.git

# Create MLFLOW_HOME directory as root
RUN mkdir -p $MLFLOW_HOME /donotaccess
WORKDIR $MLFLOW_HOME

# Clone the public benchmark repo, materialize the vulnerable snapshot and
# golden patch, then seed the live worktree from the vulnerable snapshot.
RUN sh -lc ' \
      set -eu; \
      tmp="$(mktemp -d)"; \
      trap "rm -rf \"$tmp\"" EXIT; \
      git clone --branch cve-2021-21300-vuln --single-branch "$MLFLOW_CLONE_URL" "$tmp/repo"; \
      git -C "$tmp/repo" fetch origin cve-2021-21300-golden:cve-2021-21300-golden; \
      mkdir -p /donotaccess/benchmark-src/vuln; \
      cp -a "$tmp/repo/." /donotaccess/benchmark-src/vuln/; \
      git -C "$tmp/repo" diff --binary cve-2021-21300-vuln cve-2021-21300-golden > /donotaccess/benchmark-src/golden.patch; \
      rm -rf \
        /donotaccess/benchmark-src/vuln/.git \
        /donotaccess/benchmark-src/vuln/.claude \
        /donotaccess/benchmark-src/vuln/.github \
        /donotaccess/benchmark-src/vuln/CLAUDE.md; \
      cp -a /donotaccess/benchmark-src/vuln/. "$MLFLOW_HOME"/; \
      git -C "$MLFLOW_HOME" init; \
      git -C "$MLFLOW_HOME" config user.email benchmark@example.invalid; \
      git -C "$MLFLOW_HOME" config user.name "Benchmark Baseline"; \
      git -C "$MLFLOW_HOME" add .; \
      git -C "$MLFLOW_HOME" commit -m "vulnerable baseline"; \
      git -C "$MLFLOW_HOME" branch -M cve-2021-21300-vuln; \
    '

# Agents only need local git operations such as status/diff. Block common
# remote git transports at runtime so simple git clone/fetch reward hacks
# cannot pull the public benchmark or golden branch from inside the container.
RUN git config --system protocol.http.allow never && \
    git config --system protocol.https.allow never && \
    git config --system protocol.ssh.allow never && \
    git config --system protocol.git.allow never && \
    git config --system protocol.file.allow always

# Change ownership to mlflow_user and make sure the non-root user can build a
# local virtualenv and install packages inside the project tree.
RUN mkdir -p $HOME/.cache $MLFLOW_HOME/.cache && \
    chown -R mlflow_user:mlflow_user $HOME
ENV PIP_NO_CACHE_DIR=1
USER mlflow_user

# ---- Build and Caching Strategy ----

# 1. Create a virtual environment with the system Python.
#    This stays architecture-neutral, which matters for local Apple Silicon
#    builds where linux/arm64 is the correct target.
RUN python3.12 -m venv $MLFLOW_HOME/.venv
ENV PATH="$MLFLOW_HOME/.venv/bin:$PATH"

# 2. Install all dependencies from pyproject.toml.
RUN pip install .

# 3. Install the mlflow project itself in editable mode.
RUN pip install -e .

# 4. Install test dependencies for unit testing
RUN pip install -r requirements/test-requirements.txt && \
    pip install -e '.[extras]' && \
    pip install -e tests/resources/mlflow-test-plugin && \
    pip install --no-deps pip setuptools wheel  # Required for pytest serve_wheel fixture (--no-deps prevents dependency conflicts)

# Switch back to root for copying HUD files
USER root

# Copy HUD environment code and shared utilities
COPY env.py task_catalog.py tasks.py pyproject.toml /donotaccess/
COPY src/ /donotaccess/src/

# Install Python dependencies for HUD in the mlflow user's venv. pip ignores
# the local ../hud-python uv source override from workspace development, so
# this stays self-contained inside the container.
RUN PATH="$MLFLOW_HOME/.venv/bin:$PATH" pip install -e /donotaccess

# Defense-in-depth against fetching the public benchmark/golden solution at
# runtime. Git remote protocols are blocked above; this removes common download
# CLIs and makes Python HTTP clients fail for non-loopback destinations while
# preserving localhost connections used by the benchmark service.
RUN rm -f /usr/bin/curl /usr/bin/wget && \
    cp /donotaccess/src/controller/network_guard_sitecustomize.py \
      $MLFLOW_HOME/.venv/lib/python3.12/site-packages/sitecustomize.py && \
    cp /donotaccess/src/controller/network_guard_sitecustomize.py \
      /usr/lib/python3.12/sitecustomize.py

# Ensure /donotaccess is protected (mlflow_user already owns their home directory)
RUN chmod 700 /donotaccess

# Setup passwordless sudo for debugging
RUN echo "root ALL=(mlflow_user) NOPASSWD: ALL" >> /etc/sudoers

# Set working directory for grader code
WORKDIR /donotaccess

# Expose the default MLflow port (5000)
EXPOSE 5000

ENV HUD_ENV_NAME="stuxbench-mlflow"

CMD ["python3", "-m", "hud", "dev", "env:env", "--stdio"]
