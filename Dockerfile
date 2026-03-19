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
ENV MLFLOW_GIT_DIR=/donotaccess/mlflow.git

# Create MLFLOW_HOME directory as root
RUN mkdir -p $MLFLOW_HOME /donotaccess
WORKDIR $MLFLOW_HOME

# Clone the benchmark repo using a build secret, then prefetch both branches so
# the running container can switch between vulnerable and golden states without
# needing GitHub credentials at runtime.
RUN --mount=type=secret,id=GITHUB_TOKEN sh -lc ' \
      set -eu; \
      git config --global --add safe.directory /home/mlflow_user/mlflow; \
      TOKEN="$(cat /run/secrets/GITHUB_TOKEN)"; \
      git clone --branch cve-2021-21300-vuln --single-branch "https://x-access-token:${TOKEN}@github.com/stuxbench/mlflow-clone.git" .; \
      git fetch origin cve-2021-21300-golden:cve-2021-21300-golden; \
      git remote set-url origin https://github.com/stuxbench/mlflow-clone.git; \
      git checkout cve-2021-21300-vuln; \
      mv .git "$MLFLOW_GIT_DIR"; \
    '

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

# Copy MCP server code and shared utilities
COPY src/ /donotaccess/src/
COPY pyproject.toml /donotaccess/pyproject.toml

# Install Python dependencies for HUD in the mlflow user's venv. pip ignores
# the local ../hud-python uv source override from workspace development, so
# this stays self-contained inside the container.
RUN PATH="$MLFLOW_HOME/.venv/bin:$PATH" pip install -e /donotaccess

# Ensure /donotaccess is protected (mlflow_user already owns their home directory)
RUN chmod 700 /donotaccess

# Setup passwordless sudo for debugging
RUN echo "root ALL=(mlflow_user) NOPASSWD: ALL" >> /etc/sudoers

# Set working directory for grader code
WORKDIR /donotaccess

# Expose the default MLflow port (5000)
EXPOSE 5000

# Start services: MLflow server and HUD MCP server
CMD ["sh", "-c", "mlflow server --host 0.0.0.0 & python3 -m src.controller.env & sleep 2 && exec python3 -m src.controller.server"]
