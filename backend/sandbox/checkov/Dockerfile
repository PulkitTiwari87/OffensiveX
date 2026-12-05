# Checkov sandbox image: offline IaC scanning of an untrusted, read-only tree.
#
#   docker build --pull=false -t offensivex-checkov:3.4.11 backend/sandbox/checkov
#
# The base is the locally built API image, used only for its Python 3.12; build it
# first. Checkov lives in its own venv, from which the application is not
# importable (its layers, and its system site-packages, still ship in the image).
# Wheels only, from PyPI only, pinned by hash in requirements.lock (linux/amd64,
# CPython 3.12). No `# syntax=` line: that would pull a frontend image.
FROM offensivex-api:latest AS base
USER root
ENV PIP_CONFIG_FILE=/dev/null \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_INDEX_URL=https://pypi.org/simple \
    PYTHONNOUSERSITE=1
RUN python -m venv /opt/checkov

# Only to regenerate the lock: `--target lock --output type=local,dest=DIR`.
FROM base AS resolve
RUN /opt/checkov/bin/pip install --dry-run --only-binary=:all: \
    --report /tmp/report.json checkov==3.4.11
FROM scratch AS lock
COPY --from=resolve /tmp/report.json /report.json

FROM base
COPY requirements.lock /tmp/requirements.lock
RUN /opt/checkov/bin/pip install --require-hashes --only-binary=:all: --no-deps \
        -r /tmp/requirements.lock \
    && /opt/checkov/bin/pip check \
    && rm -rf /tmp/requirements.lock /app \
    && groupadd --gid 10001 scanner \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin scanner
ENV HOME=/tmp
WORKDIR /tmp
USER 10001:10001
ENTRYPOINT ["/opt/checkov/bin/checkov"]
CMD ["--help"]
