# Runtime images. Audits run as a non-root user and read targets from a mounted volume.
#   docker build .                -> slim: Assayly only; checks that need an analyser are skipped
#   docker build --target full .  -> full: with gitleaks, osv-scanner and Semgrep at the versions
#                                    pinned in ci/analyser-versions.sh (linux/amd64 only)
FROM python:3.12-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.5 /uv /usr/local/bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src
RUN uv build --wheel --out-dir /dist

FROM python:3.12-slim AS runtime
RUN useradd --create-home --uid 10001 assayly
COPY --from=build /dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl && rm /tmp/*.whl
USER assayly
WORKDIR /work
ENTRYPOINT ["assayly"]

FROM runtime AS full
USER root
COPY ci/analyser-versions.sh /tmp/analyser-versions.sh
# Release binaries are checked against the pinned SHA-256. Semgrep gets its own virtualenv, so its
# dependencies cannot change Assayly's.
RUN set -eu; \
    . /tmp/analyser-versions.sh; \
    fetch() { python -c 'import sys, urllib.request; urllib.request.urlretrieve(*sys.argv[1:])' "$1" "$2"; }; \
    fetch "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" /tmp/gitleaks.tar.gz; \
    echo "${GITLEAKS_SHA256}  /tmp/gitleaks.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks; \
    fetch "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_amd64" /tmp/osv-scanner; \
    echo "${OSV_SCANNER_SHA256}  /tmp/osv-scanner" | sha256sum -c -; \
    install -m 0755 /tmp/osv-scanner /usr/local/bin/osv-scanner; \
    python -m venv /opt/semgrep; \
    /opt/semgrep/bin/pip install --no-cache-dir "semgrep==${SEMGREP_VERSION}"; \
    ln -s /opt/semgrep/bin/semgrep /usr/local/bin/semgrep; \
    rm -f /tmp/gitleaks.tar.gz /tmp/osv-scanner /tmp/analyser-versions.sh
USER assayly
RUN gitleaks version && osv-scanner --version && semgrep --version

# The default target: the slim image.
FROM runtime AS slim
