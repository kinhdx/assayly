# Runtime images. Audits run as a non-root user and read targets from a mounted volume.
#   docker build .                -> slim: Assayly only; checks that need an analyser are skipped
#   docker build --target full .  -> full: with gitleaks, osv-scanner and Semgrep at the versions
#                                    pinned in ci/analyser-versions.sh (linux/amd64 only)
# A stage of its own, so that Dependabot (which reads FROM lines) updates it.
FROM ghcr.io/astral-sh/uv:0.14@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS build
COPY --from=uv /uv /usr/local/bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src
COPY ci/hatchling/requirements.txt ./build-requirements.txt
RUN uv build --wheel --out-dir /dist --build-constraint build-requirements.txt --require-hashes
# The versions in uv.lock, with their hashes: an image built again gets the same dependencies.
RUN uv export --frozen --no-dev --no-emit-project --output-file /dist/requirements.txt >/dev/null

FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS runtime
RUN useradd --create-home --uid 10001 assayly
COPY --from=build /dist /tmp/dist
RUN pip install --no-cache-dir --require-hashes -r /tmp/dist/requirements.txt \
    && pip install --no-cache-dir --no-deps --no-index /tmp/dist/*.whl \
    && rm -r /tmp/dist
USER assayly
WORKDIR /work
ENTRYPOINT ["assayly"]

FROM runtime AS full
USER root
COPY ci/analyser-versions.sh /tmp/analyser-versions.sh
COPY ci/semgrep/requirements.txt /tmp/semgrep-requirements.txt
# Release binaries are checked against the pinned SHA-256. Semgrep gets its own virtualenv, so its
# dependencies cannot change Assayly's. --no-deps: the lockfile is complete, and
# ci/semgrep/overrides.txt departs from what Semgrep declares.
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
    /opt/semgrep/bin/pip install --no-cache-dir --no-deps --require-hashes -r /tmp/semgrep-requirements.txt; \
    test "$(/opt/semgrep/bin/pip show semgrep | sed -n 's/^Version: //p')" = "${SEMGREP_VERSION}"; \
    ln -s /opt/semgrep/bin/semgrep /usr/local/bin/semgrep; \
    rm -f /tmp/gitleaks.tar.gz /tmp/osv-scanner /tmp/analyser-versions.sh \
        /tmp/semgrep-requirements.txt
USER assayly
RUN gitleaks version && osv-scanner --version && semgrep --version

# The default target: the slim image.
FROM runtime AS slim
