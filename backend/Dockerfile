# Build context: repository root.
#
# Stage 1 compiles the native forensic libraries. pytsk3, libewf-python and yara-python
# build TSK, libewf and libyara from source and link them statically into the extension
# modules, so the runtime image needs only libc, zlib and OpenSSL. This takes about 10 minutes
# the first time. The first two RUN lines are kept byte-identical to the engine spike
# image so the layer cache is shared.
FROM python:3.12-slim-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential pkg-config zlib1g-dev libssl-dev sleuthkit ewf-tools libmagic1 mtools dosfstools ntfs-3g e2fsprogs exfatprogs && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir pytsk3 libewf-python yara-python pefile regipy python-evtx python-magic LnkParse3 dissect.util exifread pypdf olefile
# Enforce the pinned versions (no-op when the cached layer already has them).
RUN pip install --no-cache-dir --retries 10 --timeout 60 pytsk3==20260715 libewf-python==20260924 yara-python==4.5.4
COPY backend/requirements.txt /src/requirements.txt
RUN pip install --no-cache-dir --retries 10 --timeout 60 -r /src/requirements.txt
COPY engine /src/engine
RUN pip install --no-cache-dir --no-deps /src/engine \
    && python -c "import pytsk3, pyewf, yara, dfengine; print('TSK', pytsk3.TSK_VERSION_STR, 'libewf', pyewf.get_version())"

FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
# Runtime libs only: libmagic (file typing), Pango + fonts (WeasyPrint PDF reports).
RUN apt-get -o Acquire::Retries=8 update \
    && apt-get -o Acquire::Retries=8 install -y --no-install-recommends \
       libmagic1 libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 dfir && useradd -u 10001 -g dfir -M -d /nonexistent -s /usr/sbin/nologin dfir
COPY --from=build /usr/local/lib/python3.12/site-packages /usr/local/lib/python3.12/site-packages
COPY --from=build /usr/local/bin /usr/local/bin
COPY backend /app/backend
COPY engine/tests /app/engine-tests
COPY engine/tests/fixtures /app/fixtures
# Synthetic demo evidence, for hosts without a bind mount (Render). Compose mounts ./demo over it.
COPY demo/scenario.json /app/demo/scenario.json
COPY demo/evidence /app/demo/evidence
COPY deploy/render-start.sh /app/render-start.sh
WORKDIR /app/backend
USER 10001:10001
# PID 1 / signal handling: compose runs every service with `init: true` (Docker's tini).
CMD ["uvicorn", "config.asgi:application", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]
