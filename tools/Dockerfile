# gauntlet-tools: binary unpacking + analysis. Built locally by `gauntlet setup`.
# Runs with --network none during scans; the scripts in this directory are mounted, not baked in,
# so editing them needs no rebuild.
FROM docker.io/library/python:3.12-slim-trixie

RUN apt-get update \
 && apt-get install -y --no-install-recommends 7zip innoextract osslsigncode file binutils unzip curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir \
      lief==1.0.0 \
      pefile==2024.8.26 \
      pyelftools==0.33 \
      yara-python==4.5.4 \
      pyinstxtractor-ng==2026.7.3

ARG CAPA_VERSION=v9.4.0
ARG CAPA_SHA256=07800a1d20a21eb18fc98716e2ae81b668e0c9a04defd588c8aa17ea3d3281e4
RUN curl -fsSL -o /tmp/capa.zip "https://github.com/mandiant/capa/releases/download/${CAPA_VERSION}/capa-${CAPA_VERSION}-linux.zip" \
 && echo "${CAPA_SHA256}  /tmp/capa.zip" | sha256sum -c - \
 && unzip -q /tmp/capa.zip -d /usr/local/bin && chmod 755 /usr/local/bin/capa && rm /tmp/capa.zip

ENV PYTHONDONTWRITEBYTECODE=1 HOME=/tmp
