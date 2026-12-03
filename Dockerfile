# shorline: post-quantum readiness scanner
FROM python:3.12-slim AS build
WORKDIR /build
COPY pyproject.toml README.md LICENSE CHANGELOG.md ./
COPY src ./src
RUN pip install --no-cache-dir build && python -m build --wheel --outdir /dist

FROM python:3.12-slim
LABEL org.opencontainers.image.title="shorline" \
      org.opencontainers.image.description="Find every RSA and elliptic-curve dependency in your code, configs, keys and servers." \
      org.opencontainers.image.source="https://github.com/drk1rd/shorline" \
      org.opencontainers.image.licenses="Apache-2.0"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
COPY --from=build /dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl && rm -f /tmp/*.whl \
    && pip uninstall -y pip \
    && useradd --create-home --uid 10001 shorline
COPY action/entrypoint.sh /usr/local/bin/shorline-action
RUN chmod 0755 /usr/local/bin/shorline-action
USER shorline
WORKDIR /src
ENTRYPOINT ["shorline"]
CMD ["--help"]
