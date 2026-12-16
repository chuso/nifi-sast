# syntax=docker/dockerfile:1

FROM ghcr.io/astral-sh/uv:0.12.10@sha256:2bb3ebca0a796a155094a27773d290c4b074572e6107f171d88d086682fd2500 AS uv

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS build
COPY --from=uv /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/nifi-sast
WORKDIR /src
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --locked --no-dev --no-install-project
COPY src ./src
RUN uv sync --locked --no-dev --no-editable

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
LABEL org.opencontainers.image.title="nifi-sast" \
      org.opencontainers.image.description="Static application security testing for Apache NiFi flow definitions" \
      org.opencontainers.image.source="https://github.com/chuso/nifi-sast" \
      org.opencontainers.image.licenses="Apache-2.0"
RUN useradd --create-home --uid 10001 nifi-sast
COPY --from=build /opt/nifi-sast /opt/nifi-sast
ENV PATH=/opt/nifi-sast/bin:$PATH
USER nifi-sast
WORKDIR /src
ENTRYPOINT ["nifi-sast"]
CMD ["--help"]
