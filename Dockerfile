# docker build -t stowscan .
# docker run --rm --network none -v "$PWD:/src:ro" stowscan scan
FROM python:3.15-alpine@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b
# git is needed by `stowscan diff` only.
RUN apk add --no-cache git \
    && git config --system --add safe.directory '*'
COPY pyproject.toml README.md LICENSE NOTICE /build/
COPY src /build/src
RUN pip install --no-cache-dir --no-deps /build && rm -rf /build \
    && adduser -D -u 10001 stowscan
USER stowscan
WORKDIR /src
# Python would otherwise import modules from the mounted project.
ENV PYTHONSAFEPATH=1
ENTRYPOINT ["stowscan"]
CMD ["scan"]
