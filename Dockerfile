# docker build -t stowscan .
# docker run --rm --network none -v "$PWD:/src:ro" stowscan scan
FROM python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e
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
