# docker build -t stowaway .
# docker run --rm --network none -v "$PWD:/src:ro" stowaway scan
FROM python:3.13-alpine
# git is needed by `stowaway diff` only.
RUN apk add --no-cache git \
    && git config --system --add safe.directory '*'
COPY pyproject.toml README.md LICENSE NOTICE /build/
COPY src /build/src
RUN pip install --no-cache-dir --no-deps /build && rm -rf /build \
    && adduser -D -u 10001 stowaway
USER stowaway
WORKDIR /src
# Python would otherwise import modules from the mounted project.
ENV PYTHONSAFEPATH=1
ENTRYPOINT ["stowaway"]
CMD ["scan"]
