FROM ubuntu:24.04
# The isolated oracle uses the matching APT 2.8.3 binaries and headers.
COPY deploy/tests/install-pinned-ubuntu-packages.sh /tmp/install-pinned-ubuntu-packages.sh
COPY deploy/tests/apt/packages.sha256 /tmp/packages.sha256
RUN apt-get -o APT::Update::Error-Mode=any update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl g++ acl zlib1g-dev \
    && sh /tmp/install-pinned-ubuntu-packages.sh /tmp/packages.sha256 \
    && rm -rf /var/lib/apt/lists/* /tmp/install-pinned-ubuntu-packages.sh /tmp/packages.sha256 \
    && printf 'isolated-apt-install-policy-v1\n' > /usr/local/lib/alinksec-apt-fixture \
    && printf '# foreign owner fixture\n' > /usr/local/lib/alinksec-apt-foreign \
    && chown 1000:0 /usr/local/lib/alinksec-apt-foreign

COPY deploy/tests/apt/sources-oracle.cc /tmp/sources-oracle.cc
RUN g++ -std=c++17 -O0 -o /usr/local/bin/alinksec-apt-sources-oracle /tmp/sources-oracle.cc -lapt-pkg \
    && rm /tmp/sources-oracle.cc
