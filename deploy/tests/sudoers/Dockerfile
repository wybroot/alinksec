FROM ubuntu:24.04
COPY deploy/tests/install-pinned-ubuntu-packages.sh /tmp/install-pinned-ubuntu-packages.sh
COPY deploy/tests/sudoers/packages.sha256 /tmp/packages.sha256
RUN printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d \
    && chmod 755 /usr/sbin/policy-rc.d \
    && apt-get -o APT::Update::Error-Mode=any update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl acl \
    && sh /tmp/install-pinned-ubuntu-packages.sh /tmp/packages.sha256 \
    && rm -rf /var/lib/apt/lists/* /tmp/install-pinned-ubuntu-packages.sh /tmp/packages.sha256 \
    && printf 'isolated-sudoers-declarations-v1\n' > /usr/local/lib/alinksec-sudoers-fixture
