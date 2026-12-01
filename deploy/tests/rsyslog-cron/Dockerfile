FROM ubuntu:24.04
# Keep the exact pinned rsyslog fixture package available after live noble-updates supersedes it.
ARG RSYSLOG_FIXTURE_SNAPSHOT=20261125T000000Z
RUN printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d \
    && chmod 755 /usr/sbin/policy-rc.d \
    && apt-get -o APT::Update::Error-Mode=any update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates \
    && apt-get -o APT::Update::Error-Mode=any --snapshot "$RSYSLOG_FIXTURE_SNAPSHOT" update \
    && DEBIAN_FRONTEND=noninteractive apt-get --snapshot "$RSYSLOG_FIXTURE_SNAPSHOT" install -y --allow-downgrades --no-install-recommends rsyslog=8.2312.0-3ubuntu9.4 acl \
    && rm -rf /var/lib/apt/lists/* \
    && printf 'isolated-rsyslog-cron-routing-v1\n' > /usr/local/lib/alinksec-rsyslog-cron-fixture
