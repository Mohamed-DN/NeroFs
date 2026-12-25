# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohamed-DN and NeroFS contributors
# Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)
#
# The machine whose power packaging/test/blackout.py cuts: a small Debian with systemd.
FROM public.ecr.aws/docker/library/debian:trixie
# The image tells dpkg not to wait for the disk, and services not to start. A real machine does neither.
RUN rm -f /etc/dpkg/dpkg.cfg.d/docker-apt-speedup /usr/sbin/policy-rc.d \
    && apt-get -q update \
    && DEBIAN_FRONTEND=noninteractive apt-get -qy install --no-install-recommends \
        curl dbus iproute2 kmod libgcc-s1 nfs-common nftables procps python3 samba samba-vfs-modules systemd systemd-sysv \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/log/journal \
    && for unit in smbd nmbd winbind samba-ad-dc systemd-networkd systemd-resolved systemd-logind systemd-udevd \
        getty@tty1 console-getty; do ln -sf /dev/null "/etc/systemd/system/$unit.service"; done
ENTRYPOINT ["/sbin/init"]
