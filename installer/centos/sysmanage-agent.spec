Name:           sysmanage-agent
Version:        3.16.1.76
Release:        1%{?dist}
Summary:        System management agent for SysManage

License:        Dual (Open Source / Commercial)
URL:            https://github.com/bceverly/sysmanage-agent
Source0:        %{name}-%{version}.tar.gz
Source1:        %{name}-vendor-%{version}.tar.gz

# Not noarch because virtualenv contains compiled extensions
# Disable debug package generation (no debug symbols in Python bytecode)
%global debug_package %{nil}
%global _enable_debug_package 0
# No /usr/lib/.build-id links: the bundled virtualenv carries the same PyPI
# wheels (aiohttp, frozenlist, bcrypt ...) as the server package, so both
# claimed the same build-id paths and the second package refused to install
# beside the first (server + agent on one EL9 host, found 2026-12-10).
%global _build_id_links none
%global __os_install_post /usr/lib/rpm/brp-compress %{nil}
# Reproducible builds (ROADMAP 28.28): with SOURCE_DATE_EPOCH set (the
# release workflow sets the commit's time; stage-rpm-source.sh dates the
# changelog from it), two builds of one commit make the same RPM.  rpm clamps
# every file's time and the build time to it and names no build machine, and
# pip, seeing the variable, writes hash-checked .pyc files instead of ones
# stamped with the install's clock.  Without the variable nothing changes.
%global clamp_mtime_to_source_date_epoch 1
%global use_source_date_epoch_as_buildtime 1
%global _buildhost reproducible

# Disable automatic Python dependency generation
# We manually specify python3 version in Requires (3.11 on EL8, 3.12 on EL9 and
# Amazon Linux 2023, the system python3 elsewhere)
%global __requires_exclude ^python\\(abi\\)
# The bundled Python and the venv are private to the agent: they must not
# provide libraries to the rest of the system, and their own libraries
# (libpython inside the bundle, found through its rpath) are not system
# requirements (ROADMAP 28.18).
%global __provides_exclude_from ^/opt/sysmanage-agent/(python|\\.venv)/.*$
%global __requires_exclude_from ^/opt/sysmanage-agent/(python|\\.venv)/.*$

# EL8 ships Python 3.6 as default; use the python3.11 AppStream packages instead
%if 0%{?el8}
%global python3_bin python3.11
%global python3_pkg python3.11
%global python3_devel python3.11-devel
%global python3_pip python3.11-pip
%global python3_setuptools python3.11-setuptools
%else
# EL9 and Amazon Linux 2023 ship Python 3.9 as python3, and the agent's
# dependencies ship their security fixes only for 3.10+ (aiohttp 3.14,
# urllib3 2.7).  Both carry a vendor-maintained python3.12; use that.
# Elsewhere (Fedora, EL10) python3 itself must be 3.11+, the oldest CI tests.
%if 0%{?el9} || 0%{?amzn}
%global python3_bin python3.12
%global python3_pkg python3.12
%global python3_devel python3.12-devel
%global python3_pip python3.12-pip
%global python3_setuptools python3.12-setuptools
%else
%global python3_bin python3
%global python3_pkg python3 >= 3.11
%global python3_devel python3-devel >= 3.11
%global python3_pip python3-pip
%global python3_setuptools python3-setuptools
%endif
%endif

BuildRequires:  %{python3_devel}
BuildRequires:  %{python3_pip}
BuildRequires:  %{python3_setuptools}
BuildRequires:  systemd-rpm-macros

Requires:       %{python3_pkg}
# pip only rebuilds the venv when the packaged one does not suit this
# host's Python (ensure-venv.sh); the packaged venv needs nothing beyond
# python itself.  Recommends, not Requires: an air-gapped host installs
# the .rpm with rpm -i and no repository, where a hard Requires on pip
# refuses it, as the .deb's did on the air-gap lab server (2026-11-25).
Recommends:     %{python3_pip}
Requires:       systemd
Requires:       sudo
Requires(pre):  shadow-utils
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd
# Optional: KVM host tooling -- required when this agent manages KVM
# child hosts via the SysManage server's Pro+ virtualization_engine.
# Suggests, not Recommends (2026-11-05): dnf and zypper install Recommends
# by default, so every managed host got the virtualization toolchain.  Only
# hosts that run VMs need these; install them there.
Suggests:       genisoimage
Suggests:       qemu-img
Suggests:       virt-install
Suggests:       libvirt-client

%description
The SysManage agent provides comprehensive system management capabilities
including:
 * Package inventory and updates
 * System monitoring and metrics
 * Security policy enforcement
 * Certificate management
 * Firewall configuration
 * Remote command execution
 * Integration with SysManage server

This agent runs as a system service and communicates securely with the
SysManage server to provide centralized management of Linux systems.

%prep
%setup -q
# Extract vendor tarball for offline installation.  The release workflow and
# `make installer-rpm` both make it (scripts/vendor-wheels.sh); without it
# the pip install happens in %%post with network.
if [ -f %{SOURCE1} ]; then
    tar xzf %{SOURCE1}
fi

%build
# No build step needed - Python application

%install
# Create directory structure
install -d %{buildroot}/opt/sysmanage-agent
install -d %{buildroot}/etc/sysmanage-agent
install -d %{buildroot}/var/lib/sysmanage-agent
install -d %{buildroot}/var/log/sysmanage-agent

# Copy application files
cp -r src %{buildroot}/opt/sysmanage-agent/
install -m 644 main.py %{buildroot}/opt/sysmanage-agent/
install -m 644 alembic.ini %{buildroot}/opt/sysmanage-agent/
install -m 644 requirements-prod.txt %{buildroot}/opt/sysmanage-agent/
# The hash-pinned locks every pip install uses (ROADMAP 28.28; ensure-venv.sh).
install -m 644 requirements-lock.txt requirements-lock-pip.txt %{buildroot}/opt/sysmanage-agent/
install -m 755 installer/common/ensure-venv.sh %{buildroot}/opt/sysmanage-agent/ensure-venv.sh

# Copy vendor directory for offline installation (if present)
if [ -d vendor ]; then
    cp -r vendor %{buildroot}/opt/sysmanage-agent/
fi
# The pinned Python's archives are for the build, not the package.
rm -rf %{buildroot}/opt/sysmanage-agent/vendor/python

# Create virtualenv and install Python dependencies
# If the vendor directory exists (release and `make installer-rpm` builds),
# install offline; if not, skip pip install here - %%post installs with network
# The system Python when it can do post-quantum key exchange, else the
# pinned one with OpenSSL 3.5 (installer/python/venv-python.sh; 28.18).
VENV_PYTHON=$(sh installer/python/venv-python.sh %{buildroot}/opt/sysmanage-agent %{python3_bin})
"$VENV_PYTHON" -m venv %{buildroot}/opt/sysmanage-agent/.venv
"%{buildroot}/opt/sysmanage-agent/.venv/bin/python3" -I -c "import ssl; print('Agent TLS library:', ssl.OPENSSL_VERSION)"
if [ -d %{_builddir}/%{name}-%{version}/vendor ]; then
    # Hash-pinned (ROADMAP 28.28): vendor/ holds the files of the locks.
    %{buildroot}/opt/sysmanage-agent/.venv/bin/pip install --require-hashes -r requirements-lock-pip.txt --no-index --find-links=%{_builddir}/%{name}-%{version}/vendor
    %{buildroot}/opt/sysmanage-agent/.venv/bin/pip install --require-hashes -r requirements-lock.txt --no-index --find-links=%{_builddir}/%{name}-%{version}/vendor
fi

# Fix virtualenv paths to use final installation directory instead of buildroot
sed -i 's|%{buildroot}||g' %{buildroot}/opt/sysmanage-agent/.venv/pyvenv.cfg
# Also fix any hardcoded paths in activation scripts
find %{buildroot}/opt/sysmanage-agent/.venv/bin -type f -exec sed -i 's|%{buildroot}||g' {} \;
# ...and the interpreter links, which point into the build root when the
# venv was made from the bundled Python (rpmbuild refuses those).
for link in %{buildroot}/opt/sysmanage-agent/.venv/bin/python*; do
    target=$(readlink "$link") || continue
    case "$target" in %{buildroot}/*) ln -sfn "${target#%{buildroot}}" "$link";; esac
done

# Install example config
install -m 644 installer/centos/sysmanage-agent.yaml.example %{buildroot}/etc/sysmanage-agent/

# Install systemd service
install -d %{buildroot}/usr/lib/systemd/system
install -m 644 installer/centos/sysmanage-agent.service %{buildroot}/usr/lib/systemd/system/

# Install sudoers file
# Note: Do NOT create /etc/sudoers.d directory - it's owned by the sudo package
# The directory will exist because sudo is a Requires dependency
install -m 440 -D installer/centos/sysmanage-agent.sudoers %{buildroot}/etc/sudoers.d/sysmanage-agent
# The read-only malware scan helper: root's alone, outside /opt/sysmanage-agent
install -m 755 -D installer/common/malware-scan %{buildroot}/usr/sbin/sysmanage-malware-scan
install -m 755 -D installer/common/drill-firewall %{buildroot}/usr/sbin/sysmanage-drill-firewall
# The narrow root helper and its root-owned rules
install -m 755 -D installer/common/agent-helper %{buildroot}/usr/sbin/sysmanage-agent-helper
install -m 644 -D installer/common/agent-helper-crypto %{buildroot}/usr/sbin/sysmanage-agent-helper-crypto
install -m 644 -D installer/common/agent-helper-repos %{buildroot}/usr/sbin/sysmanage-agent-helper-repos
install -m 644 -D installer/common/agent-helper-files %{buildroot}/usr/sbin/sysmanage-agent-helper-files
install -m 644 -D installer/common/agent-helper-plan %{buildroot}/usr/sbin/sysmanage-agent-helper-plan
install -m 644 -D installer/common/agent-helper-run %{buildroot}/usr/sbin/sysmanage-agent-helper-run
install -m 644 -D installer/common/agent-helper-ops %{buildroot}/usr/sbin/sysmanage-agent-helper-ops
install -m 644 -D installer/common/agent-helper-backup %{buildroot}/usr/sbin/sysmanage-agent-helper-backup
install -m 644 -D installer/common/agent-helper.json %{buildroot}/etc/sysmanage-agent-helper.json

# Install SBOM (Software Bill of Materials)
install -d %{buildroot}/usr/share/doc/sysmanage-agent/sbom
if [ -f sbom/sysmanage-agent-sbom.json ]; then
    install -m 644 sbom/sysmanage-agent-sbom.json %{buildroot}/usr/share/doc/sysmanage-agent/sbom/
fi

%pre
# Create sysmanage-agent user if it doesn't exist
if ! getent passwd sysmanage-agent >/dev/null; then
    useradd --system --user-group --home-dir /nonexistent --no-create-home \
        --shell /sbin/nologin --comment "SysManage Agent" sysmanage-agent
fi
exit 0

%post
# Set ownership of application directories
chown -R sysmanage-agent:sysmanage-agent /opt/sysmanage-agent
chown -R sysmanage-agent:sysmanage-agent /var/lib/sysmanage-agent
chown -R sysmanage-agent:sysmanage-agent /var/log/sysmanage-agent
chown -R sysmanage-agent:sysmanage-agent /etc/sysmanage-agent

# The agent's own files, on every install AND upgrade: its database and
# logs are its own and no one else's (they were 0755: any local user could
# read the database), and its key directory (client key, server pins) is
# its alone.
chmod 755 /opt/sysmanage-agent
chmod 750 /var/lib/sysmanage-agent
chmod 750 /var/log/sysmanage-agent
chmod 700 /etc/sysmanage-agent

# The packaged venv (built from the vendored wheels, its paths fixed
# above) is kept when it is complete; otherwise a new one is built
# beside it -- vendor/ first, then the network -- and swapped in only
# when it works.  It used to be deleted first, which left no agent at
# all when the rebuild could not reach PyPI (air gap, 2026-11-24).
# A rebuild uses the bundled Python when the package carries one (28.18).
AGENT_PYTHON=/opt/sysmanage-agent/python/bin/python3
[ -x "$AGENT_PYTHON" ] || AGENT_PYTHON=%{python3_bin}
sh /opt/sysmanage-agent/ensure-venv.sh /opt/sysmanage-agent "$AGENT_PYTHON"
chown -R sysmanage-agent:sysmanage-agent /opt/sysmanage-agent/.venv

# Create config file if it doesn't exist
if [ ! -f /etc/sysmanage-agent.yaml ]; then
    cp /etc/sysmanage-agent/sysmanage-agent.yaml.example /etc/sysmanage-agent.yaml
    echo "Please edit /etc/sysmanage-agent.yaml to configure the agent"
fi
# The configuration is root's: the agent reads it (its group) and never
# writes it, so the agent's account -- or a server commanding it -- cannot
# change what this host accepts (command_policy).  Earlier packages made it
# the agent's own; every upgrade corrects that.
if [ -f /etc/sysmanage-agent.yaml ]; then
    chown root:sysmanage-agent /etc/sysmanage-agent.yaml
    chmod 640 /etc/sysmanage-agent.yaml
fi

# Upgrade: the root helper obeys signed commands only for this host (28.3).
# A helper pinned by an earlier version records the host id the agent
# registered with (its database), once; nothing to do on a fresh install.
if [ "$1" -ge 2 ]; then
    /usr/sbin/sysmanage-agent-helper bind-host >/dev/null 2>&1 || :
fi

# Upgrade: the virtualization tools left the sudoers file (28.3); a host that
# already runs VMs keeps them, once (the root helper's own copy).
if [ "$1" -ge 2 ]; then
    /usr/sbin/sysmanage-agent-helper grant-migrate >/dev/null 2>&1 || :
fi

# Upgrade: a rules file rpm kept (noreplace) gets the root helper's new
# sections, with their defaults; nothing already in it changes.
if [ "$1" -ge 2 ]; then
    /usr/sbin/sysmanage-agent-helper upgrade-rules || :
fi

# Enable the service.  Plain systemctl here and in %%preun/%%postun, never
# the %%systemd_* macros: the published RPMs are built on Ubuntu (rpmbuild
# --nodeps), which has no systemd-rpm-macros, so each macro shipped as a
# literal command.  In %%preun that failed the scriptlet, and upgrading or
# erasing those packages failed, leaving the old version in the RPM
# database (lab, 2026-12-22).
if [ "$1" -eq 1 ]; then
    systemctl --no-reload preset sysmanage-agent.service >/dev/null 2>&1 || :
fi

# Explicitly start the service on fresh install
if [ $1 -eq 1 ]; then
    # Fresh install (not an upgrade)
    systemctl start sysmanage-agent.service >/dev/null 2>&1 || true
fi

# The setup steps are for a fresh install only ($1 is 1; an upgrade is 2
# or more): an upgrade keeps its /etc/sysmanage-agent.yaml, and telling
# the operator to set server.url again only alarms them.
if [ "$1" -eq 1 ]; then
    echo ""
    echo "=========================================="
    echo "SysManage Agent installation complete!"
    echo "=========================================="
    echo ""
    echo "Next steps:"
    echo "  1. sudo vim /etc/sysmanage-agent.yaml and set:"
    echo "       server.url                 your SysManage server, e.g. https://sysmanage.yourcompany.com"
    echo "       security.enrollment_token  (multi-tenant servers; TOP-LEVEL security section)"
    echo "  2. sudo systemctl restart sysmanage-agent"
    echo "  3. sudo systemctl status sysmanage-agent"
    echo "     Until server.url is set the agent does not start: status shows"
    echo "     'status=78/CONFIG' and the log says what to edit."
    echo "  4. Approve the host on the server's Hosts page."
    echo ""
    echo "Log files are located in: /var/log/sysmanage-agent/"
    echo ""
else
    echo "SysManage Agent upgraded; its configuration is unchanged."
fi

%preun
# Erase (not upgrade): stop and disable the service.
if [ "$1" -eq 0 ]; then
    systemctl --no-reload disable --now sysmanage-agent.service >/dev/null 2>&1 || :
fi
exit 0

%postun
systemctl daemon-reload >/dev/null 2>&1 || :
# Upgrade: restart a running agent on the new code (KillMode=process, so an
# upgrade the agent started itself keeps running).
if [ "$1" -ge 1 ]; then
    systemctl try-restart sysmanage-agent.service >/dev/null 2>&1 || :
fi

# Clean up on purge (erase)
if [ $1 -eq 0 ]; then
    # Remove log files
    rm -rf /var/log/sysmanage-agent || true

    # Remove configuration directory
    rm -rf /etc/sysmanage-agent || true

    # Remove database and runtime data
    rm -rf /var/lib/sysmanage-agent || true

    # Remove user and group
    if getent passwd sysmanage-agent >/dev/null; then
        userdel sysmanage-agent >/dev/null 2>&1 || true
    fi
fi

%files
%license LICENSE
%doc README.md
/opt/sysmanage-agent/
/etc/sysmanage-agent/
%dir /var/lib/sysmanage-agent
%dir /var/log/sysmanage-agent
/usr/lib/systemd/system/sysmanage-agent.service
%config(noreplace) /etc/sudoers.d/sysmanage-agent
%attr(0755,root,root) /usr/sbin/sysmanage-malware-scan
%attr(0755,root,root) /usr/sbin/sysmanage-drill-firewall
%attr(0755,root,root) /usr/sbin/sysmanage-agent-helper
%attr(0644,root,root) /usr/sbin/sysmanage-agent-helper-crypto
%attr(0644,root,root) /usr/sbin/sysmanage-agent-helper-repos
%attr(0644,root,root) /usr/sbin/sysmanage-agent-helper-files
%attr(0644,root,root) /usr/sbin/sysmanage-agent-helper-plan
%attr(0644,root,root) /usr/sbin/sysmanage-agent-helper-run
%attr(0644,root,root) /usr/sbin/sysmanage-agent-helper-ops
%attr(0644,root,root) /usr/sbin/sysmanage-agent-helper-backup
%config(noreplace) %attr(0644,root,root) /etc/sysmanage-agent-helper.json
%doc /usr/share/doc/sysmanage-agent/sbom/

%changelog
* Mon Oct 14 2024 Bryan Everly <bryan@theeverlys.com> - 0.1.0-1
- Initial RPM release
- Support for CentOS, RHEL, Fedora, Rocky Linux, AlmaLinux
