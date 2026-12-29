Name:           sysmanage-agent
Version:        3.16.1.65
Release:        0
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

# Disable automatic Python dependency generation
# We manually specify the SUSE / EL8 python in Requires (below)
%global __requires_exclude ^python\\(abi\\)
# The bundled Python and the venv are private to the agent: they must not
# provide libraries to the rest of the system, and their own libraries
# (libpython inside the bundle, found through its rpath) are not system
# requirements (ROADMAP 28.18).
%global __provides_exclude_from ^/opt/sysmanage-agent/(python|\\.venv)/.*$
%global __requires_exclude_from ^/opt/sysmanage-agent/(python|\\.venv)/.*$

# Handle different Python package names across distributions
# SLE 15 SP7 and Tumbleweed use python311-* packages; Leap 16 and SLES 16
# ship Python 3.13 only (python311 is unresolvable there); EL8 has
# python3.11; Fedora, RHEL 9+, CentOS, Amazon Linux use python3-* packages
%if 0%{?suse_version} >= 1600 && 0%{?suse_version} < 1699
%global suse_python python313
%global legacy_python_bin python3.13
%else
%global suse_python python311
%global legacy_python_bin python3.11
%endif
%if 0%{?suse_version}
BuildRequires:  %{suse_python}-devel
BuildRequires:  %{suse_python}-pip
%else
%if 0%{?el8}
BuildRequires:  python3.11-devel
BuildRequires:  python3.11-pip
%else
BuildRequires:  python3-devel
BuildRequires:  python3-pip
%endif
%endif

BuildRequires:  python3-setuptools
%if 0%{?openeuler_version}
# openEuler 24.03 (OBS repository openEuler_24.03) has no
# systemd-rpm-macros package: systemd itself ships macros.systemd there.
# Checked against the 24.03 LTS "everything" repository on 2026-12-14,
# after OBS reported "nothing provides systemd-rpm-macros".
BuildRequires:  systemd
%else
BuildRequires:  systemd-rpm-macros
%endif
# Owner of /etc/sudoers.d in the build root, so OBS's filelist check sees
# the directory our sudoers drop-in lands in as owned.
BuildRequires:  sudo

%if 0%{?suse_version}
BuildRequires:  fdupes
%endif

# pip only rebuilds the venv when the packaged one does not suit this
# host's Python (ensure-venv.sh); the packaged venv needs nothing beyond
# python itself.  Recommends, not Requires: an air-gapped host installs
# the .rpm with rpm -i and no repository, where a hard Requires on pip
# refuses it, as the .deb's did on the air-gap lab server (2026-11-25).
%if 0%{?suse_version}
Requires:       %{suse_python}
Recommends:     %{suse_python}-pip
%else
%if 0%{?el8}
Requires:       python3.11
Recommends:     python3.11-pip
%else
Requires:       python3
Recommends:     python3-pip
%endif
%endif

Requires:       systemd
Requires:       sudo
Requires(pre):  shadow
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd
# Optional: KVM host tooling -- required when this agent manages KVM
# child hosts via the SysManage server's Pro+ virtualization_engine.
# Suggests, not Recommends (2026-11-05): dnf and zypper install Recommends
# by default, so every managed host got the virtualization toolchain.  Only
# hosts that run VMs need these; install them there.
Suggests:       genisoimage
%if 0%{?openeuler_version}
# openEuler packages qemu-img on its own; it has no qemu-tools.
Suggests:       qemu-img
%else
Suggests:       qemu-tools
%endif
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
# Extract vendor dependencies to current directory
tar xzf %{_sourcedir}/%{name}-vendor-%{version}.tar.gz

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
# pqnative's C sources and build.py make the BSD packages' module only; a
# Linux package never compiles them, and pq_native.py falls back when no
# _pqnative module is present (rpmlint: devel-file-in-non-devel-package).
rm -rf %{buildroot}/opt/sysmanage-agent/src/security/pqnative/vendor
rm -f %{buildroot}/opt/sysmanage-agent/src/security/pqnative/*.c %{buildroot}/opt/sysmanage-agent/src/security/pqnative/build.py
install -m 644 main.py %{buildroot}/opt/sysmanage-agent/
install -m 644 alembic.ini %{buildroot}/opt/sysmanage-agent/
install -m 644 requirements-prod.txt %{buildroot}/opt/sysmanage-agent/
# The hash-pinned locks every pip install uses (ROADMAP 28.28; ensure-venv.sh).
install -m 644 requirements-lock.txt requirements-lock-pip.txt %{buildroot}/opt/sysmanage-agent/
install -m 755 installer/common/ensure-venv.sh %{buildroot}/opt/sysmanage-agent/ensure-venv.sh

# Copy vendor directory for offline installation
cp -r vendor %{buildroot}/opt/sysmanage-agent/
# The pinned Python's archives are for the build, not the package.
rm -rf %{buildroot}/opt/sysmanage-agent/vendor/python

# Create virtualenv and install Python dependencies from vendor directory
# python3.11 or python3.13 for SUSE (legacy_python_bin above) and python3.11
# for EL8, python3 for Fedora/RHEL 9+/Amazon Linux.
# The system Python when it can do post-quantum key exchange, else the
# pinned one with OpenSSL 3.5 (installer/python/venv-python.sh; 28.18).
%ifarch ppc64le s390x
# PyPI has no wheels at the locked versions for part of the lock on these
# processors (psutil and PyYAML on ppc64le; cryptography, MarkupSafe and
# psutil on s390x), and OBS has no network.  vendor/ carries the wheels CI
# built for them (riscv64-wheels.yml, its jammy set), which are for the
# pinned Python: bundle it on every release, whatever its own Python can do.
export SYSMANAGE_AGENT_PYTHON=bundle
%endif
%if 0%{?suse_version} || 0%{?el8}
VENV_PYTHON=$(sh installer/python/venv-python.sh %{buildroot}/opt/sysmanage-agent %{legacy_python_bin})
%else
VENV_PYTHON=$(sh installer/python/venv-python.sh %{buildroot}/opt/sysmanage-agent python3)
%endif
"$VENV_PYTHON" -m venv %{buildroot}/opt/sysmanage-agent/.venv
"%{buildroot}/opt/sysmanage-agent/.venv/bin/python3" -I -c "import ssl; print('Agent TLS library:', ssl.OPENSSL_VERSION)"
# Hash-pinned (ROADMAP 28.28): vendor/ holds the files of the locks.
%{buildroot}/opt/sysmanage-agent/.venv/bin/pip install --require-hashes -r requirements-lock-pip.txt --no-index --find-links=%{_builddir}/%{name}-%{version}/vendor
%ifarch ppc64le s390x
# The wheels CI built have no published digest: requirements-lock-vendor.txt
# is the lock with their SHA-256 and SHA-512 added, and a wheel that is not a
# locked project at its locked version fails the build here (as the .deb's
# debian/rules does).  ensure-venv.sh rebuilds from it too.
"$VENV_PYTHON" -I scripts/requirements_lock.py local-lock vendor \
    %{buildroot}/opt/sysmanage-agent/requirements-lock-vendor.txt requirements-lock.txt --unlocked pip
%{buildroot}/opt/sysmanage-agent/.venv/bin/pip install --prefer-binary --require-hashes -r %{buildroot}/opt/sysmanage-agent/requirements-lock-vendor.txt --no-index --find-links=%{_builddir}/%{name}-%{version}/vendor
%else
%{buildroot}/opt/sysmanage-agent/.venv/bin/pip install --require-hashes -r requirements-lock.txt --no-index --find-links=%{_builddir}/%{name}-%{version}/vendor
%endif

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

# Remove development files (headers, source files) to reduce package size and avoid rpmlint errors
find %{buildroot}/opt/sysmanage-agent/.venv -type f \( -name "*.h" -o -name "*.c" -o -name "*.cpp" -o -name "*.hpp" \) -delete

# Python 3.13's venv writes a .gitignore into the venv (rpmlint:
# version-control-internal-file).
rm -f %{buildroot}/opt/sysmanage-agent/.venv/.gitignore
# The setuptools a Python 3.11 venv carries has empty test files
# (rpmlint: zero-length); no test directory is needed at run time.
find %{buildroot}/opt/sysmanage-agent/.venv/lib -path '*/tests/*' -type f -size 0 -delete

# The bundled Python (28.18; always on ppc64le and s390x) is a runtime, not a
# toolchain: the agent never uses its headers, static libraries, build
# configuration, link-time libpython3.N.so, Tcl/Tk (tkinter, IDLE,
# turtledemo) or pkg-config files.  Left in, rpmlint on Leap
# 16 scored them far past OBS's limit of 999 (222 devel files at 50 each, the
# Tcl/Tk libraries' build-host RUNPATH /tools/deps/lib at 10000 each).
PY_LIBS=
BUNDLE=%{buildroot}/opt/sysmanage-agent/python
if [ -d "$BUNDLE" ]; then
    rm -rf "$BUNDLE"/include "$BUNDLE"/lib/pkgconfig "$BUNDLE"/lib/tcl* "$BUNDLE"/lib/tk* \
        "$BUNDLE"/lib/itcl* "$BUNDLE"/lib/thread* "$BUNDLE"/lib/libtcl* \
        "$BUNDLE"/lib/python3*/tkinter "$BUNDLE"/lib/python3*/idlelib \
        "$BUNDLE"/lib/python3*/turtledemo "$BUNDLE"/lib/python3*/lib-dynload/_tkinter.* \
        "$BUNDLE"/lib/python3*/config-* "$BUNDLE"/lib/libpython3.[0-9]*.so "$BUNDLE"/bin/idle3*
    find "$BUNDLE" -type f -name '*.a' -delete
    # (rpmlint: zero-length)
    rm -f "$BUNDLE"/lib/python3*/lib-dynload/.empty
    PY_LIBS="$BUNDLE/lib"
fi

# Python modules are imported, never run by path: none should be executable
# (rpmlint: script-without-shebang) or carry a shebang (rpmlint:
# non-executable-script).  The agent's own modules and pip's vendored ones
# have "#!/usr/bin/env python3" lines; the shebang becomes a bare "#" so line
# numbers in tracebacks stay the same.  .venv/bin is left alone.  This runs
# before deduplication, because sed -i would split hard links.
# The bundled Python's standard library and pip too, when it is there.
find %{buildroot}/opt/sysmanage-agent/src %{buildroot}/opt/sysmanage-agent/.venv/lib $PY_LIBS \
    -type f -name '*.py' -perm /111 -exec chmod a-x {} +
find %{buildroot}/opt/sysmanage-agent/src %{buildroot}/opt/sysmanage-agent/.venv/lib $PY_LIBS \
    -type f -name '*.py' -exec sh -c 'for f; do case "$(head -n 1 "$f")" in "#!"*) sed -i "1s|^#!.*\$|#|" "$f";; esac; done' sh {} +

# Deduplicate files to save space
# Use the fdupes macro on OBS (openSUSE), use fdupes command elsewhere
%if 0%{?suse_version}
%fdupes %{buildroot}/opt/sysmanage-agent/.venv
%else
# For non-openSUSE builds, use fdupes if available, otherwise skip
if command -v fdupes >/dev/null 2>&1; then
    fdupes -r -1 -N %{buildroot}/opt/sysmanage-agent/.venv | while read line; do
        first=true
        for file in $line; do
            if $first; then
                first=false
            else
                rm -f "$file"
                ln "$line" "$file"
            fi
        done
    done
fi
%endif

# Install example config
install -m 644 installer/opensuse/sysmanage-agent.yaml.example %{buildroot}/etc/sysmanage-agent/

# Install systemd service
install -d %{buildroot}/usr/lib/systemd/system
install -m 644 installer/opensuse/sysmanage-agent.service %{buildroot}/usr/lib/systemd/system/

# Install sudoers file
# Note: Do NOT create /etc/sudoers.d directory - it's owned by the sudo package
# The directory will exist because sudo is a Requires dependency
install -m 440 -D installer/opensuse/sysmanage-agent.sudoers %{buildroot}/etc/sudoers.d/sysmanage-agent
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
%if 0%{?suse_version}
%service_add_pre sysmanage-agent.service
%endif
# Outside a SUSE build root, plain systemctl here and in %%post, %%preun and
# %%postun, never the %%systemd_* macros: the published RPM is built on
# Ubuntu (rpmbuild --nodeps), which has no systemd-rpm-macros, and
# openEuler's macros.systemd defines no %%systemd_pre.  A macro that is not
# defined ships as a literal command; in %%preun that failed the scriptlet,
# so upgrading or erasing the package failed and left the old version in
# the RPM database (lab, 2026-12-22).
if ! getent group sysmanage-agent >/dev/null; then
    groupadd --system sysmanage-agent
fi
if ! getent passwd sysmanage-agent >/dev/null; then
    useradd --system --gid sysmanage-agent --home-dir /nonexistent --no-create-home \
        --shell /sbin/nologin --comment "SysManage Agent" sysmanage-agent
fi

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
%if 0%{?suse_version} || 0%{?el8}
AGENT_PYTHON=/opt/sysmanage-agent/python/bin/python3
[ -x "$AGENT_PYTHON" ] || AGENT_PYTHON=%{legacy_python_bin}
sh /opt/sysmanage-agent/ensure-venv.sh /opt/sysmanage-agent "$AGENT_PYTHON"
%else
AGENT_PYTHON=/opt/sysmanage-agent/python/bin/python3
[ -x "$AGENT_PYTHON" ] || AGENT_PYTHON=python3
sh /opt/sysmanage-agent/ensure-venv.sh /opt/sysmanage-agent "$AGENT_PYTHON"
%endif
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

# Enable and start the service
%if 0%{?suse_version}
%service_add_post sysmanage-agent.service
%else
# Explicitly enable the service on RHEL/Fedora/CentOS
systemctl enable sysmanage-agent.service >/dev/null 2>&1 || :
%endif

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
%if 0%{?suse_version}
%service_del_preun sysmanage-agent.service
%else
# Erase (not upgrade): stop and disable the service.
if [ "$1" -eq 0 ]; then
    systemctl --no-reload disable --now sysmanage-agent.service >/dev/null 2>&1 || :
fi
%endif

%postun
%if 0%{?suse_version}
%service_del_postun sysmanage-agent.service
%else
systemctl daemon-reload >/dev/null 2>&1 || :
# Upgrade: restart a running agent on the new code (KillMode=process, so an
# upgrade the agent started itself keeps running).
if [ "$1" -ge 1 ]; then
    systemctl try-restart sysmanage-agent.service >/dev/null 2>&1 || :
fi
%endif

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
    if getent group sysmanage-agent >/dev/null; then
        groupdel sysmanage-agent >/dev/null 2>&1 || true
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
# Note: Do NOT declare %%dir /etc/sudoers.d - it's owned by the sudo package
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
%dir /usr/share/doc/sysmanage-agent
%doc /usr/share/doc/sysmanage-agent/sbom/

%changelog
* Mon Oct 14 2024 Bryan Everly <bryan@theeverlys.com> - 0.1.0-0
- Initial RPM release for openSUSE
- Support for openSUSE Leap, Tumbleweed, and SLES
