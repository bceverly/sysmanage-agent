# $OpenBSD$

COMMENT =		lightweight system monitoring agent for SysManage

GH_ACCOUNT =		bceverly
GH_PROJECT =		sysmanage-agent
GH_TAGNAME =		v0.0.0  # Auto-updated by make installer
REVISION =		0

CATEGORIES =		sysutils

HOMEPAGE =		https://sysmanage.org

MAINTAINER =		Your Name <your.email@example.com>

# AGPLv3
PERMIT_PACKAGE =	Yes

MODULES =		lang/python

# NOTE: py-packaging lives in sysutils/ on OpenBSD, NOT devel/ -- devel/ is
# the FreeBSD path and copying it here made `make package` die with
# "Broken dependency: devel/py-packaging non existent" on 7.8 and 7.9.
# Verified against ports/sysutils/py-packaging rev 1.25 (7.8) / 1.26 (7.9).
RUN_DEPENDS =		net/py-websockets${MODPY_FLAVOR} \
			textproc/py-yaml${MODPY_FLAVOR} \
			www/py-aiohttp${MODPY_FLAVOR} \
			security/py-cryptography${MODPY_FLAVOR} \
			databases/py-sqlalchemy${MODPY_FLAVOR} \
			databases/py-alembic${MODPY_FLAVOR} \
			sysutils/py-psutil${MODPY_FLAVOR} \
			textproc/py-defusedxml${MODPY_FLAVOR} \
			security/py-bcrypt${MODPY_FLAVOR} \
			sysutils/py-packaging${MODPY_FLAVOR}

# do-build compiles one small C module: ML-KEM / ML-DSA for the
# post-quantum channel, which py-cryptography on LibreSSL does not offer
# (src/security/pq_native.py).  Plain C from the tarball, no network.
do-build:
	cd ${WRKSRC} && CC="${CC}" ${MODPY_BIN} -I src/security/pqnative/build.py \
		--plain-name --check

NO_TEST =		Yes

# Installation directories
SUBST_VARS +=		SYSCONFDIR LOCALSTATEDIR

# User and group for the daemon
SYSMANAGE_USER =	_sysmanage
SYSMANAGE_GROUP =	_sysmanage

do-install:
	${INSTALL_DATA_DIR} ${PREFIX}/libexec/sysmanage-agent
	${INSTALL_SCRIPT} ${WRKSRC}/main.py ${PREFIX}/libexec/sysmanage-agent/
	test -d ${WRKSRC}/src && \
		cp -R ${WRKSRC}/src ${PREFIX}/libexec/sysmanage-agent/ || true
	test -f ${WRKSRC}/alembic.ini && \
		${INSTALL_DATA} ${WRKSRC}/alembic.ini ${PREFIX}/libexec/sysmanage-agent/ || true
	test -d ${WRKSRC}/alembic && \
		cp -R ${WRKSRC}/alembic ${PREFIX}/libexec/sysmanage-agent/ || true
	test -d ${WRKSRC}/database && \
		cp -R ${WRKSRC}/database ${PREFIX}/libexec/sysmanage-agent/ || true
	test -d ${WRKSRC}/i18n && \
		cp -R ${WRKSRC}/i18n ${PREFIX}/libexec/sysmanage-agent/ || true
	test -d ${WRKSRC}/security && \
		cp -R ${WRKSRC}/security ${PREFIX}/libexec/sysmanage-agent/ || true
	${INSTALL_DATA_DIR} ${PREFIX}/share/examples/sysmanage-agent
	test -f ${WRKSRC}/sysmanage-agent-system.yaml && \
		${INSTALL_DATA} ${WRKSRC}/sysmanage-agent-system.yaml \
			${PREFIX}/share/examples/sysmanage-agent/sysmanage-agent-system.yaml || true
	${INSTALL_DATA_DIR} ${PREFIX}/share/doc/sysmanage-agent
	${INSTALL_DATA} ${WRKSRC}/README.md ${PREFIX}/share/doc/sysmanage-agent/
	test -f ${WRKSRC}/LICENSE && \
		${INSTALL_DATA} ${WRKSRC}/LICENSE ${PREFIX}/share/doc/sysmanage-agent/ || true
	${INSTALL_DATA_DIR} ${PREFIX}/share/doc/sysmanage-agent/sbom
	test -f ${WRKSRC}/sbom/sysmanage-agent-sbom.json && \
		${INSTALL_DATA} ${WRKSRC}/sbom/sysmanage-agent-sbom.json \
			${PREFIX}/share/doc/sysmanage-agent/sbom/ || true
	# The restore drill network helper (vmm), root's alone.
	${INSTALL_SCRIPT} ${WRKSRC}/installer/common/drill-firewall-pf \
		${PREFIX}/sbin/sysmanage-drill-firewall
	# The narrow root helper, root's alone, on the ports Python; its rules
	# are copied to /etc by @sample.
	sed '1s|.*|#!${LOCALBASE}/bin/python3 -IS|' ${WRKSRC}/installer/common/agent-helper \
		> ${PREFIX}/sbin/sysmanage-agent-helper
	chmod 0755 ${PREFIX}/sbin/sysmanage-agent-helper
	${INSTALL_DATA} ${WRKSRC}/installer/common/agent-helper-crypto \
		${PREFIX}/sbin/sysmanage-agent-helper-crypto
	${INSTALL_DATA} ${WRKSRC}/installer/common/agent-helper-repos \
		${PREFIX}/sbin/sysmanage-agent-helper-repos
	${INSTALL_DATA} ${WRKSRC}/installer/common/agent-helper-files \
		${PREFIX}/sbin/sysmanage-agent-helper-files
	${INSTALL_DATA} ${WRKSRC}/installer/common/agent-helper-plan \
		${PREFIX}/sbin/sysmanage-agent-helper-plan
	${INSTALL_DATA} ${WRKSRC}/installer/common/agent-helper-run \
		${PREFIX}/sbin/sysmanage-agent-helper-run
	${INSTALL_DATA} ${WRKSRC}/installer/common/agent-helper-ops \
		${PREFIX}/sbin/sysmanage-agent-helper-ops
	${INSTALL_DATA} ${WRKSRC}/installer/common/agent-helper-backup \
		${PREFIX}/sbin/sysmanage-agent-helper-backup
	${INSTALL_DATA} ${WRKSRC}/installer/common/agent-helper.json \
		${PREFIX}/share/examples/sysmanage-agent/agent-helper.json
	${INSTALL_DATA_DIR} ${DESTDIR}/etc/rc.d
	${INSTALL_SCRIPT} ${FILESDIR}/sysmanage_agent.rc \
		${DESTDIR}/etc/rc.d/sysmanage_agent

.include <bsd.port.mk>
