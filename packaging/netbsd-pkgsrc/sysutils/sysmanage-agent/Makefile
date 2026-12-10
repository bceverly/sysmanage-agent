# $NetBSD$
#
# Phase 11.8 pkgsrc-wip submission stub.  ``DISTNAME`` and
# ``GITHUB_TAG`` are sed-replaced from ``0.0.0`` / ``v0.0.0`` to the
# release tag value by the ``netbsd-pkgsrc`` job in
# build-and-release.yml.  Do not hand-edit on release.

DISTNAME=	sysmanage-agent-0.0.0
CATEGORIES=	sysutils python
MASTER_SITES=	${MASTER_SITE_GITHUB:=bceverly/sysmanage-agent/}
GITHUB_TAG=	v0.0.0
EXTRACT_SUFX=	.tar.gz

MAINTAINER=	bryan@theeverlys.com
HOMEPAGE=	https://github.com/bceverly/sysmanage-agent/
COMMENT=	Cross-platform system management agent for SysManage
LICENSE=	gnu-agpl-v3

WRKSRC=		${WRKDIR}/sysmanage-agent-${PKGVERSION_NOREV}

USE_LANGUAGES=	c
NO_CONFIGURE=	yes
PKG_DESTDIR_SUPPORT=	user-destdir

DEPENDS+=	${PYPKGPREFIX}-websockets-[0-9]*:../../net/py-websockets
DEPENDS+=	${PYPKGPREFIX}-yaml-[0-9]*:../../textproc/py-yaml
DEPENDS+=	${PYPKGPREFIX}-aiohttp-[0-9]*:../../www/py-aiohttp
DEPENDS+=	${PYPKGPREFIX}-cryptography-[0-9]*:../../security/py-cryptography
DEPENDS+=	${PYPKGPREFIX}-bcrypt-[0-9]*:../../security/py-bcrypt
DEPENDS+=	${PYPKGPREFIX}-psutil-[0-9]*:../../sysutils/py-psutil
DEPENDS+=	${PYPKGPREFIX}-aiofiles-[0-9]*:../../devel/py-aiofiles
DEPENDS+=	${PYPKGPREFIX}-sqlalchemy-[0-9]*:../../databases/py-sqlalchemy
DEPENDS+=	${PYPKGPREFIX}-alembic-[0-9]*:../../databases/py-alembic
DEPENDS+=	${PYPKGPREFIX}-defusedxml-[0-9]*:../../textproc/py-defusedxml
DEPENDS+=	${PYPKGPREFIX}-packaging-[0-9]*:../../devel/py-packaging

# The agent needs Python 3.10+: its dependencies ship security fixes only for 3.10+.
PYTHON_VERSIONS_INCOMPATIBLE=	27 39

do-install:
	${INSTALL_DATA_DIR} ${DESTDIR}${PREFIX}/libexec/sysmanage-agent
	${INSTALL_SCRIPT} ${WRKSRC}/main.py \
		${DESTDIR}${PREFIX}/libexec/sysmanage-agent/main.py
	${INSTALL_DATA} ${WRKSRC}/alembic.ini \
		${DESTDIR}${PREFIX}/libexec/sysmanage-agent/alembic.ini
	cd ${WRKSRC} && pax -rw src ${DESTDIR}${PREFIX}/libexec/sysmanage-agent/
	${INSTALL_DATA_DIR} ${DESTDIR}${PREFIX}/share/examples/sysmanage-agent
	${INSTALL_DATA} ${WRKSRC}/sysmanage-agent-system.yaml \
		${DESTDIR}${PREFIX}/share/examples/sysmanage-agent/sysmanage-agent.yaml

# ML-KEM / ML-DSA for the post-quantum channel when py-cryptography's OpenSSL
# lacks them (src/security/pq_native.py).  Plain C from the distfile.
do-build:
	cd ${WRKSRC} && CC="${CC}" ${PYTHONBIN} -I src/security/pqnative/build.py \
		--plain-name --check

# src/ is ~300 files that change every release: list what do-install staged
# rather than enumerating it in PLIST (which names only the fixed files).
GENERATE_PLIST+=	cd ${DESTDIR}${PREFIX} && \
	${FIND} libexec/sysmanage-agent/src -type f -print | ${SORT};

.include "../../lang/python/application.mk"
.include "../../mk/bsd.pkg.mk"
