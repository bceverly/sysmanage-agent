# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
Pytest configuration and shared fixtures for SysManage agent tests.
Provides isolated test database and mocking infrastructure.
"""

import asyncio
import gc
import glob
import logging
import os
import platform
import sys
import tempfile
import uuid
import warnings
from unittest.mock import AsyncMock, MagicMock, Mock, patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# Mock the aiohttp module if not available
if "aiohttp" not in sys.modules:
    sys.modules["aiohttp"] = MagicMock()
    sys.modules["aiohttp.ClientSession"] = MagicMock()
    sys.modules["aiohttp.ClientError"] = Exception


# Replace the i18n _ function with a passthrough for testing
# This must happen before any modules that use _ are imported
def _passthrough(x):
    """Passthrough function for i18n during testing."""
    return x


# We need to patch this early, before modules are imported
# Import i18n module and replace the _ function
try:
    import src.i18n as i18n_module

    i18n_module._ = _passthrough
except ImportError:
    pass

# Also patch the firewall modules specifically after they're imported
# to ensure the _ function is replaced in all modules that use it
_firewall_modules_to_patch = [
    "src.sysmanage_agent.operations.firewall_linux_ufw",
    "src.sysmanage_agent.operations.firewall_linux_firewalld",
    "src.sysmanage_agent.operations.firewall_linux",
    "src.sysmanage_agent.operations.firewall_operations",
    "src.sysmanage_agent.operations.firewall_base",
    "src.sysmanage_agent.operations.firewall_bsd",
    "src.sysmanage_agent.operations.firewall_bsd_pf",
    "src.sysmanage_agent.operations.firewall_bsd_ipfw",
    "src.sysmanage_agent.operations.firewall_bsd_npf",
    "src.sysmanage_agent.operations.firewall_macos",
    "src.sysmanage_agent.operations.firewall_windows",
]


def _patch_i18n_in_module(module_name):
    """Patch the _ function in a module if it's been imported."""
    if module_name in sys.modules:
        module = sys.modules[module_name]
        if hasattr(module, "_"):
            module._ = _passthrough


# pylint: disable=wrong-import-position,wildcard-import,unused-wildcard-import
# Import after mocking to avoid import errors
from main import SysManageAgent
from src.database.base import Base, DatabaseManager
from src.database.models import *

# After all imports, patch any firewall modules that were imported
for _mod_name in _firewall_modules_to_patch:
    _patch_i18n_in_module(_mod_name)


@pytest.fixture
def unprivileged_sudo():
    """Pin the privileged runner to "unprivileged agent, sudo installed"
    (ROADMAP 28.16), so a test that expects ``sudo -n`` in a command gets it
    whether the suite runs as root, as a user, or on Windows CI."""
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.core import agent_privileges

    with patch.object(agent_privileges, "is_root", return_value=False), patch.object(
        agent_privileges, "_sudo_installed", return_value=True
    ):
        yield


@pytest.fixture
def test_db_path():
    """Create a unique test database path for each test."""
    test_db_fd, test_db_file = tempfile.mkstemp(
        suffix=f"_test_{uuid.uuid4().hex}.db", prefix="sysmanage_agent_"
    )
    os.close(test_db_fd)  # Close the file descriptor, we only need the path

    yield test_db_file

    # Clean up the temporary database file after test
    try:
        if os.path.exists(test_db_file):
            os.unlink(test_db_file)
    except OSError:
        pass


@pytest.fixture
def engine(test_db_path):  # pylint: disable=redefined-outer-name
    """Create test database engine with fresh schema for each test."""
    test_db_url = f"sqlite:///{test_db_path}"

    test_engine = create_engine(
        test_db_url,
        connect_args={"check_same_thread": False},
        echo=False,  # Set to True for SQL debugging
    )

    # Create all tables from models
    Base.metadata.create_all(bind=test_engine)

    yield test_engine

    # Clean up
    test_engine.dispose()


@pytest.fixture
def session(engine):  # pylint: disable=redefined-outer-name
    """Create a test database session with proper isolation."""
    testing_session_local = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    session_instance = testing_session_local()

    try:
        yield session_instance
    finally:
        session_instance.close()


@pytest.fixture
def mock_db_manager(test_db_path):  # pylint: disable=redefined-outer-name
    """Mock database manager that uses test database."""
    with patch("src.database.base.get_database_manager") as mock_get_db_manager:
        # Create a real DatabaseManager instance with test database
        test_db_manager = DatabaseManager(test_db_path)
        test_db_manager.create_tables()

        mock_get_db_manager.return_value = test_db_manager

        yield test_db_manager

        # Clean up
        test_db_manager.close()


@pytest.fixture
def agent_config():
    """Create a test agent configuration."""
    # Create a temporary log file for this test
    with tempfile.NamedTemporaryFile(mode="w", suffix=".log", delete=False) as temp_log:
        temp_log_path = temp_log.name

    # Convert to forward slashes for YAML compatibility on Windows
    temp_log_path_str = temp_log_path.replace("\\", "/")

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".yaml", delete=False
    ) as config_file:
        config_file.write(f"""
server:
  hostname: "test.example.com"
  port: 8000
  use_https: false
  api_path: "/api"
client:
  registration_retry_interval: 1
  max_registration_retries: 1
logging:
  level: "INFO"
  file: "{temp_log_path_str}"
websocket:
  auto_reconnect: false
  reconnect_interval: 1
  ping_interval: 5
database:
  path: ":memory:"  # Use in-memory database for tests
""")
        temp_config_path = config_file.name

    yield temp_config_path

    # Clean up temporary files
    if os.path.exists(temp_config_path):
        try:
            os.unlink(temp_config_path)
        except PermissionError:
            pass  # File may be locked on Windows
    if os.path.exists(temp_log_path):
        try:
            os.unlink(temp_log_path)
        except PermissionError:
            pass  # File may be locked on Windows


@pytest.fixture
def agent(agent_config, mock_db_manager):  # pylint: disable=redefined-outer-name
    """Create a SysManage agent instance for testing with mocked database."""
    _ = mock_db_manager
    with patch("main.initialize_database", return_value=True):
        agent_instance = SysManageAgent(agent_config)
        yield agent_instance


@pytest.fixture
def mock_websocket():
    """Create a mock WebSocket connection."""
    mock_ws = Mock()
    mock_ws.send = AsyncMock()
    mock_ws.recv = AsyncMock()
    mock_ws.close = AsyncMock()
    return mock_ws


@pytest.fixture
def sample_system_info():
    """Sample system information data."""
    return {
        "hostname": "test.example.com",
        "platform": "Linux",
        "ipv4": "192.168.1.100",
        "ipv6": "2001:db8::1",
        "architecture": "x86_64",
        "memory_total_mb": 16384,
        "cpu_count": 8,
        "disk_total_gb": 512,
    }


@pytest.fixture
def sample_command_message():
    """Sample command message from server."""
    return {
        "message_type": "command",
        "message_id": "cmd-123",
        "timestamp": "2024-01-01T00:00:00.000000",
        "data": {
            "command_type": "execute_shell",
            "parameters": {"command": "echo hello"},
            "timeout": 300,
        },
    }


@pytest.fixture
def event_loop():
    """Create event loop for async tests."""
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


@pytest.fixture
def mock_subprocess():
    """Mock subprocess for command execution tests."""
    mock_process = Mock()
    mock_process.communicate = AsyncMock(return_value=(b"Hello World\n", b""))
    mock_process.returncode = 0
    return mock_process


@pytest.fixture
def mock_package_manager():
    """Mock package manager for testing package operations."""
    mock_pm = Mock()
    mock_pm.list_installed_packages = Mock(
        return_value=[
            {"name": "test-package", "version": "1.0.0", "description": "Test package"}
        ]
    )
    mock_pm.list_available_packages = Mock(
        return_value=[
            {
                "name": "available-package",
                "version": "2.0.0",
                "description": "Available package",
            }
        ]
    )
    mock_pm.update_package_lists = Mock(return_value=True)
    return mock_pm


@pytest.fixture
def mock_os_operations():
    """Mock OS operations for testing system operations."""
    with (
        patch("platform.system", return_value="Linux"),
        patch("platform.release", return_value="5.15.0"),
        patch("platform.machine", return_value="x86_64"),
        patch("platform.node", return_value="test-host"),
    ):
        yield


@pytest.fixture(autouse=True)
def _backup_keys_on_linux(monkeypatch):
    """Backup key staging as on Linux unless a test says otherwise.

    ``key_files`` picks its staging path from ``platform.system()`` at import:
    Linux stages on /dev/shm and installs under /run, the BSDs mount a RAM
    file system under /var/run.  The macOS CI runner took the BSD path, so the
    tests written for the Linux flow failed there (CI, 2026-11-03).  The BSD
    tests set ``key_files.SYSTEM`` themselves, which overrides this."""
    from src.sysmanage_agent.backup import (
        key_files,
    )  # pylint: disable=import-outside-toplevel

    monkeypatch.setattr(key_files, "SYSTEM", "Linux")


_REAL_PLATFORM_SYSTEM = platform.system
_BSDS = frozenset({"FreeBSD", "OpenBSD", "NetBSD"})


@pytest.fixture(autouse=True)
def _privileges_on_linux(monkeypatch):
    """The privileged runner's allowlist as on Linux unless a test says
    otherwise.

    The allowlist is per OS: apt-get, ufw, zfs and the rest are granted on
    Linux, not on the BSDs.  The tests that expect ``sudo -n apt-get ...``
    were written for Linux, so on the FreeBSD, OpenBSD and NetBSD test VMs
    the agent rightly left the prefix off and about 50 tests failed (CI,
    2026-12-15).  A test that patches ``platform.system`` still gets the OS
    it asked for; only a real BSD host's answer is replaced (macOS and Windows
    CI already pass with their own)."""
    from src.sysmanage_agent.core import (
        agent_privileges,
    )  # pylint: disable=import-outside-toplevel

    def _system():
        system = platform.system()
        if platform.system is _REAL_PLATFORM_SYSTEM and system in _BSDS:
            return "Linux"
        return system

    monkeypatch.setattr(agent_privileges, "_host_system", _system)


@pytest.fixture(autouse=True)
def _isolated_run_ledger(request):
    """Give every test an empty, in-memory run ledger.

    ``run_ledger`` persists "when did X last run" in the agent database, and a
    test that does not mock that database reaches the REAL one on the machine
    running the suite -- reading what a dev agent recorded (so "is an update
    check due?" depends on the developer's laptop, and two tests passed in CI
    and failed locally, 2026-10-11) and, worse, writing into it.  The ledger's
    own tests patch a temporary database and test the real storage; they are
    left alone.
    """
    if request.module.__name__.endswith("test_run_ledger"):
        yield
        return
    from src.database import (  # pylint: disable=import-outside-toplevel
        run_ledger,
    )

    runs = {}
    with patch.object(run_ledger, "last_run", side_effect=runs.get), patch.object(
        run_ledger,
        "mark_run",
        side_effect=lambda name, when=None: runs.__setitem__(
            name, when or run_ledger._now()  # pylint: disable=protected-access
        ),
    ), patch.object(
        run_ledger, "forget", side_effect=lambda name: runs.pop(name, None)
    ):
        yield runs


@pytest.fixture(autouse=True)
def _no_release_index_network(monkeypatch, tmp_path):
    """The update scan reads vendor release indexes over the network
    (collection/release_targets) and saves what it found in the agent's
    state directory.  A test that runs a detector must neither reach the
    internet nor write beside a developer's real agent database: the index
    is "unreachable" and the state directory is the test's own, unless the
    test passes its own opener and directory."""
    from src.sysmanage_agent.collection import (  # pylint: disable=import-outside-toplevel
        release_targets,
    )

    def _offline(*_args, **_kwargs):
        raise OSError("no network in tests")

    monkeypatch.setattr(release_targets.urllib.request, "urlopen", _offline)
    monkeypatch.setattr(release_targets, "_state_dir", lambda: str(tmp_path))


@pytest.fixture(autouse=True)
def _no_signature_refresh(monkeypatch):
    """A malware scan refreshes ClamAV's signatures first (runs freshclam,
    which reaches the internet, and writes the agent's state directory).
    Tests of the scan operations must do neither: the refresh does nothing
    unless a test calls ``refresh_all`` itself."""
    from src.sysmanage_agent.collection import (  # pylint: disable=import-outside-toplevel
        malware_signature_update,
    )

    monkeypatch.setattr(
        malware_signature_update, "refresh", lambda *_args, **_kwargs: {}
    )


@pytest.fixture(autouse=True)
def cleanup_temp_files():
    """Automatically clean up any temporary files created during tests."""
    yield

    # Clean up any remaining temporary agent databases
    temp_files = glob.glob("/tmp/sysmanage_agent_test_*.db")
    for temp_file in temp_files:
        try:
            os.unlink(temp_file)
        except OSError:
            pass


@pytest.fixture(autouse=True)
def _reset_privilege_cache():
    """Clear ``is_running_privileged``'s process-lifetime cache between tests.

    The runtime cache is correct for production (privileges can't change
    without a restart) but it leaks across tests that mock
    ``os.geteuid`` / ``pwd.getpwuid`` / etc. -- once the first test under
    a given mock landed a value in the cache, every subsequent test
    sees that value regardless of its own mocks.  Resetting before
    each test gives each test a fresh slate.
    """
    # Late import -- top-level imports run before conftest's i18n
    # passthrough patch installs, and agent_utils transitively imports
    # ``src.i18n``.  Pulling the reset hook in here keeps the conftest
    # importable on a cold start; the per-test cost is one attribute
    # lookup against an already-cached module.
    from src.sysmanage_agent.core.agent_utils import (  # pylint: disable=import-outside-toplevel
        _reset_priv_cache_for_tests,
    )

    _reset_priv_cache_for_tests()
    yield
    _reset_priv_cache_for_tests()


# Test isolation helpers
def isolate_database_operations():
    """Context manager to isolate database operations in tests."""
    with patch("src.database.base.get_database_manager") as mock_get_db:
        # Create isolated in-memory database
        test_engine = create_engine(
            "sqlite:///:memory:", connect_args={"check_same_thread": False}
        )
        Base.metadata.create_all(bind=test_engine)

        mock_db_manager = Mock()  # pylint: disable=redefined-outer-name
        mock_db_manager.engine = test_engine
        mock_db_manager.SessionLocal = sessionmaker(bind=test_engine)
        mock_get_db.return_value = mock_db_manager

        yield mock_db_manager


# Legacy compatibility fixtures for existing tests
@pytest.fixture
def agent_legacy():
    """Legacy agent fixture for backward compatibility."""
    # Create a temporary log file for this test
    with tempfile.NamedTemporaryFile(mode="w", suffix=".log", delete=False) as temp_log:
        temp_log_path = temp_log.name

    # Convert to forward slashes for YAML compatibility on Windows
    temp_log_path_str = temp_log_path.replace("\\", "/")

    # Create a secure temporary file for testing
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".yaml", delete=False
    ) as legacy_config_file:
        legacy_config_file.write(f"""
server:
  hostname: "test.example.com"
  port: 8000
  use_https: false
  api_path: "/api"
client:
  registration_retry_interval: 1
  max_registration_retries: 1
logging:
  level: "INFO"
  file: "{temp_log_path_str}"
websocket:
  auto_reconnect: false
  reconnect_interval: 1
  ping_interval: 5
""")
        temp_config_path = legacy_config_file.name

    try:
        with patch("main.initialize_database", return_value=True):
            agent_instance = SysManageAgent(temp_config_path)
            yield agent_instance
    finally:
        # Clean up temporary files
        if os.path.exists(temp_config_path):
            os.unlink(temp_config_path)
        if os.path.exists(temp_log_path):
            os.unlink(temp_log_path)


def _close_orphaned_log_handlers():
    """Close any still-open ``agent.log`` file handler, wherever it now lives.

    Creating a ``SysManageAgent`` calls ``setup_logging``, which installs a
    ``GzipTimedRotatingFileHandler`` (a ``logging.FileHandler`` subclass) on the
    ROOT logger writing to a real ``agent.log``.  pytest's own logging plugin
    saves and restores ``root.handlers`` around every test phase, so when
    ``setup_logging`` swaps handlers mid-test, pytest later restores its saved
    list and ORPHANS the agent's file handler: it is no longer on
    ``root.handlers`` (so iterating the root logger can't find it) but is still
    open.  It then leaks as an ``unclosed file`` ResourceWarning when the garbage
    collector finalizes it -- a hard error under the warnings-as-errors policy.

    Find it via logging's global handler registry (``logging._handlerList``)
    instead, matching by file name so pytest's own ``/dev/null`` capture handler
    is left untouched.
    """
    root = logging.getLogger()
    # logging's global registry of every live handler (incl. ones detached
    # from the root logger) -- the only place the orphaned handler is reachable.
    for ref in list(logging._handlerList):  # pylint: disable=protected-access
        handler = ref() if callable(ref) else ref
        if not isinstance(handler, logging.FileHandler):
            continue
        if not getattr(handler, "baseFilename", "").endswith("agent.log"):
            continue
        try:
            handler.close()
        finally:
            root.removeHandler(handler)  # no-op if already detached


@pytest.fixture(autouse=True)
def _close_agent_log_handlers():
    """Close the agent's ``agent.log`` handler after every test (see helper)."""
    yield
    _close_orphaned_log_handlers()


def _gc_collect_quiet():
    """Run ``gc.collect()`` while suppressing event-loop ``ResourceWarning``s.

    On FreeBSD (and other BSDs), ``_UnixSelectorEventLoop`` allocates a
    self-pipe pair of Unix-domain sockets for signal wakeup.  If a test
    creates a real event loop (e.g. via ``asyncio.run()``) and the loop
    object becomes unreachable without being closed, ``gc.collect()``
    triggers ``BaseEventLoop.__del__`` which calls ``warnings.warn``
    with ``ResourceWarning`` for the unclosed loop *and* its two
    self-pipe sockets -- three warnings that the warnings-as-errors
    policy turns into hard failures via pytest's unraisable-exception
    hook.

    We cannot proactively *close* the loop here because that breaks
    pytest-asyncio's own event-loop lifecycle for async tests.  Instead,
    suppress the specific ``ResourceWarning`` messages during
    ``gc.collect()`` so the ``__del__`` warning calls become no-ops
    (no exception is raised → the unraisable hook is never triggered).
    """
    with warnings.catch_warnings():
        warnings.filterwarnings(
            "ignore", message=r"unclosed event loop", category=ResourceWarning
        )
        warnings.filterwarnings(
            "ignore", message=r"unclosed.*socket\.socket", category=ResourceWarning
        )
        gc.collect()


def pytest_configure(config):
    """Mark the security regression suite's tests (ROADMAP 28.7)."""
    from tests.security_regression import suite as security_regression

    security_regression.register(config)


def pytest_collection_finish(session):
    """Freeze everything import and collection made before the first test.

    Every test runs a FULL ``gc.collect()`` before and after it (see
    ``_gc_collect_quiet``).  With the whole suite imported (~670,000 objects)
    each one took 0.13 s here and more on CI's runners: about 0.5 s of pure
    garbage collection per test, so the CI test jobs crept up to their
    60-minute limit and Python 3.13 hit it at 85% (3.16.1.38, 2026-12-24).
    Modules and collected test items are never garbage; ``gc.freeze()`` moves
    them out of the collector's sight, so each collection scans only what the
    current test made -- the same cleanup, in microseconds.
    """
    _ = session
    _warm_up_hypothesis()
    gc.collect()
    gc.freeze()


def _warm_up_hypothesis():
    """Run one trivial Hypothesis example before the freeze.

    Hypothesis makes its own random generator on its first example and checks
    it with ``gc.get_referrers``, which cannot see frozen objects; done
    after the freeze, that check warns (an error here) in a fuzz test."""
    try:
        from hypothesis import (
            given,
            settings,
        )  # pylint: disable=import-outside-toplevel
        from hypothesis import (
            strategies as st,
        )  # pylint: disable=import-outside-toplevel
    except ImportError:
        return

    @settings(database=None, max_examples=1)
    @given(st.none())
    def _one_example(_value):
        return None

    _one_example()  # pylint: disable=no-value-for-parameter  # @given supplies it


@pytest.hookimpl(tryfirst=True)
def pytest_sessionfinish(session, exitstatus):
    """Unfreeze before the end-of-session hooks: Hypothesis's
    ``register_random`` looks for referrers with the collector and warns
    (an error here) when the frozen objects are hidden from it."""
    _ = session, exitstatus
    gc.unfreeze()


# Pytest hooks for better test isolation
def pytest_runtest_setup(item):
    """Setup for each test run."""
    _ = item
    # Close any orphaned agent.log handler BEFORE gc surfaces it as an
    # unclosed-file ResourceWarning, then drop lingering DB connections.
    _close_orphaned_log_handlers()
    _gc_collect_quiet()


def pytest_runtest_teardown(item, nextitem):
    """Teardown after each test run."""
    _ = item
    _ = nextitem
    # Same guard on the teardown side (see pytest_runtest_setup).
    _close_orphaned_log_handlers()
    _gc_collect_quiet()


@pytest.fixture(autouse=True)
def _fresh_send_on_change_gate():
    """The send-on-change gate is process-wide; one test's reports must not
    make another's look unchanged."""
    from src.sysmanage_agent.communication import send_on_change

    # Memory only in tests: the persisted store (server 22.2) is exercised by
    # its own tests against a real database.
    store = send_on_change.gate._store  # pylint: disable=protected-access
    send_on_change.gate._store = None  # pylint: disable=protected-access
    send_on_change.gate.reset()
    yield
    send_on_change.gate.reset()
    send_on_change.gate._store = store  # pylint: disable=protected-access


@pytest.fixture(autouse=True)
def _no_initial_report_hold():
    """A held first-report moment (server 22.2) is process-wide; one test's
    must not make another's collection wait."""
    from src.sysmanage_agent.core import schedule_jitter

    schedule_jitter._initial_reports_at = 0.0  # pylint: disable=protected-access
    yield
    schedule_jitter._initial_reports_at = 0.0  # pylint: disable=protected-access


@pytest.fixture(autouse=True)
def _no_real_registration_nonce(request):
    """The registration nonce (server Phase 22) lives in the agent's database;
    tests never touch a real one.  Its own tests use a temp database."""
    if request.node.get_closest_marker("real_registration_nonce"):
        yield
        return
    with patch("src.database.registration_nonce.get_or_create", return_value="n" * 43):
        yield


@pytest.fixture(autouse=True)
def _fresh_pro_status_cache():
    """The Ubuntu Pro / Livepatch status cache is module-level (it spans every
    OSInfoCollector): one test's mocked `pro status` must not answer the next."""
    # pylint: disable=import-outside-toplevel
    from src.sysmanage_agent.collection import pro_status_cache

    pro_status_cache.invalidate()
    yield
    pro_status_cache.invalidate()


@pytest.fixture(autouse=True)
def _no_host_snapd(monkeypatch):
    """A package cleanup never reads the test machine's own snaps (27.8): a
    developer's workstation has snapd, CI runners may not.  The snap tests
    turn it back on."""
    from src.sysmanage_agent.operations import (  # pylint: disable=import-outside-toplevel
        package_cleanup_snaps,
    )

    monkeypatch.setattr(package_cleanup_snaps, "has_snapd", lambda: False)


@pytest.fixture(autouse=True)
def _fresh_bsd_verify_cache():
    """package_manager_health keeps pkg_check / pkg_admin answers for a day:
    never across tests."""
    # pylint: disable-next=import-outside-toplevel
    from src.sysmanage_agent.collection import package_manager_health

    package_manager_health._verified.clear()  # pylint: disable=protected-access
    yield
    package_manager_health._verified.clear()  # pylint: disable=protected-access


@pytest.fixture
def no_watchers(
    ops, monkeypatch
):  # pylint: disable=redefined-outer-name,unused-argument
    """For a backup test that calls ``_finish`` itself: the run's own job
    watchers never wake during it.

    The shared ``ops`` fixture polls every 0 s, so a watcher spawned by
    ``backup_run`` -- or by a clone's first step starting its second --
    would see the result file the test writes and finish the job too, and
    the run would be reported twice.  It lost that race only on slow CI
    VMs (NetBSD 10.1, Python 3.13 runner; 2026-12-24).  A one-hour poll
    cannot fire inside a test.  It asks for ``ops`` so that it runs after
    it: ``ops`` sets the 0 s poll this undoes."""
    from src.sysmanage_agent.operations import (  # pylint: disable=import-outside-toplevel
        backup_operations,
    )

    monkeypatch.setattr(backup_operations, "POLL_SECONDS", 3600)
