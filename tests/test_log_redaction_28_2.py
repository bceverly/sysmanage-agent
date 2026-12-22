# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""ROADMAP 28.2: no secret a command carries reaches the agent's log, its
remote syslog sink or a diagnostics bundle.

The scan tests run representative secret-carrying commands through the real
message processor, receive loop, logging setup and diagnostics collector at
DEBUG, then grep everything that was written for the secret values (the
agent-side half of ROADMAP 28.5's "scan the logs of a full run for secrets").
"""

# pylint: disable=protected-access,redefined-outer-name

import json
import logging
import time
from unittest.mock import AsyncMock, MagicMock, Mock, patch

import pytest

from main import SysManageAgent
from src.sysmanage_agent.core.agent_utils import MessageProcessor
from src.sysmanage_agent.diagnostics import diagnostic_redaction
from src.sysmanage_agent.diagnostics.diagnostic_collector import DiagnosticCollector
from src.sysmanage_agent.operations.generic_deployment import (
    MAX_DEPLOY_FILES,
    GenericDeployment,
)
from src.sysmanage_agent.utils import log_redaction, native_logging

PASSWORD = "Hunter2-Pa55word"
PRO_TOKEN = "C1ProTokenAbcdef123456"
PEM_BODY = "mQINBFakeArmoredKeyMaterialZZZ"
ARMORED = (
    # Assembled from parts so secret scanners do not take the fake for a key.
    "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----\n\n"
    f"{PEM_BODY}\n=abcd\n-----END PGP " + "PRIVATE KEY BLOCK-----\n"
)
SCRIPT_SECRET = "s3cr3t-in-script"
FILE_SECRET = "db-password-in-file"
HOST_TOKEN = "host-token-value-xyz"
APPROVE_TOKEN = "auto-approve-token-uuid"
SECRETS = (PASSWORD, PRO_TOKEN, PEM_BODY, SCRIPT_SECRET, FILE_SECRET, HOST_TOKEN)

COMMANDS = [
    ("create_host_user", {"username": "bob", "password": PASSWORD}),
    ("ubuntu_pro_attach", {"token": PRO_TOKEN}),
    ("install_gpg_key", {"armored_key": ARMORED, "fingerprint": "ABCD"}),
    (
        "execute_script",
        {
            "script_content": f"export PW={SCRIPT_SECRET}\necho hi",
            "shell_type": "bash",
            "script_name": "x",
        },
    ),
    (
        "deploy_files",
        {"files": [{"path": "/etc/app.conf", "content": f"pw={FILE_SECRET}\n"}]},
    ),
    (
        "generic_command",
        {
            "command_type": "create_host_user",
            "parameters": {"username": "bob", "password": PASSWORD},
        },
    ),
]


class _Collect(logging.Handler):
    """Every formatted record, as the file handler would write it."""

    def __init__(self):
        super().__init__(logging.DEBUG)
        self.lines = []

    def emit(self, record):
        self.lines.append(self.format(record))


def _assert_clean(text):
    for secret in SECRETS:
        assert secret not in text, f"secret {secret!r} written: {text!r}"


@pytest.fixture
def collector_logger():
    logger = logging.getLogger("test.redaction.28_2")
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    handler = _Collect()
    logger.addHandler(handler)
    yield logger, handler
    logger.removeHandler(handler)


class TestLogScan:
    """Representative commands, scanned for their secrets afterwards."""

    @pytest.mark.asyncio
    async def test_message_processor_logs_no_secret(self, collector_logger):
        logger, handler = collector_logger
        agent = Mock()
        agent.send_message = AsyncMock()
        processor = MessageProcessor(agent, logger)
        handlers = {
            name: AsyncMock(return_value={"success": True}) for name, _ in COMMANDS
        }
        with patch.object(processor, "_get_command_handlers", return_value=handlers):
            for name, params in COMMANDS:
                await processor.handle_command(
                    {
                        "message_id": "m1",
                        "data": {"command_type": name, "parameters": params},
                    }
                )
        text = "\n".join(handler.lines)
        assert "Received command: create_host_user" in text
        assert "password" in text  # the NAME is logged, the value is not
        _assert_clean(text)

    @pytest.mark.asyncio
    async def test_receive_loop_debug_logs_no_frame(self, collector_logger):
        # pylint: disable=import-outside-toplevel
        from src.sysmanage_agent.communication.message_handler import MessageHandler

        logger, handler = collector_logger
        agent = Mock()
        agent.running = True
        agent.connected = True
        agent.websocket = AsyncMock()
        frame = json.dumps(
            {
                "message_type": "command",
                "data": {"command_type": COMMANDS[0][0], "parameters": COMMANDS[0][1]},
            }
        )
        agent.websocket.recv = AsyncMock(side_effect=["{bad json " + frame, frame])
        with patch(
            "src.sysmanage_agent.communication.message_handler.MessageQueueManager"
        ):
            msg_handler = MessageHandler(agent)
        msg_handler.logger = logger
        msg_handler.queue_manager = Mock()

        async def dispatch(_data):
            agent.running = False
            return True

        msg_handler._dispatch_received_message = dispatch
        await msg_handler.message_receiver()
        _assert_clean("\n".join(handler.lines))

    def test_create_message_debug_logs_no_host_token(self, collector_logger):
        logger, handler = collector_logger
        inst = object.__new__(SysManageAgent)
        inst.logger = logger
        inst.registration_manager = Mock()
        inst.registration_manager.get_stored_host_id_sync.return_value = "hid"
        inst.registration_manager.get_stored_host_token_sync.return_value = HOST_TOKEN
        message = inst.create_message("heartbeat", {})
        assert message["data"]["host_token"] == HOST_TOKEN
        _assert_clean("\n".join(handler.lines))


@pytest.fixture
def logging_agent(tmp_path):
    inst = object.__new__(SysManageAgent)
    inst.logger = MagicMock()
    inst._logging_overrides = {"log_level": "DEBUG"}
    cfg = MagicMock()
    cfg.get_log_level.return_value = "INFO"
    cfg.get_log_file.return_value = str(tmp_path / "agent.log")
    cfg.get_log_native.return_value = False
    inst.config = cfg
    root = logging.getLogger()
    saved, saved_level = root.handlers[:], root.level
    yield inst, tmp_path / "agent.log"
    for item in root.handlers[:]:
        item.close()
        root.removeHandler(item)
    for item in saved:
        root.addHandler(item)
    root.setLevel(saved_level)


class TestLoggingSetup:
    """Every handler setup_logging builds redacts, and bad levels fall back."""

    def test_file_handler_redacts_secret_pairs(self, logging_agent):
        agent, log_file = logging_agent
        agent.setup_logging()
        log = logging.getLogger("test.redaction.file")
        # codeql[py/clear-text-logging-sensitive-data] a fake password logged on purpose: the test proves the handler redacts it
        log.debug("old style: %s", {"password": PASSWORD, "token": PRO_TOKEN})
        log.info("key block %s", ARMORED)
        for item in logging.getLogger().handlers:
            item.flush()
        text = log_file.read_text(encoding="utf-8")
        assert "old style" in text
        _assert_clean(text)

    def test_bad_server_level_keeps_logging(self, logging_agent):
        agent, _ = logging_agent
        agent._logging_overrides = {"log_level": ["not", "a", "level"]}
        agent.setup_logging()
        assert logging.getLogger().handlers
        assert logging.getLogger().level == logging.INFO
        agent._logging_overrides = {"log_level": "LOUD"}
        agent.setup_logging()
        assert logging.getLogger().level == logging.INFO

    def test_level_name_rules(self):
        assert native_logging.log_level_name("debug", "INFO") == "DEBUG"
        assert native_logging.log_level_name(None, "WARNING|DEBUG") == "WARNING"
        assert native_logging.log_level_name(7, None) == "INFO"

    def test_identifier_percent_is_literal(self):
        formatter = native_logging._syslog_format("agent%(x)s")
        record = logging.LogRecord("n", logging.INFO, "f", 1, "hello", None, None)
        assert formatter.format(record).startswith("agent%(x)s[")


class TestRedactionRules:
    """The shared rules themselves."""

    def test_describe_parameters_names_only(self):
        text = log_redaction.describe_parameters(
            {"username": "bob", "password": PASSWORD, "files": [1, 2], "a": {"b": 1}}
        )
        assert text == "a{1}, files[2], password, username=bob"

    def test_describe_parameters_escapes_newlines(self):
        text = log_redaction.describe_parameters({"package_name": "x\nINFO: forged"})
        assert "\n" not in text

    def test_redact_text_shapes(self):
        cases = [
            f"{{'password': '{PASSWORD}'}}",
            f'{{"token": "{PRO_TOKEN}"}}',
            f"Received command: x with parameters: {{'a': '{SCRIPT_SECRET}'}}",
            f"content={FILE_SECRET}",
            f"Authorization: Bearer {HOST_TOKEN}",
            ARMORED,
            f'escaped {{\\"password\\": \\"{PASSWORD}\\"}}',
        ]
        for case in cases:
            _assert_clean(log_redaction.redact_text(case))

    def test_pem_bearer_and_dump_markers_still_redact(self):
        """The rewritten PEM, Bearer and dump-marker patterns cut the same
        secrets as before (Sonar regex cleanup)."""
        redact = log_redaction.redact_text
        pem = (
            "-----BEGIN RSA PRIVATE KEY-----\nSECRETBODY\n-----END RSA PRIVATE KEY-----"
        )
        assert redact(f"a {pem} b") == "a [REDACTED PEM BLOCK] b"
        # Two blocks: each ends at its own END line, the text between is kept.
        assert redact(f"{pem} mid {pem}").split() == [
            "[REDACTED",
            "PEM",
            "BLOCK]",
            "mid",
            "[REDACTED",
            "PEM",
            "BLOCK]",
        ]
        # No END line: the rest of the text goes.
        assert redact("x -----BEGIN KEY-----\nSECRET\nMORE") == "x [REDACTED PEM BLOCK]"
        for word in ("Bearer", "bearer", "BASIC"):
            cleaned = redact(f"{word} AbC.x_~+/=-9 tail")
            assert cleaned == f"{word} {log_redaction.REDACTED} tail"
        assert "SECRET" not in redact("WITH PARAMS: SECRET\nkept")
        assert redact("WITH PARAMS: SECRET\nkept").endswith("\nkept")
        assert "SECRET" not in redact("Received: x with data: SECRET")
        assert "SECRET" not in redact("with data: SECRET Received: y")
        # "Received:" stays case-sensitive, as before.
        assert redact("bytes received: 12") == "bytes received: 12"

    def test_filter_keeps_every_record(self):
        flt = log_redaction.RedactingFilter()
        record = logging.LogRecord(
            "n", logging.INFO, "f", 1, "password=%s", (PASSWORD,), None
        )
        assert flt.filter(record) is True
        assert PASSWORD not in record.getMessage()
        broken = logging.LogRecord("n", logging.INFO, "f", 1, "%d", ("x",), None)
        assert flt.filter(broken) is True
        assert broken.args == ("x",)

    def test_redact_text_leaves_plain_lines(self):
        line = "Got authentication token for WebSocket connection"
        assert log_redaction.redact_text(line) == line

    def test_redact_structure(self):
        cleaned = log_redaction.redact(
            {"auto_approve": {"token": APPROVE_TOKEN}, "host": "h", "x": [PASSWORD]}
        )
        assert cleaned["auto_approve"]["token"] == log_redaction.REDACTED
        assert cleaned["host"] == "h"


def _diag_agent(tmp_path):
    agent = Mock()
    agent.logger = logging.getLogger("test.redaction.diag")
    agent.config.config_file = str(tmp_path / "agent.yaml")
    agent.config.get_log_file.return_value = str(tmp_path / "agent.log")
    agent.create_message = Mock(side_effect=lambda kind, data: {"data": data})
    agent.send_message = AsyncMock()
    agent.running, agent.connected = True, True
    agent.system_ops.execute_shell_command = AsyncMock(
        return_value={"success": True, "result": {"stdout": f"token={PRO_TOKEN}"}}
    )
    return agent


class TestDiagnostics:
    """A diagnostics bundle never carries a secret."""

    @pytest.mark.asyncio
    async def test_agent_log_and_config_are_redacted(self, tmp_path):
        (tmp_path / "agent.log").write_text(
            "INFO: Received command: create_host_user with parameters: "
            f"{{'username': 'bob', 'password': '{PASSWORD}'}}\n"
            f"ERROR: failed {{'token': '{PRO_TOKEN}'}}\n",
            encoding="utf-8",
        )
        (tmp_path / "agent.yaml").write_text(
            f"server:\n  hostname: s\nauto_approve:\n  token: {APPROVE_TOKEN}\n"
            f"security:\n  enrollment_token: {HOST_TOKEN}\n",
            encoding="utf-8",
        )
        agent = _diag_agent(tmp_path)
        agent.registration.get_system_info.return_value = {"hostname": "h"}
        collector = DiagnosticCollector(agent)
        await collector.collect_diagnostics(
            {
                "collection_id": "c1",
                "collection_types": [
                    "agent_logs",
                    "error_logs",
                    "configuration_files",
                    "system_logs",
                ],
            }
        )
        bundle = agent.create_message.call_args[0][1]
        text = json.dumps(bundle, default=str)
        assert "hostname: s" in bundle["configuration_files"]["agent_config"]
        assert "Received command: create_host_user" in text
        assert APPROVE_TOKEN not in text
        _assert_clean(text)

    @pytest.mark.asyncio
    async def test_sent_bundle_is_redacted(self, tmp_path):
        agent = _diag_agent(tmp_path)
        collector = DiagnosticCollector(agent)
        await collector._send_diagnostic_result(
            {"system_logs": {"journal": f"sshd: password={PASSWORD}"}}
        )
        _assert_clean(json.dumps(agent.create_message.call_args[0][1]))

    def test_collection_types_deduplicated_and_known(self):
        logger = Mock()
        wanted = diagnostic_redaction.requested_types(
            ["agent_logs"] * 1000 + ["bogus", "system_logs"], logger
        )
        assert wanted == ["agent_logs", "system_logs"]
        assert diagnostic_redaction.requested_types("agent_logs", logger) == []


class TestDeployFilesBounds:
    """deploy_files is bounded before anything is written."""

    @pytest.mark.asyncio
    async def test_too_many_files_refused(self):
        deploy = GenericDeployment(Mock())
        files = [{"path": "/tmp/f", "content": ""}] * (MAX_DEPLOY_FILES + 1)
        with patch.object(deploy, "_deploy_single_file", new=AsyncMock()) as single:
            result = await deploy.deploy_files({"files": files})
        assert result["success"] is False
        single.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_oversized_content_refused(self):
        deploy = GenericDeployment(Mock())
        files = [{"path": "/tmp/f", "content": "x" * (64 * 1024 * 1024 + 1)}]
        with patch.object(deploy, "_deploy_single_file", new=AsyncMock()) as single:
            result = await deploy.deploy_files({"files": files})
        assert result["success"] is False
        single.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_non_mapping_entries_refused(self):
        deploy = GenericDeployment(Mock())
        result = await deploy.deploy_files({"files": ["/etc/passwd"]})
        assert result["success"] is False


@pytest.mark.parametrize(
    "text",
    [
        "a" * 200_000,  # one long word, e.g. a blob in command output
        "password" * 25_000,  # the secret word over and over
        "a=a=a=" * 30_000,  # many short pairs
        "a:" * 100_000,
    ],
)
def test_redaction_stays_linear_on_hostile_text(text):
    # A single pattern with an open run before the secret word was quadratic:
    # 20 KB took 15 s.  Each of these is 200 KB; well under a second now.
    started = time.monotonic()
    log_redaction.redact_text(text)
    assert time.monotonic() - started < 2.0


def test_a_long_key_name_still_has_its_value_redacted():
    text = "x" * 100_000 + "password=s3cret-value"
    assert "s3cret-value" not in log_redaction.redact_text(text)
