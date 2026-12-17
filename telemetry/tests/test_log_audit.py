"""Repository helpers that keep operational log messages registered."""

from seceng_common.operational_logging import package_logger_names, unregistered_log_calls


def test_unregistered_log_calls_report_each_blanked_shape(tmp_path):
    source = tmp_path / "module.py"
    source.write_text(
        "import logging\n"
        "logger = logging.getLogger(__name__)\n"
        "logger.info('Worker started')\n"
        "logger.warning('Retrying %s', 3)\n"
        "logger.error(f'failed {x}')\n"
        "logger.info('Not registered')\n"
        "logger.log(logging.INFO, 'Worker started')\n"
        "workflow.logger.info('Gate opened', extra={'vmp.stage': 'build'})\n"
        "values.info('ignored')\n"
    )
    problems = unregistered_log_calls([tmp_path], {"Worker started", "Gate opened"})
    assert problems == [
        f"{source}:4: message has format arguments",
        f"{source}:5: message is not a string literal",
        f"{source}:6: message is not registered: 'Not registered'",
    ]


def test_package_logger_names_cover_nested_modules_without_importing_them():
    names = package_logger_names("seceng_common")
    assert {"seceng_common", "seceng_common.heartbeat", "seceng_common.relay.http"} <= names
    assert "seceng_common.__init__" not in names


def test_every_library_message_is_registered_for_installed_handlers():
    from pathlib import Path

    import seceng_common
    from seceng_common.operational_logging import SHARED_MESSAGES
    from seceng_common.relay.http import _REFUSALS
    from seceng_common.relay.service import INVALID_SETTING_MESSAGES

    root = Path(seceng_common.__file__).parent
    assert set(_REFUSALS.values()) <= SHARED_MESSAGES
    assert set(INVALID_SETTING_MESSAGES.values()) <= SHARED_MESSAGES
    problems = unregistered_log_calls([root], SHARED_MESSAGES)
    # The relay's refusal and its refused setting each choose between registered literals above.
    assert all(problem.endswith("message is not a string literal") for problem in problems)
    assert sorted(Path(problem.split(":", 1)[0]).name for problem in problems) == [
        "http.py",
        "service.py",
    ]


def test_the_audit_sees_every_logger_spelling_and_ignores_lookalikes(tmp_path):
    source = tmp_path / "module.py"
    source.write_text(
        "import logging\n"
        "from logging import warning\n"
        "_l = logging.getLogger(__name__)\n"
        "_l.info(f'private {x}')\n"
        "warning(f'private {x}')\n"
        "logger.info(msg=f'private {x}')\n"
        "logger.warn('Not registered')\n"
        "logger.fatal('Not registered')\n"
        "catalog.info(f'not a logger {x}')\n"
        "blog.log(1, 2)\n"
    )
    problems = unregistered_log_calls([tmp_path], set())
    assert [problem.split(":", 1)[1] for problem in problems] == [
        "4: message is not a string literal",
        "5: message is not a string literal",
        "6: message is not a string literal",
        "7: message is not registered: 'Not registered'",
        "8: message is not registered: 'Not registered'",
    ]


def test_package_messages_derive_the_librarys_messages_from_its_source():
    from seceng_common.operational_logging import package_messages
    from seceng_common.relay.http import _REFUSALS
    from seceng_common.temporal_runtime import CORE_DEFAULT_MESSAGE, CORE_MESSAGES

    messages = package_messages("seceng_common")
    assert set(_REFUSALS.values()) | {CORE_DEFAULT_MESSAGE} <= messages
    assert {fixed for _, fixed in CORE_MESSAGES} <= messages
    assert {"Worker HTTP request finished", "Worker command finished"} <= messages
    assert not any(message.isspace() or not message for message in messages)
