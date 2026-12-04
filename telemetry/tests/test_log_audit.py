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
