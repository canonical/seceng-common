"""The base telemetry package does not require optional relay dependencies."""

import subprocess
import sys
from pathlib import Path


def test_transcript_io_imports_without_optional_packages() -> None:
    source = Path(__file__).resolve().parents[1] / "src"
    code = (
        "import sys; sys.path.insert(0, sys.argv[1]); "
        "from seceng_common.transcript.writer import TranscriptWriter; "
        "from seceng_common.transcript.reader import read_transcript"
    )
    subprocess.run([sys.executable, "-S", "-c", code, str(source)], check=True)
