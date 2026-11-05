
"""Cross-platform authentication log collection."""

from dataclasses import dataclass
from pathlib import Path
import platform
import shutil
import subprocess


class CollectorError(Exception):
    """Raised when logs cannot be collected."""


@dataclass
class CollectionResult:
    source: str
    lines: list[str]


LOG_FILES = [
    Path("/var/log/auth.log"),
    Path("/var/log/secure"),
]


def collect_linux_logs() -> CollectionResult:
    """Collect Linux SSH authentication logs."""

    for log_file in LOG_FILES:
        if log_file.is_file():
            try:
                content = log_file.read_text(
                    encoding="utf-8",
                    errors="replace"
                )
            except PermissionError as exc:
                raise CollectorError(
                    f"Permission denied: {log_file}"
                ) from exc

            return CollectionResult(
                source=str(log_file),
                lines=content.splitlines()
            )

    if not shutil.which("journalctl"):
        raise CollectorError("No Linux log source found.")

    commands = [
        [
            "journalctl",
            "-u", "ssh.service",
            "-u", "sshd.service",
            "--since", "24 hours ago",
            "--no-pager",
            "--output=short-iso",
        ]
    ]

    for command in commands:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=30,
            check=False
        )

        if result.returncode == 0 and result.stdout.strip():
            return CollectionResult(
                source="journalctl",
                lines=result.stdout.splitlines()
            )

    raise CollectorError(
        "No SSH logs found in Linux log sources."
    )


def collect_windows_logs() -> CollectionResult:
    """Collect Windows OpenSSH operational events."""

    if not shutil.which("wevtutil"):
        raise CollectorError("wevtutil was not found.")

    command = [
        "wevtutil",
        "qe",
        "OpenSSH/Operational",
        "/rd:true",
        "/c:200",
        "/f:text",
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=30,
        check=False
    )

    if result.returncode != 0:
        raise CollectorError(
            "Could not read Windows OpenSSH logs. "
            "Check whether the OpenSSH event channel exists. "
            f"Details: {result.stderr.strip()}"
        )

    if not result.stdout.strip():
        raise CollectorError(
            "No Windows OpenSSH events were found."
        )

    return CollectionResult(
        source="Windows OpenSSH/Operational",
        lines=result.stdout.splitlines()
    )


def collect_auth_logs() -> CollectionResult:
    """Automatically detect the operating system and collect logs."""

    system = platform.system()

    if system == "Windows":
        return collect_windows_logs()

    if system == "Linux":
        return collect_linux_logs()

    raise CollectorError(
        f"Unsupported operating system: {system}"
    )
