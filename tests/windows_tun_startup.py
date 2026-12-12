"""Run Windows TUN startup regression checks without loading a driver."""
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path


def run(executable, cwd, config):
    return subprocess.run(
        [str(executable), "-f", str(config)],
        cwd=cwd,
        capture_output=True,
        timeout=10,
    )


def require_failure(result, diagnosis):
    assert result.returncode != 0, result
    assert diagnosis in result.stderr, result
    assert result.stdout == b"", result


def main(executable):
    if sys.platform != "win32":
        raise SystemExit("This check requires native Windows")
    with tempfile.TemporaryDirectory(prefix="avenroute-tun-test-") as directory:
        root = Path(directory)
        package = root / "portable"
        cwd = root / "unrelated directory"
        package.mkdir()
        cwd.mkdir()
        binary = package / "AvenRoute.exe"
        shutil.copy2(executable, binary)
        with socket.socket() as allocation:
            allocation.bind(("127.0.0.1", 0))
            port = allocation.getsockname()[1]
        config = root / "tun.yaml"
        config.write_text(f"""mixed-port: {port}
bind-address: 127.0.0.1
tun:
  enable: true
  device: AvenRoute Test
  auto-route: false
rules:
  - MATCH,REJECT
""", encoding="utf-8")
        require_failure(run(binary, cwd, config), b"wintun.dll not found next to AvenRoute.exe")
        # A similarly named file outside the portable directory must be ignored.
        (cwd / "wintun.dll").write_bytes(b"not a Wintun DLL")
        require_failure(run(binary, cwd, config), b"wintun.dll not found next to AvenRoute.exe")
        (package / "wintun.dll").write_bytes(b"not a Wintun DLL")
        require_failure(run(binary, cwd, config), b"failed to load wintun.dll")
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", port))
        print("PASS: missing DLL, unrelated working-directory DLL, invalid app-local DLL, no false readiness, port released")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
