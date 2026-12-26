"""Extract the NSIS 7z payload of the bundled Chat2API portable exe.

Usage: python extract.py [DEST_DIR]
Default DEST_DIR is %LOCALAPPDATA%/ARTEX/chat2api/bin, i.e. outside the ARTEX
source tree (Electron refuses to start from inside the restricted repo tree).
Uses Windows' built-in bsdtar (tar.exe, libarchive) which handles the BCJ2
filter on Chat2API.exe; py7zr does not support BCJ2.
"""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PORTABLE = os.path.join(HERE, "Chat2API-1.4.0-x64-portable.exe")
DEST = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
    os.environ.get("LOCALAPPDATA", tempfile.gettempdir()), "ARTEX", "chat2api", "bin"
)
SIG = b"7z\xbc\xaf\x27\x1c"


def main():
    data = open(PORTABLE, "rb").read()
    idx = data.find(SIG)
    if idx < 0:
        raise RuntimeError("NSIS 7z payload not found in portable exe")
    os.makedirs(DEST, exist_ok=True)
    fd, tmp = tempfile.mkstemp(suffix=".7z", prefix="chat2api-payload-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data[idx:])
        subprocess.run(["tar", "-xf", tmp, "-C", DEST], check=True)
    finally:
        os.unlink(tmp)
    exe = os.path.join(DEST, "Chat2API.exe")
    if not os.path.isfile(exe):
        raise RuntimeError("Chat2API.exe missing after extraction")
    print(exe)


if __name__ == "__main__":
    sys.exit(main())
