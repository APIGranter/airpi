import os
import re
import shlex
import subprocess

MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$")


def run_command(args, timeout=None, capture=True):
    """Run a command and return (returncode, stdout, stderr).

    Never raises for a missing binary or a timeout - callers can inspect the
    return code (127 = not found, 124 = timed out).

    With capture=False, stdout/stderr go to /dev/null instead of being buffered
    in memory, and ("", "") is returned for them. Use this for commands whose
    terminal output is large and unwanted - airodump-ng redraws the screen
    continuously and can emit hundreds of MB over a short scan.
    """
    if isinstance(args, str):
        args = shlex.split(args)
    sink = subprocess.PIPE if capture else subprocess.DEVNULL
    try:
        proc = subprocess.run(
            args,
            stdout=sink,
            stderr=sink,
            text=True,
            errors="replace",
            timeout=timeout,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except FileNotFoundError:
        return 127, "", "Command not found: %s" % (args[0] if args else "")
    except subprocess.TimeoutExpired:
        return 124, "", "Command timed out"
    except Exception as exc:  # defensive: keep background threads alive
        return 1, "", str(exc)


def is_mac(value):
    return bool(MAC_RE.match((value or "").strip()))


def shell_join(args):
    """Quote arguments for a shell command string handed to tmux."""
    return " ".join(shlex.quote(str(a)) for a in args)


def ensure_dir(path):
    os.makedirs(path, exist_ok=True)
    return path


def to_int(value, default=-999):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default
