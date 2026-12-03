# Entry point of harvester-reports.pyz (copied as __main__.py by scripts/build-pyz.sh).
# Kept compatible with old Python 3 syntax on purpose: it must be able to tell an operator on a
# too old interpreter (for example the Python 3.6 of SLES 15) what to do, instead of a traceback.
import os
import sys

if sys.version_info < (3, 9):
    sys.stderr.write(
        "harvester-reports needs Python 3.9 or newer; this is Python %s (%s).\n"
        "Run it with a newer interpreter, for example: python3.11 %s ...\n"
        "On SLES 15: zypper install python311 (Python 3 module), then use python3.11.\n"
        % (".".join(str(p) for p in sys.version_info[:3]), sys.executable,
           os.path.basename(sys.argv[0]) or "harvester-reports.pyz"))
    sys.exit(2)

from harvester_reports.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
