"""Launcher for the phone and watch scanner, used by the dashboard's "Start phone check" button.

Run as:  python -I -B "<Engine>\\run_mobile_scanner.py" guided --pause

-I (isolated mode) makes Python ignore PYTHONPATH, PYTHONHOME and every other PYTHON*
variable, the user site-packages folder and the current directory (and, from Python 3.11, the
script's own folder), so another module named mobile_scanner cannot be substituted. The
launcher then puts only its own folder, where the toolkit's mobile_scanner package lives, at
the front of the import path, and checks that the package really loaded from there. It
refuses to run without -I.
"""
import os
import sys

if not sys.flags.isolated:
    sys.stderr.write("Refusing to start: run this launcher with python -I (isolated mode).\n")
    sys.exit(4)

here = os.path.dirname(os.path.abspath(__file__))
cwd = os.path.normcase(os.getcwd())
sys.path[:] = [here] + [p for p in sys.path if p and os.path.normcase(os.path.abspath(p)) not in (cwd, os.path.normcase(here))]

from mobile_scanner import cli  # noqa: E402

if os.path.normcase(os.path.dirname(os.path.dirname(os.path.abspath(cli.__file__)))) != os.path.normcase(here):
    sys.stderr.write("Refusing to start: the scanner was not loaded from the toolkit folder.\n")
    sys.exit(4)
sys.exit(cli.main())
