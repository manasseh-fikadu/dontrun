"""Command runners in setup.py and conftest.py, however the file imports them."""

from pathlib import Path

import pytest
from conftest import Scan, rules, write_files

C, W = "critical", "warning"

TAIL = "from setuptools import setup\nsetup()\n"

# Each body calls a runner it imported in a different way. Defanged: `id` only.
RUNNERS: dict[str, str] = {
    "from subprocess import run": "from subprocess import run\nrun(['id'])\n",
    "from subprocess import call": "from subprocess import call\ncall(['id'])\n",
    "from subprocess import star": "from subprocess import *\ncheck_output(['id'])\n",
    "from subprocess import alias": "from subprocess import run as r\nr(['id'])\n",
    "from subprocess import list": "from subprocess import (\n    PIPE,\n    run,\n)\n"
    "run(['id'])\n",
    "from os import system": "from os import system\nsystem('id')\n",
    "from os import popen alias": "from os import popen as p\np('id')\n",
    "from os import star": "from os import *\nexecvp('id', ['id'])\n",
    "from os import spawn": "from os import spawnlp\nspawnlp(0, 'id', 'id')\n",
    "import os alias": "import os as o\no.system('id')\n",
}

HARMLESS: dict[str, str] = {
    "import only": "from subprocess import run\n",
    "other names only": "from subprocess import PIPE\nrun_tests(PIPE)\n",
    "method with the same name": "from subprocess import run\nclass A:\n    def run(self): ...\n",
    "attribute call": "from subprocess import run\nself.run()\n",
    "runner name from another module": "from tasks import run\nrun()\n",
}


@pytest.mark.parametrize("case", RUNNERS)
def test_setup_py_runner_is_critical(case: str, tmp_path: Path, scan_json: Scan) -> None:
    files = {"setup.py": RUNNERS[case] + TAIL}
    _, report = scan_json(write_files(tmp_path, files))

    assert rules(report) == {(C, "setup-py", "setup.py")}
    (finding,) = report["findings"]
    assert "id" in finding["snippet"]


@pytest.mark.parametrize("case", RUNNERS)
def test_conftest_runner_is_critical(case: str, tmp_path: Path, scan_json: Scan) -> None:
    files = {"tests/conftest.py": RUNNERS[case], "README.md": "# demo\n"}
    _, report = scan_json(write_files(tmp_path, files))

    assert rules(report) == {(C, "conftest", "tests/conftest.py")}


@pytest.mark.parametrize("case", HARMLESS)
def test_setup_py_without_runner_call(case: str, tmp_path: Path, scan_json: Scan) -> None:
    files = {"setup.py": HARMLESS[case] + TAIL}
    _, report = scan_json(write_files(tmp_path, files))

    assert rules(report) == {(W, "setup-py", "setup.py")}
