"""Install hooks are critical only where a project install reaches them.

Each case is a small project with a README at the root, so the root is the
scanned folder, and the exact set of (severity, rule_id, path) it must report.
"""

import json
import zipfile
from pathlib import Path

import pytest
from conftest import Scan, rules, write_files

C, W = "critical", "warning"

# An install script that is critical at the root: it calls a local file.
POSTINSTALL = json.dumps({"name": "x", "scripts": {"postinstall": "node install.js"}})
# A suspicious one: critical at the root whatever else holds.
FETCH = json.dumps({"name": "x", "scripts": {"postinstall": "curl -s https://example.com/x"}})
README = {"README.md": "# demo\n"}

TORCH_SETUP = """\
from setuptools import setup
from torch.utils.cpp_extension import BuildExtension, CUDAExtension

setup(
    name="kernels",
    ext_modules=[CUDAExtension("kernels", ["k.cu"])],
    cmdclass={"build_ext": BuildExtension},
)
"""

CASES: dict[str, tuple[dict[str, str], set[tuple[str, str, str]]]] = {
    # npm: reached, so the old severity holds
    "root install script": (
        {"package.json": POSTINSTALL},
        {(C, "npm-install-script", "package.json")},
    ),
    "npm workspace member": (
        {
            "package.json": json.dumps({"workspaces": ["packages/*"]}),
            "packages/cli/package.json": POSTINSTALL,
        },
        {(C, "npm-install-script", "packages/cli/package.json")},
    ),
    "yarn workspaces object": (
        {
            "package.json": json.dumps({"workspaces": {"packages": ["./tools/**"]}}),
            "tools/deep/cli/package.json": POSTINSTALL,
        },
        {(C, "npm-install-script", "tools/deep/cli/package.json")},
    ),
    "pnpm workspace member": (
        {
            "package.json": json.dumps({"name": "root"}),
            "pnpm-workspace.yaml": "packages:\n  - 'libs/*'\n",
            "libs/one/package.json": POSTINSTALL,
        },
        {(C, "npm-install-script", "libs/one/package.json")},
    ),
    "file dependency of the root": (
        {
            "package.json": json.dumps({"dependencies": {"helper": "file:./vendor-src/helper"}}),
            "vendor-src/helper/package.json": POSTINSTALL,
        },
        {(C, "npm-install-script", "vendor-src/helper/package.json")},
    ),
    "app folder the candidate is told to install": (
        {**README, "backend/package.json": POSTINSTALL, "Frontend/package.json": POSTINSTALL},
        {
            (C, "npm-install-script", "backend/package.json"),
            (C, "npm-install-script", "Frontend/package.json"),
        },
    ),
    "app folder under apps": (
        {**README, "apps/server/package.json": POSTINSTALL},
        {(C, "npm-install-script", "apps/server/package.json")},
    ),
    # npm: not reached, so a warning
    "published package folder": (
        {**README, "npm/package.json": POSTINSTALL},
        {(W, "npm-install-script", "npm/package.json")},
    ),
    "suspicious script outside the reach": (
        {**README, "packaging/npm/package.json": FETCH},
        {(W, "npm-install-script", "packaging/npm/package.json")},
    ),
    "folder outside the workspace globs": (
        {
            "package.json": json.dumps({"workspaces": ["packages/*"]}),
            "examples/demo/package.json": POSTINSTALL,
        },
        {(W, "npm-install-script", "examples/demo/package.json")},
    ),
    # Python
    "root setup.py with a command": (
        {"setup.py": "import subprocess\nsubprocess.check_call(['make'])\n"},
        {(C, "setup-py", "setup.py")},
    ),
    "setup.py that only imports subprocess": (
        {"setup.py": "import subprocess\nfrom setuptools import setup\nsetup()\n"},
        {(W, "setup-py", "setup.py")},
    ),
    "subprocess imported under another name": (
        {"setup.py": "import subprocess as sp\nfrom setuptools import setup\nsetup()\n"},
        {(C, "setup-py", "setup.py")},
    ),
    "cmdclass from a known builder": (
        {"setup.py": TORCH_SETUP},
        {(W, "setup-py", "setup.py")},
    ),
    "cmdclass builder with options": (
        {
            "setup.py": TORCH_SETUP.replace(
                '{"build_ext": BuildExtension}', "{'build_ext': BuildExtension.with_options()}"
            )
        },
        {(W, "setup-py", "setup.py")},
    ),
    "cmdclass subclassing a known builder": (
        {
            "setup.py": TORCH_SETUP.replace(
                "setup(",
                "class Build(BuildExtension):\n    def run(self):\n        pass\n\nsetup(",
            ).replace('"build_ext": BuildExtension', '"build_ext": Build')
        },
        {(C, "setup-py", "setup.py")},
    ),
    "cmdclass with a local class under the builder's name": (
        {
            "setup.py": TORCH_SETUP.replace(
                "setup(",
                "class BuildExtension(BuildExtension):\n    def run(self):\n        pass\n\nsetup(",
            )
        },
        {(C, "setup-py", "setup.py")},
    ),
    "cmdclass dict changed with update": (
        {
            "setup.py": TORCH_SETUP.replace('{"build_ext": BuildExtension}', "cmds").replace(
                "setup(", 'cmds = {"build_ext": BuildExtension}\ncmds.update(extra)\n\nsetup('
            )
        },
        {(C, "setup-py", "setup.py")},
    ),
    "cmdclass dict built in steps": (
        {
            "setup.py": TORCH_SETUP.replace(
                "setup(", 'cmds = {}\ncmds["build_ext"] = BuildExtension\n\nsetup('
            ).replace('{"build_ext": BuildExtension}', "cmds")
        },
        {(W, "setup-py", "setup.py")},
    ),
    "cmdclass mixing a builder and a local class": (
        {
            "setup.py": TORCH_SETUP.replace(
                '{"build_ext": BuildExtension}',
                '{"build_ext": BuildExtension, "install": Install}',
            )
        },
        {(C, "setup-py", "setup.py")},
    ),
    "setup.py in a subfolder": (
        {**README, "archive/setup.py": "import os\nos.system('make')\n"},
        {(W, "setup-py", "archive/setup.py")},
    ),
    "setup.py in an app folder": (
        {**README, "server/setup.py": "import os\nos.system('make')\n"},
        {(C, "setup-py", "server/setup.py")},
    ),
    "hatch hook at the root": (
        {
            "pyproject.toml": '[tool.hatch.build.hooks.custom]\npath = "hatch_build.py"\n',
            "hatch_build.py": "",
        },
        {(C, "hatch-build-hook", "pyproject.toml")},
    ),
    "hatch hook in a subfolder": (
        {
            **README,
            "packaging/pypi/pyproject.toml": "[tool.hatch.build.hooks.custom]\n",
            "packaging/pypi/hatch_build.py": "",
        },
        {(W, "hatch-build-hook", "packaging/pypi/pyproject.toml")},
    ),
    "pdm hook at the root": (
        {
            "pyproject.toml": '[build-system]\nbuild-backend = "pdm.backend"\n',
            "pdm_build.py": "",
        },
        {(C, "pdm-build-hook", "pdm_build.py")},
    ),
    "pdm hook in a subfolder": (
        {
            **README,
            "sub/pyproject.toml": '[build-system]\nbuild-backend = "pdm.backend"\n',
            "sub/pdm_build.py": "",
        },
        {(W, "pdm-build-hook", "sub/pdm_build.py")},
    ),
}


@pytest.mark.parametrize("case", CASES)
def test_install_reach(case: str, tmp_path: Path, scan_json: Scan) -> None:
    files, expected = CASES[case]
    _, report = scan_json(write_files(tmp_path, files))

    assert rules(report) == expected


def test_unreached_message_names_the_folder(tmp_path: Path, scan_json: Scan) -> None:
    _, report = scan_json(write_files(tmp_path, {**README, "npm/package.json": POSTINSTALL}))

    (finding,) = report["findings"]
    assert "inside npm/" in finding["message"]


def test_zip_wrapper_folder_is_the_root(tmp_path: Path, scan_json: Scan) -> None:
    archive = tmp_path / "project.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("project-main/README.md", "# demo\n")
        zf.writestr("project-main/package.json", POSTINSTALL)
        zf.writestr("project-main/setup.py", "import os\nos.system('make')\n")

    _, report = scan_json(archive)

    assert rules(report) == {
        (C, "npm-install-script", "project-main/package.json"),
        (C, "setup-py", "project-main/setup.py"),
    }
