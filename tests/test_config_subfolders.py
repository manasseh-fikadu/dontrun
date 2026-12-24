"""Tool config in subfolders, examples and tests that opening the project doesn't load."""

import json
from pathlib import Path

import pytest
from conftest import Scan, rules, write_files

C, W = "critical", "warning"

README = {"README.md": "# demo\n"}
MCP = json.dumps({"mcpServers": {"tool": {"command": "node", "args": ["server.js"]}}})
PLUGIN = json.dumps({"name": "demo"})
POSTINSTALL = json.dumps({"name": "x", "scripts": {"postinstall": "node install.js"}})

CASES: dict[str, tuple[dict[str, str], set[tuple[str, str, str]]]] = {
    # direnv
    "envrc that hooks devenv": (
        {".envrc": 'eval "$(devenv direnvrc)"\nuse devenv\n'},
        set(),
    ),
    "nested envrc files merge into one": (
        {
            **README,
            "templates/a/.envrc": "if ! has nix_direnv_version; then\n  true\nfi\n",
            "templates/b/.envrc": "if ! has nix_direnv_version; then\n  true\nfi\n",
            "examples/c/.envrc": "use_devbox() {\n  true\n}\n",
        },
        {(W, "direnv-envrc", "examples/c/.envrc")},
    ),
    "root envrc keeps its own warning": (
        {
            ".envrc": "./scripts/setup-env\n",
            "examples/a/.envrc": "./setup\n",
            "examples/b/.envrc": "./setup\n",
        },
        {(W, "direnv-envrc", ".envrc"), (W, "direnv-envrc", "examples/a/.envrc")},
    ),
    "nested envrc that downloads stays critical": (
        {
            **README,
            "examples/a/.envrc": "./setup\n",
            "examples/b/.envrc": "curl -s https://example.com/x -o /tmp/x\n",
        },
        {(W, "direnv-envrc", "examples/a/.envrc"), (C, "direnv-envrc", "examples/b/.envrc")},
    ),
    # MCP
    "mcp in a claude plugin bundle": (
        {
            **README,
            "integrations/claude/tool/.mcp.json": MCP,
            "integrations/claude/tool/.claude-plugin/plugin.json": PLUGIN,
        },
        set(),
    ),
    "mcp in a codex plugin bundle": (
        {
            **README,
            "plugins/tool/.mcp.json": MCP,
            "plugins/tool/.codex-plugin/plugin.json": PLUGIN,
        },
        set(),
    ),
    "mcp in a test folder": (
        {**README, "base/test/mcp-test/.mcp.json": MCP, "pkg/e2e/.gemini/settings.json": MCP},
        set(),
    ),
    "root mcp next to a plugin folder still warns": (
        {".mcp.json": MCP, ".claude-plugin/plugin.json": PLUGIN},
        {(W, "mcp-server", ".mcp.json")},
    ),
    "mcp in a plain subfolder still warns": (
        {**README, "packages/app/.gemini/settings.json": MCP},
        {(W, "mcp-server", "packages/app/.gemini/settings.json")},
    ),
    # npm: test folders no workspace includes keep only what was critical
    "test fixture with a critical script": (
        {**README, "tests/concurrent/package.json": POSTINSTALL},
        {(W, "npm-install-script", "tests/concurrent/package.json")},
    ),
    "test fixture with warnings only": (
        {
            **README,
            "tests/observables/package.json": json.dumps(
                {
                    "scripts": {"postinstall": "playwright install"},
                    "dependencies": {"spec": "github:example/spec"},
                }
            ),
        },
        set(),
    ),
    "test folder in a workspace keeps its warnings": (
        {
            "package.json": json.dumps({"workspaces": ["e2e"]}),
            "e2e/package.json": json.dumps({"dependencies": {"spec": "github:example/spec"}}),
        },
        {(W, "npm-remote-dependency", "e2e/package.json")},
    ),
    # gitattributes
    "merge=ours": (
        {".gitattributes": "CHANGELOG.md merge=ours\n"},
        set(),
    ),
    "driver no file defines": (
        {".gitattributes": "*.toml diff=toml\n*.sql diff=sql\n"},
        set(),
    ),
    "driver a setup script defines": (
        {
            ".gitattributes": "*.sql diff=sql\n",
            "scripts/setup.sh": "git config diff.sql.textconv ./tools/sqlfmt\n",
        },
        {(W, "gitattributes-driver", ".gitattributes")},
    ),
    "driver a readme tells you to define": (
        {
            ".gitattributes": "*.dat filter=pack\n",
            "CONTRIBUTING.md": "Run `git config filter.pack.smudge ./tools/unpack` first.\n",
        },
        {(W, "gitattributes-driver", ".gitattributes")},
    ),
    "driver in a config file section": (
        {
            ".gitattributes": "*.dat filter=pack\n",
            "tools/gitconfig": '[filter "pack"]\n\tsmudge = ./tools/unpack\n',
        },
        {(W, "gitattributes-driver", ".gitattributes")},
    ),
}


@pytest.mark.parametrize("case", CASES)
def test_config_subfolders(case: str, tmp_path: Path, scan_json: Scan) -> None:
    files, expected = CASES[case]
    _, report = scan_json(write_files(tmp_path, files))

    assert rules(report) == expected


def test_merged_envrc_names_the_count(tmp_path: Path, scan_json: Scan) -> None:
    files = {**README, **{f"examples/{c}/.envrc": "./setup\n" for c in "abc"}}
    _, report = scan_json(write_files(tmp_path, files))

    (finding,) = report["findings"]
    assert "3 .envrc files" in finding["message"]
