from __future__ import annotations

import json
from importlib.resources import files
from pathlib import Path

from jsonschema import Draft7Validator
from typer.testing import CliRunner

from attack_generator.cli import app

BASE = Path(__file__).resolve().parent.parent
# The schema ships INSIDE the package (declared as package-data), so resolve it
# through the installed package rather than a repo-root path. This mirrors
# cli._schema_validator and keeps the test correct whether attack_generator is run
# from a source checkout or pip-installed into site-packages.
SCHEMA_PATH = Path(str(files("attack_generator").joinpath("schemas", "attackmap.schema.json")))
# Examples are repo-only fixtures (not shipped in the package), so they stay
# relative to the checkout root.
EXAMPLE_PATH = BASE / "examples" / "basic_injection_spray.json"


def test_examples_validate() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = Draft7Validator(schema)
    example = json.loads(EXAMPLE_PATH.read_text(encoding="utf-8"))
    validator.validate(example)


def test_invalid_map_rejected(tmp_path: Path) -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = Draft7Validator(schema)
    invalid_map = {
        "version": 1,
        "name": "Broken",
        "target": {"base_url": "https://example.com"},
        "safety": {"allowlist": []},
        "attacks": [],
    }
    errors = list(validator.iter_errors(invalid_map))
    assert errors


def test_validate_cli_formats_errors(tmp_path: Path) -> None:
    runner = CliRunner()
    invalid_map = {
        "version": 1,
        "name": "Broken",
        "target": {"base_url": "https://example.com"},
        "safety": {"allowlist": ["*.example.com"]},
        "attacks": [
            {
                "id": "A1",
                "name": "Bad",
                "traffic_type": "api",
                "category": "misc",
                "method": "TRACE",
                "path": "/bad",
            }
        ],
    }
    path = tmp_path / "invalid.json"
    path.write_text(json.dumps(invalid_map), encoding="utf-8")
    result = runner.invoke(app, ["validate", str(path)])
    assert result.exit_code != 0
    assert "/attacks/0/method: expected one of [GET,POST,PUT,PATCH,DELETE,HEAD,OPTIONS]" in result.stdout
