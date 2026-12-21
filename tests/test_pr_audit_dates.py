import pytest
from typer.testing import CliRunner

from notari.cli import app


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ([], "Specify --until or use --include-today."),
        (["--until", "2026-12-20", "--include-today"], "Use either --include-today or --until"),
        (["--include-today", "--since", "20261220"], "Use YYYY-MM-DD"),
    ],
)
def test_pr_pack_rejects_invalid_end_options(tmp_path, options, message):
    output = tmp_path / "pack.zip"
    result = CliRunner().invoke(
        app,
        [
            "audit",
            "pr-pack",
            "--repo",
            "example/app",
            "--since",
            "2026-12-19",
            "--output",
            str(output),
            *options,
        ],
        env={"GH_TOKEN": "fixture-token"},
    )
    assert result.exit_code == 2, result.output
    assert message in result.output
    assert not output.exists()
