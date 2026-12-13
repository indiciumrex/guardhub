"""modules/status.py's changelog parser, on the repository's real migrations."""

from __future__ import annotations

from guardhub_api.modules import status


def test_module_migrations_come_from_the_real_versions_dir_newest_first() -> None:
    migs = status._module_migrations(status._migrations_dir())
    by_rev = {m.revision: m for m in migs}
    assert by_rev["0047"].kind == "added" and by_rev["0047"].title.startswith(
        "Register the source_maps module"
    )
    assert by_rev["0046"].kind == "plan"
    assert [m.at for m in migs] == sorted((m.at for m in migs), reverse=True)
    # only migrations that write the modules table
    assert all("modules" in m.text for m in migs)


def test_named_matches_quoted_keys_only() -> None:
    text = "MODULE = ('source_maps', 'x')  # exposed_files is mentioned in prose only"
    assert status._named(text, ["source_maps", "exposed_files"]) == ["source_maps"]
