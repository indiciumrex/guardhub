"""The api's settings and docker-compose's api environment stay in step: a setting the code
reads but compose never passes is silently empty in production (the KVKK pins once were), and
a variable compose passes that no setting reads is dead configuration."""

from __future__ import annotations

import re
from pathlib import Path

from guardhub_api.config import Settings

COMPOSE = Path(__file__).resolve().parents[3] / "docker-compose.yml"
# settings whose prefix means "the production api must receive it"
WIRED_PREFIXES = (
    "KVKK_",
    "IYZICO_",
    "BILLING_",
    "ACTIVE_TOS_",
    "LEGAL_TERMS_",
    "LEGAL_PRIVACY_",
    "LEGAL_REFUNDS_",
)
# read straight from the environment by error tracking (observability.py), not by Settings
READ_FROM_ENVIRON = {
    "GUARDHUB_VERSION",
    "SENTRY_DSN",
    "SENTRY_DSN_API",
    "SENTRY_ENVIRONMENT",
    "SENTRY_RELAY_URL",
}


def _api_env() -> set[str]:
    text = COMPOSE.read_text(encoding="utf-8")
    block = text.split("x-api-env: &api-env\n", 1)[1]
    names: set[str] = set()
    for line in block.splitlines():
        if line and not line.startswith(" "):
            break
        m = re.match(r"  ([A-Z][A-Z0-9_]*):", line)
        if m:
            names.add(m.group(1))
    return names


def _settings() -> set[str]:
    return {name.upper() for name in Settings.model_fields}


def test_billing_and_legal_settings_reach_the_api() -> None:
    wanted = {n for n in _settings() if n.startswith(WIRED_PREFIXES)}
    assert wanted - _api_env() == set()


def test_compose_passes_no_variable_the_api_does_not_read() -> None:
    assert _api_env() - _settings() - READ_FROM_ENVIRON == set()
