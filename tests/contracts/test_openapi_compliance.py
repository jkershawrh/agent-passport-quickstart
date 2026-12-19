"""Contract test stub — implement against contracts/openapi/agent-passport-quickstart.yaml."""

from pathlib import Path

import yaml

CONTRACT = (
    Path(__file__).resolve().parents[2]
    / "contracts" / "openapi" / "agent-passport-quickstart.yaml"
)


def test_openapi_loads():
    with open(CONTRACT) as handle:
        contract = yaml.safe_load(handle)
    assert contract["openapi"].startswith("3.")


def test_contract_declares_the_reason_taxonomy():
    with open(CONTRACT) as handle:
        contract = yaml.safe_load(handle)
    verify = contract["paths"]["/api/v1/verify"]["post"]["responses"]
    assert "401" in verify
    for reason in ("expired", "revoked", "scope", "bad signature"):
        assert reason in verify["401"]["description"]
