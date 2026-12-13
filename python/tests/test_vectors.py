"""Every conformance vector in vectors/vectors.json, against the stub provider."""

import pytest
from conftest import VECTORS

from pre_send_guard import Guard, Policy
from pre_send_guard.testing import StubProvider

IDS = [v["id"] for v in VECTORS["vectors"]]


def test_there_are_at_least_twelve_vectors():
    assert len(IDS) >= 12
    assert len(set(IDS)) == len(IDS)


@pytest.mark.parametrize("vector", VECTORS["vectors"], ids=IDS)
def test_vector(vector):
    policy = Policy(**{**VECTORS["default_policy"], **vector.get("policy", {})})
    stub = StubProvider(vector["provider"])
    d = Guard([stub], policy).check(vector["request"])
    exp = vector["expect"]
    assert d.decision == exp["decision"], d.reasons
    if "targets" in exp:
        assert [[r, a.lower()] for r, a in d.targets] == [[r, a.lower()] for r, a in exp["targets"]]
        # every target was asked about, and nothing else
        assert sorted({c[1] for c in stub.calls}) == sorted({a.lower() for _, a in exp["targets"]})
    for needle in exp.get("reason_contains", []):
        assert needle in d.reason, d.reason
    if exp.get("retry_after") is True:
        assert d.retry_after_s is not None and d.retry_after_s > 0
    if exp.get("retry_after") is False:
        assert d.retry_after_s is None
    # never a silent pass: an allow always names what the provider said
    if d.decision == "allow":
        assert d.checks and all(c.outcome == "allow" for c in d.checks)
    # the audit record keeps the raw answers
    audit = d.audit()
    assert audit["decision"] == d.decision
    assert len(audit["checks"]) == len(d.checks)
