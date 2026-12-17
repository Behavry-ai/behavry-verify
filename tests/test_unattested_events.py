"""BEH-202 (Strix #66): an event with no signature is unattested, not a pass.

Before the fix, deleting every event's ``signature`` turned the per-event check
into a skip, and the package still came back VERIFIED. The producer now states
``signed_event_count`` inside the signed manifest; fewer signatures than that
is a failure. A package that predates the claim is held to what it can show:
its shortfall is a warning naming the unattested events, never a silent pass.
"""
from __future__ import annotations

import base64

from behavry_verify.canonical import canonical_package_manifest_bytes
from behavry_verify.package import verify_package
from behavry_verify.report import CheckStatus, TrustSource
from tests.conftest import PackageBuilder


def check(report, check_id: str):
    return next(c for c in report.checks if c.id == check_id)


def verify(components, builder: PackageBuilder):
    return verify_package(
        components, anchor=builder.anchor(), trust_source=TrustSource.SUPPLIED_ANCHOR
    )


def resign(components, builder: PackageBuilder) -> None:
    manifest = components["manifest.json"]
    manifest["signature"] = base64.b64encode(
        builder.private_key.sign(canonical_package_manifest_bytes(manifest))
    ).decode("ascii")


def test_package_with_the_claim_verifies():
    b = PackageBuilder(event_count=4, package_version="1.2", signed_event_count=True)
    components = b.components()
    assert components["manifest.json"]["signed_event_count"] == 4
    report = verify(components, b)
    assert report.verified, report.to_text()
    assert check(report, "event_signatures").status is CheckStatus.PASS
    assert "4 of 4" in check(report, "event_signatures").detail


def test_stripping_every_signature_fails_when_the_manifest_claims_them():
    b = PackageBuilder(event_count=4, package_version="1.1", signed_event_count=True)
    components = b.components()
    for event in components["timeline.json"]:
        event.pop("signature", None)
    report = verify(components, b)
    assert not report.verified
    sigs = check(report, "event_signatures")
    assert sigs.status is CheckStatus.FAIL
    assert "removed after signing" in sigs.detail


def test_stripping_one_signature_fails_when_the_manifest_claims_them():
    b = PackageBuilder(event_count=4, package_version="1.1", signed_event_count=True)
    components = b.components()
    components["timeline.json"][2]["signature"] = None
    report = verify(components, b)
    assert not report.verified
    assert "only 3 of 4" in check(report, "event_signatures").detail


def test_finding_poc_rewritten_decisions_with_signatures_stripped_fail():
    """Strip signatures, rewrite decisions, keep each event_hash (the finding's step 3)."""
    b = PackageBuilder(event_count=2, package_version="1.2", signed_event_count=True)
    components = b.components()
    for event in components["timeline.json"]:
        event.pop("signature", None)
        event["policy_result"] = "allow"
        event["tool_name"] = "docs.read"
    report = verify(components, b)
    assert not report.verified, report.to_text()
    assert check(report, "event_signatures").status is CheckStatus.FAIL
    assert check(report, "event_content").status is CheckStatus.FAIL


def test_legacy_package_with_no_signatures_warns_and_names_them_unattested():
    b = PackageBuilder(event_count=3, package_version="1.1")
    components = b.components()
    for event in components["timeline.json"]:
        event.pop("signature", None)
    report = verify(components, b)
    sigs = check(report, "event_signatures")
    assert sigs.status is CheckStatus.WARN
    assert "UNATTESTED" in sigs.detail
    assert "none of the 3" in sigs.detail


def test_legacy_package_with_a_partial_shortfall_warns_with_the_count():
    b = PackageBuilder(event_count=4, package_version="1.1")
    components = b.components()
    components["timeline.json"][1].pop("signature")
    report = verify(components, b)
    sigs = check(report, "event_signatures")
    assert sigs.status is CheckStatus.WARN
    assert "3 of 4" in sigs.detail and "1 carry no signature" in sigs.detail


def test_failure_names_the_event_by_its_timeline_position():
    """The index used to count only signed events, so it named the wrong row."""
    b = PackageBuilder(event_count=4, package_version="1.1")
    components = b.components()
    components["timeline.json"][0].pop("signature")
    components["timeline.json"][2]["signature"] = components["timeline.json"][1]["signature"]
    report = verify(components, b)
    assert "event #2" in check(report, "event_signatures").detail


def test_a_non_integer_claim_fails():
    b = PackageBuilder(event_count=2, package_version="1.1", signed_event_count=True)
    components = b.components()
    components["manifest.json"]["signed_event_count"] = "2"
    resign(components, b)
    report = verify(components, b)
    assert not report.verified
    assert "not an integer" in check(report, "event_signatures").detail
