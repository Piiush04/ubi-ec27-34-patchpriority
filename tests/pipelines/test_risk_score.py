import pytest

from pipelines.risk_score import calculate_risk_score


def test_kev_ranks_above_non_kev_at_equal_cvss():
    kev_result = calculate_risk_score(
        cvss_score=7.5,
        is_kev=True,
        internet_facing=False,
        criticality="MEDIUM",
    )
    non_kev_result = calculate_risk_score(
        cvss_score=7.5,
        is_kev=False,
        internet_facing=False,
        criticality="MEDIUM",
    )

    assert kev_result["risk_score"] > non_kev_result["risk_score"]


def test_critical_score_and_sla_mapping():
    result = calculate_risk_score(
        cvss_score=9.8,
        is_kev=True,
        internet_facing=True,
        criticality="CRITICAL",
    )

    assert result["risk_score"] == 99.0
    assert result["priority_tier"] == "CRITICAL"
    assert result["sla_days"] == 3


def test_invalid_inputs_raise_expected_errors():
    with pytest.raises(ValueError):
        calculate_risk_score(
            cvss_score=11.0,
            is_kev=False,
            internet_facing=False,
            criticality="LOW",
        )

    with pytest.raises(TypeError):
        calculate_risk_score(
            cvss_score=True,
            is_kev=False,
            internet_facing=False,
            criticality="LOW",
        )

    with pytest.raises(ValueError):
        calculate_risk_score(
            cvss_score=5.0,
            is_kev=False,
            internet_facing=False,
            criticality="INVALID",
        )