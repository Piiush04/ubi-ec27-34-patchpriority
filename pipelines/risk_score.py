import math

CRITICALITY_POINTS = {
    "CRITICAL": 15.0,
    "HIGH": 10.0,
    "MEDIUM": 5.0,
    "LOW": 2.0,
}


def calculate_risk_score(
    cvss_score: float | None,
    is_kev: bool,
    internet_facing: bool,
    criticality: str,
) -> dict:
    if isinstance(cvss_score, bool):
        raise TypeError("CVSS score must be numeric, not boolean")

    normalized_cvss = 0.0 if cvss_score is None else float(cvss_score)
    if math.isnan(normalized_cvss) or math.isinf(normalized_cvss):
        raise ValueError("CVSS score must be a finite number")
    if not 0.0 <= normalized_cvss <= 10.0:
        raise ValueError("CVSS score must be between 0 and 10")

    if not isinstance(criticality, str):
        raise TypeError("Criticality must be a string")

    normalized_criticality = criticality.strip().upper()
    if normalized_criticality not in CRITICALITY_POINTS:
        raise ValueError(f"Invalid criticality: {criticality}")

    cvss_pts = round((normalized_cvss / 10.0) * 50.0, 2)
    kev_pts = 25.0 if bool(is_kev) else 0.0
    criticality_pts = round(CRITICALITY_POINTS[normalized_criticality], 2)
    exposure_pts = 10.0 if bool(internet_facing) else 0.0

    raw_score = cvss_pts + kev_pts + criticality_pts + exposure_pts
    risk_score = round(max(0.0, min(100.0, raw_score)), 2)

    if risk_score >= 80.0:
        priority_tier = "CRITICAL"
        sla_days = 3
    elif risk_score >= 60.0:
        priority_tier = "HIGH"
        sla_days = 7
    elif risk_score >= 35.0:
        priority_tier = "MEDIUM"
        sla_days = 30
    else:
        priority_tier = "LOW"
        sla_days = 90

    return {
        "risk_score": risk_score,
        "priority_tier": priority_tier,
        "sla_days": sla_days,
        "components": {
            "cvss_points": cvss_pts,
            "kev_points": kev_pts,
            "criticality_points": criticality_pts,
            "exposure_points": exposure_pts,
        },
    }

