# PatchPriority Internal Patch Policies

## Risk Prioritisation

PatchPriority prioritises vulnerabilities using a risk score
based on CVSS severity, CISA Known Exploited Vulnerabilities
status, asset criticality, and exposure.

The risk score components are:

- CVSS contribution: maximum 50 points.
- KEV contribution: 25 points.
- Asset criticality contribution:
  - Critical: 15 points.
  - High: 10 points.
  - Medium: 5 points.
  - Low: 2 points.
- Exposure contribution: maximum 10 points.

Known exploited vulnerabilities must receive additional
priority over otherwise comparable vulnerabilities.

## Remediation SLA

The remediation SLA is determined by risk severity:

- Critical: 3 days.
- High: 7 days.
- Medium: 30 days.
- Low: 90 days.

## Patch Plan Approval

Patch plans follow a human approval workflow.

The supported lifecycle is:

- DRAFT
- PENDING_APPROVAL
- APPROVED
- REJECTED

An agent may create a draft recommendation or patch plan.
It must not approve or reject a patch plan.

Approval and rejection decisions must be made by an
authorised human approver through the backend workflow.

## Evidence Requirements

Patch recommendations should use available vulnerability
metadata, affected asset information, risk scores, and
relevant remediation policy evidence.

When evidence is insufficient, the system must clearly
communicate that limitation rather than inventing a
remediation instruction.