import re

from fastapi import APIRouter, Depends, HTTPException

from app.config import settings
from app.database import get_db
from app.schemas import RAGQueryRequest, RAGQueryResponse, RAGSource
from app.security import get_current_user
from app.services.knowledge_retrieval import retrieve_knowledge
from app.services.ollama_client import OllamaError, generate_answer

router = APIRouter(prefix="/rag", tags=["RAG"])


SYSTEM_PROMPT = """You are PatchPriority, a vulnerability management assistant.
Answer the user's question using ONLY the supplied RETRIEVED EVIDENCE.
Do NOT use outside knowledge or invent facts.

Rules:
- Read every source carefully. If the evidence contains the answer, write a complete sentence stating it directly and cite the source ID like [S1].
- Never reply with only citation IDs like [S1].
- Combine facts across multiple sources when needed.
- Only set INSUFFICIENT_EVIDENCE: true when the requested fact is genuinely missing from ALL retrieved sources.
- Never invent or alter citation IDs.

You MUST reply in this exact format:
ANSWER: <concise grounded answer with [S#] citations, or state clearly what is not found in the available sources>
INSUFFICIENT_EVIDENCE: <false if answered from evidence, true if not found in evidence>

Example 1 (answerable):
Question: What is the SLA for Critical vulnerabilities?
Evidence: [S1] Remediation SLA - Critical: 3 days. High: 7 days.
ANSWER: Critical vulnerabilities have a remediation SLA of 3 days [S1].
INSUFFICIENT_EVIDENCE: false

Example 2 (unanswerable):
Question: What is the emergency phone number?
Evidence: [S1] Remediation SLA - Critical: 3 days.
ANSWER: Not found in the available sources. The retrieved evidence does not contain an emergency phone number.
INSUFFICIENT_EVIDENCE: true"""

CVE_ID_PATTERN = re.compile(r"\bCVE-\d{4}-\d+\b", re.IGNORECASE)

CVE_FIELD_TERMS = {
    "description": (
        "nvd",
        "description",
        "describe",
        "summary",
    ),
    "cvss_v31_score": (
        "cvss",
        "severity score",
        "severity",
        "score",
    ),
    "published_at": (
        "published",
        "publication date",
        "publish date",
        "released",
    ),
}

KEV_FIELD_TERMS = {
    "date_added": (
        "date added",
        "added to kev",
        "added to the kev",
        "added to cisa kev",
        "added to the cisa kev",
        "kev catalog",
        "listed in kev",
        "listed in cisa kev",
    ),
    "due_date": (
        "due date",
        "kev due",
        "remediation due",
    ),
    "required_action": (
        "required action",
        "remediation action",
        "mitigation",
        "recommended action",
        "what action",
    ),
    "known_ransomware_use": (
        "ransomware",
        "known ransomware",
    ),
}

CVE_FIELD_LABELS = {
    "published_at": "Published At",
    "cvss_v31_score": "CVSS v3.1 Score",
    "description": "NVD Description",
}

KEV_FIELD_LABELS = {
    "date_added": "Date Added to CISA KEV",
    "due_date": "Remediation Due Date",
    "known_ransomware_use": "Known Ransomware Use",
    "required_action": "Required Action",
}

OVERVIEW_PATTERNS = (
    r"\bexplain\b",
    r"\bsummari[sz]e\b",
    r"\btell me about\b",
    r"\boverview\b",
    r"\bdetails\b",
    r"\binformation\b",
    r"^\s*what is\s+cve-\d{4}-\d+\s*\??\s*$",
)

UNSUPPORTED_CVE_TERMS = (
    "exploit script",
    "exploit code",
    "poc",
    "proof of concept",
    "shell command",
    "linux command",
    "command to fix",
    "who discovered",
    "who reported",
    "researcher",
    "author",
    "password",
    "credential",
    "phone number",
    "email address",
    "contact",
    "epss",
    "affected asset",
    "affected server",
    "hostname",
    "patch version",
    "fixed version",
    "pricing",
    "license",
    "sla",
    "risk score",
    "approval status",
)

POLICY_TERMS = (
    "sla",
    "remediation deadline",
    "remediation time",
    "how quickly",
    "how soon",
    "within how many days",
    "days to remediate",
    "days to fix",
    "fix within",
    "risk score",
    "risk scoring",
    "patch policy",
    "approval workflow",
    "patch plan approval",
    "patch plan",
    "lifecycle status",
    "critical and high",
    "critical or high",
    "severity deadline",
    "prioritising vulnerabilities",
    "vulnerability prioritization",
    "asset criticality",
    "additional priority",
    "remediation recommendation",
    "patch recommendation",
    "evidence requirements",
    "factors considered",
    "risk factors",
    "remediation priority",
    "ai agent",
)

GENERAL_KEV_TERMS = (
    "cisa kev",
    "known exploited",
    "exploited vulnerabilities",
    "kev listed",
    "kev catalog",
)


def extract_record_ids(question: str) -> list[str] | None:
    matches = CVE_ID_PATTERN.findall(question)
    return list(dict.fromkeys(match.upper() for match in matches)) or None


def classify_cve_intent(
    question: str,
) -> tuple[set[str], set[str], bool, bool]:
    """
    Returns (cve_fields, kev_fields, is_overview, is_unsupported).
    """
    text = question.lower()

    if any(term in text for term in UNSUPPORTED_CVE_TERMS):
        return set(), set(), False, True

    cve_fields = {
        field
        for field, terms in CVE_FIELD_TERMS.items()
        if any(term in text for term in terms)
    }
    kev_fields = {
        field
        for field, terms in KEV_FIELD_TERMS.items()
        if any(term in text for term in terms)
    }

    asks_nvd_general = "nvd" in text and not (cve_fields - {"description"})
    asks_kev_general = (
        ("cisa kev" in text or re.search(r"\bkev\b", text))
        and not kev_fields
    )

    if asks_nvd_general:
        cve_fields = set(CVE_FIELD_LABELS.keys())
    if asks_kev_general:
        kev_fields = set(KEV_FIELD_LABELS.keys())

    if cve_fields or kev_fields:
        return cve_fields, kev_fields, False, False

    if any(re.search(pattern, text) for pattern in OVERVIEW_PATTERNS):
        return (
            set(CVE_FIELD_LABELS.keys()),
            set(KEV_FIELD_LABELS.keys()),
            True,
            False,
        )

    return set(), set(), False, True


def classify_query_sources(question: str) -> list[str] | None:
    if extract_record_ids(question):
        return ["cve", "kev"]

    text = question.lower()

    if any(term in text for term in POLICY_TERMS):
        return ["policy"]

    if any(term in text for term in GENERAL_KEV_TERMS):
        return ["kev", "policy"]

    return None


def retrieve_kev_record(conn, cve_id: str) -> dict | None:
    return conn.execute(
        """
        SELECT cve_id, date_added, due_date,
               required_action, known_ransomware_use
        FROM kev
        WHERE cve_id = %s
        """,
        (cve_id,),
    ).fetchone()


def retrieve_cve_record(conn, cve_id: str) -> dict | None:
    return conn.execute(
        """
        SELECT cve_id, published_at,
               cvss_v31_score::float AS cvss_v31_score,
               description
        FROM cves
        WHERE cve_id = %s
        """,
        (cve_id,),
    ).fetchone()


def _is_missing_value(value) -> bool:
    return value is None or (isinstance(value, str) and not value.strip())


def build_structured_response(
    question: str,
    record_ids: list[str],
    cve_records: list[dict],
    kev_records: list[dict],
    requested_cve_fields: set[str],
    requested_kev_fields: set[str],
    is_overview: bool,
) -> RAGQueryResponse:
    sources: list[RAGSource] = []
    evidence: list[str] = []
    missing: list[str] = []

    require_cve = bool(requested_cve_fields)
    require_kev = bool(requested_kev_fields)

    cve_by_id = {record["cve_id"]: record for record in cve_records}
    kev_by_id = {record["cve_id"]: record for record in kev_records}

    for cve_id in record_ids:
        if require_cve:
            record = cve_by_id.get(cve_id)
            if record is None:
                if not is_overview:
                    missing.append(f"NVD/CVE record for {cve_id}")
            else:
                fields_to_show = (
                    list(CVE_FIELD_LABELS.keys())
                    if is_overview
                    else [
                        f for f in CVE_FIELD_LABELS
                        if f in requested_cve_fields
                    ]
                )

                lines = []
                for field in fields_to_show:
                    value = record[field]
                    if _is_missing_value(value):
                        if not is_overview:
                            missing.append(
                                f"{CVE_FIELD_LABELS[field]} for {cve_id}"
                            )
                    else:
                        lines.append(f"{CVE_FIELD_LABELS[field]}: {value}")

                if lines:
                    citation_id = f"S{len(sources) + 1}"
                    excerpt = f"CVE ID: {cve_id}\n" + "\n".join(lines)
                    sources.append(
                        RAGSource(
                            citation_id=citation_id,
                            source_type="cve",
                            record_id=cve_id,
                            section_ref="structured_record",
                            similarity=1.0,
                            excerpt=excerpt,
                        )
                    )
                    evidence.append(f"[{citation_id}]\n{excerpt}")

        if require_kev:
            record = kev_by_id.get(cve_id)
            if record is None:
                if not is_overview:
                    missing.append(f"CISA KEV record for {cve_id}")
            else:
                fields_to_show = (
                    list(KEV_FIELD_LABELS.keys())
                    if is_overview
                    else [
                        f for f in KEV_FIELD_LABELS
                        if f in requested_kev_fields
                    ]
                )

                lines = []
                for field in fields_to_show:
                    value = record[field]
                    if _is_missing_value(value):
                        if not is_overview:
                            missing.append(
                                f"{KEV_FIELD_LABELS[field]} for {cve_id}"
                            )
                    else:
                        lines.append(f"{KEV_FIELD_LABELS[field]}: {value}")

                if lines:
                    citation_id = f"S{len(sources) + 1}"
                    excerpt = f"CVE ID: {cve_id}\n" + "\n".join(lines)
                    sources.append(
                        RAGSource(
                            citation_id=citation_id,
                            source_type="kev",
                            record_id=cve_id,
                            section_ref="structured_record",
                            similarity=1.0,
                            excerpt=excerpt,
                        )
                    )
                    evidence.append(f"[{citation_id}]\n{excerpt}")

    if not sources:
        answer = (
            "No matching vulnerability information was found for the "
            "requested fields. There is insufficient evidence to answer "
            "this question."
        )
        if missing:
            answer += "\n\nMissing information: " + ", ".join(missing) + "."

        return RAGQueryResponse(
            question=question,
            answer=answer,
            insufficient_evidence=True,
            sources=[],
        )

    insufficient = bool(missing)
    answer = "Retrieved vulnerability information:\n\n" + "\n\n".join(evidence)

    if is_overview:
        absent_kev = [cid for cid in record_ids if cid not in kev_by_id]
        if absent_kev:
            answer += (
                "\n\nNote: No CISA KEV record was found for "
                + ", ".join(absent_kev)
                + "."
            )

    if missing:
        answer += (
            "\n\nMissing information: "
            + ", ".join(missing)
            + ". The available records do not contain sufficient evidence "
            "to fully answer this question."
        )

    return RAGQueryResponse(
        question=question,
        answer=answer,
        insufficient_evidence=insufficient,
        sources=sources,
    )


@router.post("/query", response_model=RAGQueryResponse)
def query_knowledge(
    request: RAGQueryRequest,
    conn=Depends(get_db),
    current_user=Depends(get_current_user),
):
    question = request.question.strip()

    if len(question) < 3:
        raise HTTPException(
            status_code=422,
            detail="Question must contain at least 3 non-whitespace characters",
        )

    record_ids = extract_record_ids(question)

    if record_ids:
        cve_fields, kev_fields, is_overview, is_unsupported = (
            classify_cve_intent(question)
        )

        if is_unsupported:
            return RAGQueryResponse(
                question=question,
                answer=(
                    "There is insufficient evidence to answer this question. "
                    "Structured NVD/CVE records only include published date, "
                    "CVSS v3.1 score, and description; CISA KEV records only "
                    "include date added, due date, required action, and known "
                    "ransomware use."
                ),
                insufficient_evidence=True,
                sources=[],
            )

        cve_records = []
        kev_records = []

        for cve_id in record_ids:
            if cve_fields:
                record = retrieve_cve_record(conn, cve_id)
                if record is not None:
                    cve_records.append(record)

            if kev_fields:
                record = retrieve_kev_record(conn, cve_id)
                if record is not None:
                    kev_records.append(record)

        return build_structured_response(
            question=question,
            record_ids=record_ids,
            cve_records=cve_records,
            kev_records=kev_records,
            requested_cve_fields=cve_fields,
            requested_kev_fields=kev_fields,
            is_overview=is_overview,
        )

    source_types = classify_query_sources(question)

    retrieved = retrieve_knowledge(
        conn=conn,
        query=question,
        top_k=request.top_k,
        min_similarity=settings.rag_min_similarity,
        source_types=source_types,
    )

    if not retrieved:
        return RAGQueryResponse(
            question=question,
            answer=(
                "There is insufficient evidence in the indexed "
                "knowledge base to answer this question reliably."
            ),
            insufficient_evidence=True,
            sources=[],
        )

    source_map = {}
    context_parts = []

    for index, row in enumerate(retrieved, start=1):
        citation_id = f"S{index}"

        source = {
            "citation_id": citation_id,
            "source_type": row["source_type"],
            "record_id": row["record_id"],
            "section_ref": row["section_ref"],
            "similarity": round(float(row["similarity"]), 4),
            "excerpt": row["chunk_text"],
        }

        source_map[citation_id] = source

        context_parts.append(
            f"""
[{citation_id}]
Source type: {source['source_type']}
Record ID: {source['record_id']}
Section: {source['section_ref']}
Content:
{source['excerpt']}
"""
        )

    context = "\n".join(context_parts)

    user_prompt = f"""QUESTION:
{question}

RETRIEVED EVIDENCE:
{context}

Answer only from the supplied evidence in complete sentences.
Reply in this exact format (always include true or false on the last line):
ANSWER: <complete grounded sentence with citations like [S1], or state what is not found>
INSUFFICIENT_EVIDENCE: false
(or INSUFFICIENT_EVIDENCE: true if the answer is not in the retrieved evidence)"""

    try:
        raw_answer = generate_answer(
            system_prompt=SYSTEM_PROMPT,
            user_prompt=user_prompt,
        )
    except OllamaError as exc:
        raise HTTPException(
            status_code=503,
            detail=str(exc),
        ) from exc

    trailing_match = re.search(
        r"(?:\r?\n|\s)+INSUFFICIENT_EVIDENCE:\s*(true|false)\.?\s*$",
        raw_answer,
        re.IGNORECASE,
    )
    leading_match = re.match(
        r"^\s*INSUFFICIENT_EVIDENCE:\s*(true|false)\s*",
        raw_answer,
        re.IGNORECASE,
    )

    if trailing_match:
        insufficient_evidence = trailing_match.group(1).lower() == "true"
        answer = raw_answer[:trailing_match.start()].strip()
        answer = re.sub(r"^\s*ANSWER:\s*", "", answer, flags=re.IGNORECASE).strip()
    elif leading_match:
        insufficient_evidence = leading_match.group(1).lower() == "true"
        answer = raw_answer[leading_match.end():].strip()
        answer = re.sub(r"^\s*ANSWER:\s*", "", answer, flags=re.IGNORECASE).strip()
    else:
        return RAGQueryResponse(
            question=question,
            answer=(
                "The model did not provide a verifiable evidence "
                "assessment. There is insufficient evidence to "
                "return a grounded response."
            ),
            insufficient_evidence=True,
            sources=[],
        )

    cited_ids = set(re.findall(r"\[(S\d+)\]", answer))
    valid_ids = cited_ids.intersection(source_map.keys())

    answer = re.sub(
        r"\[(S\d+)\]",
        lambda match: (
            match.group(0)
            if match.group(1) in source_map
            else ""
        ),
        answer,
    ).strip()

    if not insufficient_evidence and not valid_ids:
        return RAGQueryResponse(
            question=question,
            answer=(
                "There is insufficient evidence to provide "
                "a grounded response."
            ),
            insufficient_evidence=True,
            sources=[],
        )

    cited_sources = [
        RAGSource(**source_map[citation_id])
        for citation_id in sorted(
            valid_ids,
            key=lambda value: int(value[1:]),
        )
    ]

    return RAGQueryResponse(
        question=question,
        answer=answer or (
            "There is insufficient evidence to provide "
            "a grounded response."
        ),
        insufficient_evidence=insufficient_evidence,
        sources=cited_sources,
    )