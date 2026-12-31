import json
import re
from pathlib import Path

from fastapi import HTTPException

from app.config import settings
from app.database import pool
from app.routers.rag import (
    classify_cve_intent,
    classify_query_sources,
    extract_record_ids,
    query_knowledge,
)
from app.schemas import RAGQueryRequest
from app.services.knowledge_retrieval import retrieve_knowledge

ROOT = Path(__file__).resolve().parents[2]
DATASET_PATH = ROOT / "tests" / "evaluation" / "rag_eval.json"
REPORT_PATH = ROOT / "tests" / "evaluation" / "rag_eval_report.json"


def normalize(value: str) -> str:
    return re.sub(r"\s+", " ", value.casefold()).strip()


def matches_expected_source(source: dict, expected: list[dict]) -> bool:
    for item in expected:
        if (
            source["source_type"] != item["source_type"]
            or source["record_id"] != item["record_id"]
        ):
            continue

        prefix = item.get("section_prefix")
        if prefix is None or source["section_ref"].startswith(prefix):
            return True

    return False


def evaluate_answer(answer: str, expected_facts: list[str]) -> dict:
    normalized_answer = normalize(answer)
    matched = [
        fact for fact in expected_facts
        if normalize(fact) in normalized_answer
    ]

    return {
        "matched_facts": matched,
        "missing_facts": [
            fact for fact in expected_facts
            if fact not in matched
        ],
        "correct": len(matched) == len(expected_facts),
    }


def measure_retrieval(conn, question: str) -> list[dict]:
    record_ids = extract_record_ids(question)
    if record_ids:
        cve_fields, kev_fields, _, is_unsupported = classify_cve_intent(question)
        if is_unsupported:
            return []

        source_types = []
        if cve_fields:
            source_types.append("cve")
        if kev_fields:
            source_types.append("kev")

        return retrieve_knowledge(
            conn=conn,
            query=question,
            top_k=5,
            min_similarity=settings.rag_min_similarity,
            source_types=source_types,
            record_ids=record_ids,
        )

    source_types = classify_query_sources(question)
    return retrieve_knowledge(
        conn=conn,
        query=question,
        top_k=5,
        min_similarity=settings.rag_min_similarity,
        source_types=source_types,
    )


def evaluate_question(conn, item: dict) -> dict:
    question = item["question"]
    expected = item.get("expected", [])
    expected_facts = item.get("expected_facts", [])

    retrieved = measure_retrieval(conn, question)
    matching_rank = None
    if item["answerable"]:
        for rank, row in enumerate(retrieved, start=1):
            if matches_expected_source(row, expected):
                matching_rank = rank
                break

    retrieval_hit = (matching_rank is not None) if item["answerable"] else None

    try:
        response = query_knowledge(
            request=RAGQueryRequest(question=question, top_k=5),
            conn=conn,
            current_user={"user_id": "evaluation"},
        )
        answer = response.answer
        insufficient = response.insufficient_evidence
        sources = [source.model_dump(mode="json") for source in response.sources]
    except HTTPException as exc:
        answer = f"HTTP {exc.status_code}: {exc.detail}"
        insufficient = True
        sources = []
    except Exception as exc:  # noqa: BLE001 — capture unexpected eval failures per question
        answer = f"ERROR: {type(exc).__name__}: {exc}"
        insufficient = True
        sources = []

    answer_eval = evaluate_answer(answer, expected_facts)

    cited_ids = set(re.findall(r"\[(S\d+)\]", answer))
    valid_source_ids = {source["citation_id"] for source in sources}
    citation_valid = (
        cited_ids.issubset(valid_source_ids)
        and (not item["answerable"] or insufficient or bool(valid_source_ids))
    )

    no_answer_correct = (not insufficient) if item["answerable"] else insufficient

    return {
        "id": item["id"],
        "question": question,
        "answerable": item["answerable"],
        "retrieval_hit": retrieval_hit,
        "matching_rank": matching_rank,
        "reciprocal_rank": (1 / matching_rank) if matching_rank is not None else 0,
        "retrieved_chunks": [
            {
                "source_type": row["source_type"],
                "record_id": row["record_id"],
                "section_ref": row["section_ref"],
                "similarity": round(float(row["similarity"]), 4),
            }
            for row in retrieved
        ],
        "answer": answer,
        "insufficient_evidence": insufficient,
        "expected": expected,
        "expected_facts": expected_facts,
        "answer_evaluation": answer_eval,
        "citation_valid": citation_valid,
        "returned_sources": sources,
        "no_answer_correct": no_answer_correct,
    }


def main():
    questions = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
    results = []

    pool.open(wait=True)
    try:
        with pool.connection() as conn:
            for index, item in enumerate(questions, start=1):
                print(f"[{index}/{len(questions)}] {item['id']}: {item['question']}")
                result = evaluate_question(conn, item)
                results.append(result)
                print(
                    f"  hit={result['retrieval_hit']} | "
                    f"correct={result['answer_evaluation']['correct']} | "
                    f"cited={result['citation_valid']} | "
                    f"insufficient={result['insufficient_evidence']}"
                )
    finally:
        pool.close()

    answerable = [r for r in results if r["answerable"]]
    unanswerable = [r for r in results if not r["answerable"]]

    retrieval_hits = sum(r["retrieval_hit"] is True for r in answerable)
    correct_answers = sum(r["answer_evaluation"]["correct"] for r in answerable)
    correct_no_answers = sum(r["no_answer_correct"] for r in unanswerable)
    valid_citations = sum(r["citation_valid"] for r in results)
    mrr = (
        sum(r["reciprocal_rank"] for r in answerable) / len(answerable)
        if answerable else 0
    )

    report = {
        "total_questions": len(results),
        "answerable_questions": len(answerable),
        "unanswerable_questions": len(unanswerable),
        "retrieval_hit_rate": round(retrieval_hits / len(answerable), 4) if answerable else 0,
        "mean_reciprocal_rank": round(mrr, 4),
        "answer_correctness": round(correct_answers / len(answerable), 4) if answerable else 0,
        "no_answer_accuracy": round(correct_no_answers / len(unanswerable), 4) if unanswerable else 0,
        "citation_validity": round(valid_citations / len(results), 4) if results else 0,
        "results": results,
    }

    REPORT_PATH.write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    print("\n========== RAG EVALUATION SUMMARY ==========")
    print(f"Total questions:      {report['total_questions']}")
    print(f"Retrieval hit rate:   {report['retrieval_hit_rate']:.1%}")
    print(f"Mean reciprocal rank: {report['mean_reciprocal_rank']:.4f}")
    print(f"Answer correctness:   {report['answer_correctness']:.1%}")
    print(f"No-answer accuracy:   {report['no_answer_accuracy']:.1%}")
    print(f"Citation validity:    {report['citation_validity']:.1%}")
    print(f"Detailed report:      {REPORT_PATH}")


if __name__ == "__main__":
    main()
