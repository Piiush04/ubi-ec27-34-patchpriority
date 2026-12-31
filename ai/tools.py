from app.services.knowledge_retrieval import retrieve_knowledge


def get_top_findings(conn, n: int=10) -> list[dict]:
    limit = max(1, min(int(n), 50))

    rows = conn.execute(
        """
        SELECT
        f.finding_id, f.cve_id, f.asset_id,
        a.hostname, a.criticality, a.internet_facing,
        r.risk_score::float AS risk_score, r.priority_tier, r.is_kev, r.sla_days, f.sla_due_at
        From findings f JOIN risk_scores r ON r.finding_id = f.finding_id
        JOIN assets a ON a.asset_id = f.asset_id
        WHERE f.status = 'OPEN'
        ORDER BY r.risk_score DESC
        LIMIT %s
        """, (limit,)
    ).fetchall()


    return [
        {
            "finding_id": row["finding_id"],
            "cve_id": row["cve_id"],
            "asset_id": row["asset_id"],
            "hostname": row["hostname"],
            "criticality": row["criticality"],
            "internet_facing": row["internet_facing"],
            "risk_score": row["risk_score"],
            "priority_tier": row["priority_tier"],
            "is_kev": row["is_kev"],
            "sla_days": row["sla_days"],
            "sla_due_at": row["sla_due_at"].isoformat() if row["sla_due_at"] else None,
            
        }
        for row in rows
    ]


def get_cve(conn, cve_id: str)-> dict:
    clean_id = (cve_id or "").strip().upper() 
    if not clean_id:
        return {"error": "CVE ID is required"}

    row = conn.execute(
        """
        SELECT c.cve_id, c.description, c.cvss_v31_score::float AS cvss_v31_score, c.published_at,
        k.date_added, k.due_date, k.required_action, k.known_ransomware_use
        FROM cves c
        LEFT JOIN kev k ON k.cve_id = c.cve_id
        WHERE c.cve_id = %s
        """, (clean_id,),
    ).fetchone()

    if row is None:
        return { "error": f"CVE {clean_id} not found"}

    return {
        "cve_id": row["cve_id"],
        "description": row["description"],
        "cvss_v31_score": row["cvss_v31_score"],
        "published_at": row["published_at"].isoformat() if row["published_at"] else None,
        "is_kev": row["date_added"] is not None,
        "date_added": row["date_added"].isoformat() if row["date_added"] else None,
        "due_date": row["due_date"].isoformat() if row["due_date"] else None,
        "required_action": row["required_action"],
        "known_ransomware_use": row["known_ransomware_use"],
    }

def get_asset_windows(conn, asset_id: str) -> dict:
    clean_asset = (asset_id or "").strip()
    if not clean_asset:
        return {"error": "Asset ID or hostname is required"}

    row = conn.execute(
        """
        SELECT
        asset_id, hostname, environment, criticality, internet_facing,
        maintenance_windows
        FROM assets WHERE asset_id = %s OR hostname=%s
        """,
        (clean_asset,clean_asset),
    ).fetchone()


    if row is None:
        return {"error": f"Asset {clean_asset} not found"}

    return {
        "asset_id": row["asset_id"],
        "hostname": row["hostname"],
        "environment": row["environment"],
        "criticality": row["criticality"],
        "internet_facing": row["internet_facing"],
        "maintenance_windows": row["maintenance_windows"],
    }
    

def search_policy(conn, query: str, top_k: int = 3) -> list[dict]:
    clean_query = (query or "").strip()

    if not clean_query:
        return []

    limit = max(3, min(int(top_k),5))

    rows = retrieve_knowledge(conn=conn, query=clean_query, top_k=limit, source_types=["policy"])


    return [
        {
            "section_ref": row["section_ref"],
            "chunk_text": row["chunk_text"],
            "similarity": round(float(row["similarity"]),4),
        }
        for row in rows
        if len(row["chunk_text"].strip())>60
    ]
