import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { apiFetch } from "../api";

function FindingDetailPage() {
  const { id } = useParams();
  const [finding, setFinding] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;

    async function load() {
      setLoading(true);
      setError("");
      try {
        const data = await apiFetch(`/api/findings/${id}`);
        if (active) setFinding(data);
      } catch (err) {
        if (active) setError(err.message);
      } finally {
        if (active) setLoading(false);
      }
    }

    load();
    return () => {
      active = false;
    };
  }, [id]);

  if (loading) return <p className="muted">Loading finding details...</p>;
  if (error) return <div className="alert error">{error}</div>;
  if (!finding) return <p className="muted">Finding not found.</p>;

  const askQuery = encodeURIComponent(`Explain ${finding.cve_id}`);

  return (
    <div>
      <div className="page-header">
        <h1>{finding.finding_id}</h1>
        <div className="actions-row">
          <Link className="btn" to="/">Back to Dashboard</Link>
          <Link className="btn primary" to={`/chat?q=${askQuery}`}>
            Ask AI about {finding.cve_id}
          </Link>
        </div>
      </div>

      <div className="card">
        <div className="detail-grid">
          <div>
            <strong>CVE ID:</strong> {finding.cve_id}
          </div>
          <div>
            <strong>Priority:</strong>{" "}
            <span className={`badge ${finding.priority_tier || ""}`}>
              {finding.priority_tier || "N/A"}
            </span>
          </div>
          <div>
            <strong>Risk Score:</strong> {finding.risk_score ?? "—"}
          </div>
          <div>
            <strong>CISA KEV:</strong> {finding.is_kev ? "YES (Actively Exploited)" : "NO"}
          </div>
          <div>
            <strong>Asset:</strong> {finding.hostname} ({finding.asset_id})
          </div>
          <div>
            <strong>Asset Criticality:</strong> {finding.criticality}
          </div>
          <div>
            <strong>SLA:</strong> {finding.sla_days ? `${finding.sla_days} days` : "—"}
          </div>
          <div>
            <strong>Status:</strong> {finding.status}
          </div>
        </div>
      </div>

      <div className="card">
        <h3>NVD Description</h3>
        <p>{finding.description}</p>
      </div>
    </div>
  );
}

export default FindingDetailPage;