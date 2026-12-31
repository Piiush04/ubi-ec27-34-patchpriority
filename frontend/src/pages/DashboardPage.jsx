import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Bar,
  BarChart,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { apiFetch } from "../api";

const PAGE_SIZE = 20;
const TIERS = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
const TIER_COLORS = {
  CRITICAL: "#b91c1c",
  HIGH: "#d97706",
  MEDIUM: "#2563eb",
  LOW: "#16a34a",
};

function DashboardPage() {
  const [counts, setCounts] = useState({
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    total: 0,
  });

  const [quality, setQuality] = useState(null);
  const [findings, setFindings] = useState([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [priority, setPriority] = useState("");
  const [status, setStatus] = useState("");
  const [cveSearch, setCveSearch] = useState("");

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;

    async function loadSummary() {
      try {
        const [all, crit, high, med, low, qc] = await Promise.all([
          apiFetch("/api/findings/?limit=1"),
          apiFetch("/api/findings/?limit=1&priority_tier=CRITICAL"),
          apiFetch("/api/findings/?limit=1&priority_tier=HIGH"),
          apiFetch("/api/findings/?limit=1&priority_tier=MEDIUM"),
          apiFetch("/api/findings/?limit=1&priority_tier=LOW"),
          apiFetch("/api/quality-checks/?latest_only=true"),
        ]);

        if (active) {
          setCounts({
            total: all.total,
            CRITICAL: crit.total,
            HIGH: high.total,
            MEDIUM: med.total,
            LOW: low.total,
          });
          setQuality(qc);
        }
      } catch (err) {
        if (active) setError(err.message);
      }
    }

    loadSummary();
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    let active = true;

    async function loadFindings() {
      setLoading(true);
      setError("");

      const params = new URLSearchParams({
        limit: String(PAGE_SIZE),
        offset: String(offset),
      });
      if (priority) params.set("priority_tier", priority);
      if (status) params.set("status", status);
      if (cveSearch.trim()) params.set("cve_id", cveSearch.trim().toUpperCase());

      try {
        const data = await apiFetch(`/api/findings/?${params.toString()}`);
        if (active) {
          setFindings(data.items);
          setTotal(data.total);
        }
      } catch (err) {
        if (active) setError(err.message);
      } finally {
        if (active) setLoading(false);
      }
    }

    loadFindings();
    return () => {
      active = false;
    };
  }, [offset, priority, status, cveSearch]);

  const chartData = TIERS.map((tier) => ({
    tier,
    count: counts[tier],
  }));

  return (
    <div>
      <div className="page-header">
        <h1>Risk Dashboard</h1>
        <Link className="btn primary" to="/patch-plans">
          Draft Patch Plan
        </Link>
      </div>

      {error && <div className="alert error">{error}</div>}

      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Total Findings</div>
          <div className="kpi-value">{counts.total}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Critical</div>
          <div className="kpi-value" style={{ color: TIER_COLORS.CRITICAL }}>
            {counts.CRITICAL}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">High</div>
          <div className="kpi-value" style={{ color: TIER_COLORS.HIGH }}>
            {counts.HIGH}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Medium / Low</div>
          <div className="kpi-value">{counts.MEDIUM + counts.LOW}</div>
        </div>
      </div>

      <div className="card">
        <h3>Findings by Priority Tier</h3>
        <div style={{ width: "100%", height: 240, minWidth: 0 }}>
          <ResponsiveContainer width="100%" height={240} minWidth={0}>
            <BarChart data={chartData}>
              <XAxis dataKey="tier" />
              <YAxis />
              <Tooltip />
              <Bar dataKey="count" radius={[6, 6, 0, 0]} isAnimationActive={false}>
                {chartData.map((entry) => (
                  <Cell key={entry.tier} fill={TIER_COLORS[entry.tier]} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {quality && quality.items?.length > 0 && (
        <div className="card">
          <div className="page-header" style={{ marginBottom: 10 }}>
            <h3 style={{ margin: 0 }}>Pipeline Data Quality Checks</h3>
            <span className={`badge ${quality.all_passed ? "APPROVED" : "REJECTED"}`}>
              {quality.passed_count}/{quality.items.length} PASSED
            </span>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Check</th>
                  <th>Table</th>
                  <th>Status</th>
                  <th>Failed Rows</th>
                </tr>
              </thead>
              <tbody>
                {quality.items.map((check) => (
                  <tr key={check.check_id}>
                    <td>{check.check_name}</td>
                    <td>{check.target_table}</td>
                    <td>
                      <span className={`badge ${check.passed ? "APPROVED" : "REJECTED"}`}>
                        {check.passed ? "PASS" : "FAIL"}
                      </span>
                    </td>
                    <td>{check.failed_count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="card">
        <div className="filters">
          <select
            value={priority}
            onChange={(e) => {
              setPriority(e.target.value);
              setOffset(0);
            }}
          >
            <option value="">All Priorities</option>
            {TIERS.map((t) => (
              <option key={t} value={t}>{t}</option>
            ))}
          </select>

          <select
            value={status}
            onChange={(e) => {
              setStatus(e.target.value);
              setOffset(0);
            }}
          >
            <option value="">All Statuses</option>
            <option value="OPEN">OPEN</option>
            <option value="IN_PROGRESS">IN_PROGRESS</option>
            <option value="PATCHED">PATCHED</option>
            <option value="WAIVED">WAIVED</option>
          </select>

          <input
            placeholder="Exact CVE ID (e.g. CVE-2025-0282)"
            value={cveSearch}
            onChange={(e) => {
              setCveSearch(e.target.value);
              setOffset(0);
            }}
          />
        </div>

        {loading ? (
          <p className="muted">Loading findings...</p>
        ) : findings.length === 0 ? (
          <p className="muted">No findings match your filters.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Finding</th>
                  <th>CVE</th>
                  <th>Asset</th>
                  <th>Priority</th>
                  <th>Risk Score</th>
                  <th>KEV</th>
                  <th>SLA</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {findings.map((f) => (
                  <tr key={f.finding_id}>
                    <td>
                      <Link to={`/findings/${f.finding_id}`}>{f.finding_id}</Link>
                    </td>
                    <td>{f.cve_id}</td>
                    <td>{f.hostname}</td>
                    <td>
                      <span className={`badge ${f.priority_tier || ""}`}>
                        {f.priority_tier || "N/A"}
                      </span>
                    </td>
                    <td>{f.risk_score ?? "—"}</td>
                    <td>{f.is_kev ? "YES" : "NO"}</td>
                    <td>{f.sla_days ? `${f.sla_days}d` : "—"}</td>
                    <td>{f.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="pagination">
          <span>
            Showing {findings.length === 0 ? 0 : offset + 1}–{offset + findings.length} of {total}
          </span>
          <div className="actions-row">
            <button
              className="btn small"
              disabled={offset === 0}
              onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
            >
              Prev
            </button>
            <button
              className="btn small"
              disabled={offset + PAGE_SIZE >= total}
              onClick={() => setOffset(offset + PAGE_SIZE)}
            >
              Next
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

export default DashboardPage;