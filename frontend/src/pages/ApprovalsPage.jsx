import { useEffect, useState } from "react";
import { apiFetch } from "../api";

function ApprovalsPage() {
  const [pendingPlans, setPendingPlans] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [remarksMap, setRemarksMap] = useState({});

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [busyPlanId, setBusyPlanId] = useState("");

  const loadData = async () => {
    setLoading(true);
    setError("");
    try {
      const [plansData, logsData] = await Promise.all([
        apiFetch("/api/patch-plans/?status=PENDING_APPROVAL&limit=50"),
        apiFetch("/api/audit-logs/?limit=20&offset=0"),
      ]);
      setPendingPlans(plansData.items);
      setAuditLogs(logsData.items);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleDecision = async (planId, action) => {
    setError("");
    setSuccess("");
    setBusyPlanId(planId);
    try {
      await apiFetch(`/api/patch-plans/${planId}/${action}`, {
        method: "POST",
        body: { remarks: remarksMap[planId]?.trim() || null },
      });
      setSuccess(`Plan ${action === "approve" ? "APPROVED" : "REJECTED"} and logged in audit trail.`);
      await loadData();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusyPlanId("");
    }
  };

  return (
    <div>
      <div className="page-header">
        <h1>CAB Approvals</h1>
      </div>

      {error && <div className="alert error">{error}</div>}
      {success && <div className="alert success">{success}</div>}

      <div className="card">
        <h3>Pending Approval Queue</h3>
        {loading ? (
          <p className="muted">Loading pending plans...</p>
        ) : pendingPlans.length === 0 ? (
          <p className="muted">No patch plans waiting for approval.</p>
        ) : (
          pendingPlans.map((plan) => (
            <div className="trace-item" key={plan.plan_id} style={{ marginBottom: 12 }}>
              <div className="page-header" style={{ marginBottom: 8 }}>
                <div>
                  <strong>{plan.title}</strong>{" "}
                  <span className="badge PENDING_APPROVAL">{plan.status}</span>
                </div>
                <span className="muted">
                  {plan.items?.length || 0}{" "}
                  {(plan.items?.length || 0) === 1 ? "finding" : "findings"}
                </span>
              </div>

              <div className="table-wrap" style={{ marginBottom: 10 }}>
                <table>
                  <thead>
                    <tr>
                      <th>Finding ID</th>
                      <th>Planned Patch Date</th>
                      <th>Item Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(plan.items || []).map((item) => (
                      <tr key={item.finding_id}>
                        <td>{item.finding_id}</td>
                        <td>{item.planned_patch_date}</td>
                        <td>{item.item_status}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="actions-row">
                <input
                  style={{ flex: 1, minWidth: 200 }}
                  placeholder="Optional CAB remarks..."
                  value={remarksMap[plan.plan_id] || ""}
                  onChange={(e) =>
                    setRemarksMap((prev) => ({
                      ...prev,
                      [plan.plan_id]: e.target.value,
                    }))
                  }
                />
                <button
                  className="btn small success"
                  disabled={busyPlanId === plan.plan_id}
                  onClick={() => handleDecision(plan.plan_id, "approve")}
                >
                  Approve
                </button>
                <button
                  className="btn small danger"
                  disabled={busyPlanId === plan.plan_id}
                  onClick={() => handleDecision(plan.plan_id, "reject")}
                >
                  Reject
                </button>
              </div>
            </div>
          ))
        )}
      </div>

      <div className="card">
        <h3>Recent Audit Log</h3>
        {loading ? (
          <p className="muted">Loading audit logs...</p>
        ) : auditLogs.length === 0 ? (
          <p className="muted">No audit events recorded yet.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Action</th>
                  <th>Entity</th>
                  <th>Actor</th>
                  <th>Remarks</th>
                </tr>
              </thead>
              <tbody>
                {auditLogs.map((log) => (
                  <tr key={log.audit_id}>
                    <td>{new Date(log.created_at).toLocaleString()}</td>
                    <td>
                      <span className={`badge ${log.action}`}>{log.action}</span>
                    </td>
                    <td>{log.entity_id}</td>
                    <td>{log.actor_user_id || "—"}</td>
                    <td>{log.details?.remarks || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

export default ApprovalsPage;