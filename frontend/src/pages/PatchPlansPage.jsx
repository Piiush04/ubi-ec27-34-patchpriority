import { useEffect, useState } from "react";
import { apiFetch } from "../api";

function renderInlineBold(text) {
  return text.split(/(\*\*[^*]+\*\*)/g).map((part, i) =>
    part.startsWith("**") && part.endsWith("**") ? (
      <strong key={i}>{part.slice(2, -2)}</strong>
    ) : (
      part
    )
  );
}

function RecommendationText({ text }) {
  const lines = (text || "").split(/\r?\n/);
  return (
    <div className="chat-bubble" style={{ whiteSpace: "normal" }}>
      {lines.map((line, i) => {
        const trimmed = line.trim();
        if (!trimmed) return <div key={i} style={{ height: 8 }} />;
        if (/^#{1,3}\s+/.test(trimmed)) {
          return (
            <div key={i} style={{ fontWeight: 700, marginTop: i === 0 ? 0 : 10, marginBottom: 4 }}>
              {trimmed.replace(/^#{1,3}\s+/, "")}
            </div>
          );
        }
        return <div key={i}>{renderInlineBold(line)}</div>;
      })}
    </div>
  );
}

function PatchPlansPage() {
  const [plans, setPlans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const [goal, setGoal] = useState(
    "Inspect the top open findings and patch policy SLAs, then recommend a draft patch plan."
  );
  const [topN, setTopN] = useState(5);
  const [title, setTitle] = useState("");
  const [drafting, setDrafting] = useState(false);

  const [activeRun, setActiveRun] = useState(null);
  const [busyPlanId, setBusyPlanId] = useState("");

  const loadPlans = async () => {
    setLoading(true);
    setError("");
    try {
      const data = await apiFetch("/api/patch-plans/?limit=50&offset=0");
      setPlans(data.items);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadPlans();
  }, []);

  const handleDraft = async (e) => {
    e.preventDefault();
    setError("");
    setSuccess("");
    setDrafting(true);

    try {
      const data = await apiFetch("/api/patch-plans/draft", {
        method: "POST",
        body: {
          goal: goal.trim(),
          top_n: Number(topN),
          title: title.trim() || null,
        },
      });

      setActiveRun(data.agent_run);
      if (data.patch_plan) {
        setSuccess(`Draft plan "${data.patch_plan.title}" created successfully.`);
        setTitle("");
      } else {
        setError(`Agent finished with status: ${data.agent_run.status}. No draft plan created.`);
      }
      await loadPlans();
    } catch (err) {
      setError(err.message);
    } finally {
      setDrafting(false);
    }
  };

  const handleSubmitPlan = async (planId) => {
    setError("");
    setSuccess("");
    setBusyPlanId(planId);
    try {
      await apiFetch(`/api/patch-plans/${planId}/submit`, { method: "POST" });
      setSuccess("Plan submitted for CAB approval.");
      await loadPlans();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusyPlanId("");
    }
  };

  const handleViewTrace = async (runId) => {
    setError("");
    try {
      const run = await apiFetch(`/api/patch-plans/agent-runs/${runId}`);
      setActiveRun(run);
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div>
      <div className="page-header">
        <h1>Patch Plan Workspace</h1>
      </div>

      {error && <div className="alert error">{error}</div>}
      {success && <div className="alert success">{success}</div>}

      <div className="card">
        <h3>Draft Patch Plan with AI Agent</h3>
        <form onSubmit={handleDraft} style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <label>
            Agent Goal
            <textarea
              rows={2}
              required
              minLength={5}
              value={goal}
              onChange={(e) => setGoal(e.target.value)}
            />
          </label>

          <div className="filters" style={{ marginBottom: 0 }}>
            <label>
              Top N Findings
              <input
                type="number"
                min={1}
                max={20}
                value={topN}
                onChange={(e) => setTopN(e.target.value)}
              />
            </label>
            <label style={{ flex: 1 }}>
              Plan Title (optional)
              <input
                placeholder="e.g. Q4 Critical KEV Patch Batch"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
              />
            </label>
          </div>

          <div className="actions-row">
            <button className="btn primary" type="submit" disabled={drafting}>
              {drafting ? "Agent running..." : "Generate Draft Plan"}
            </button>
            {drafting && (
              <span className="muted">
                Calling local Ollama tools — this can take 30–120 seconds.
              </span>
            )}
          </div>
        </form>
      </div>

      {activeRun && (
        <div className="card">
          <div className="page-header" style={{ marginBottom: 10 }}>
            <h3 style={{ margin: 0 }}>Agent Run Trace</h3>
            <span className={`badge ${activeRun.status}`}>{activeRun.status}</span>
          </div>
          <p className="muted">
            Run ID: <code>{activeRun.run_id}</code> · Steps: {activeRun.step_count}
          </p>

          <h4>Final Recommendation</h4>
          <RecommendationText text={activeRun.final_recommendation || "No recommendation."} />

          <h4 style={{ marginTop: 14 }}>Tool Calls ({activeRun.tool_calls_trace?.length || 0})</h4>
          {(activeRun.tool_calls_trace || []).length === 0 ? (
            <p className="muted">No tool calls recorded.</p>
          ) : (
            activeRun.tool_calls_trace.map((call, idx) => (
              <details className="trace-item" key={idx}>
                <summary>
                  <strong>Step {call.step}:</strong> {call.tool}{" "}
                  {call.error ? <span className="badge REJECTED">ERROR</span> : null}
                </summary>
                <pre>{JSON.stringify({ input: call.input, output: call.output, error: call.error }, null, 2)}</pre>
              </details>
            ))
          )}
        </div>
      )}

      <div className="card">
        <h3>Patch Plans</h3>
        {loading ? (
          <p className="muted">Loading patch plans...</p>
        ) : plans.length === 0 ? (
          <p className="muted">No patch plans yet. Generate a draft above!</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Title</th>
                  <th>Status</th>
                  <th>Items</th>
                  <th>Created</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {plans.map((p) => (
                  <tr key={p.plan_id}>
                    <td>{p.title}</td>
                    <td>
                      <span className={`badge ${p.status}`}>{p.status}</span>
                    </td>
                    <td>{p.items?.length || 0}</td>
                    <td>{new Date(p.created_at).toLocaleDateString()}</td>
                    <td>
                      <div className="actions-row">
                        {p.status === "DRAFT" && (
                          <button
                            className="btn small primary"
                            disabled={busyPlanId === p.plan_id}
                            onClick={() => handleSubmitPlan(p.plan_id)}
                          >
                            {busyPlanId === p.plan_id ? "Submitting..." : "Submit"}
                          </button>
                        )}
                        {p.agent_run_id && (
                          <button
                            className="btn small"
                            onClick={() => handleViewTrace(p.agent_run_id)}
                          >
                            View Trace
                          </button>
                        )}
                      </div>
                    </td>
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

export default PatchPlansPage;