import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { apiFetch } from "../api";

const SAMPLE_QUESTIONS = [
  "What are the remediation SLAs for Critical and High vulnerabilities?",
  "When was CVE-2025-0282 added to CISA KEV?",
  "What does the NVD description say about CVE-2025-0282?",
  "What is the emergency security escalation phone number?",
];

function ChatPage() {
  const [searchParams] = useSearchParams();
  const [question, setQuestion] = useState(searchParams.get("q") || "");
  const [messages, setMessages] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const askQuestion = async (text) => {
    const clean = text.trim();
    if (clean.length < 3 || loading) return;

    setError("");
    setLoading(true);
    setMessages((prev) => [...prev, { role: "user", text: clean }]);
    setQuestion("");

    try {
      const data = await apiFetch("/api/rag/query", {
        method: "POST",
        body: { question: clean, top_k: 5 },
      });

      setMessages((prev) => [
        ...prev,
        {
          role: "assistant",
          text: data.answer,
          insufficient: data.insufficient_evidence,
          sources: data.sources || [],
        },
      ]);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = (e) => {
    e.preventDefault();
    askQuestion(question);
  };

  return (
    <div>
      <div className="page-header">
        <h1>AI Vulnerability Assistant (RAG)</h1>
      </div>

      <div className="card">
        <p className="muted" style={{ marginTop: 0 }}>
          Ask about patch policies, SLAs, or exact CVEs (e.g., CVE-2025-0282). Try a sample:
        </p>
        <div className="actions-row" style={{ marginBottom: 14 }}>
          {SAMPLE_QUESTIONS.map((q) => (
            <button
              key={q}
              className="btn small"
              type="button"
              disabled={loading}
              onClick={() => askQuestion(q)}
            >
              {q}
            </button>
          ))}
        </div>

        {error && <div className="alert error">{error}</div>}

        <div className="chat-messages">
          {messages.length === 0 ? (
            <p className="muted">No messages yet. Ask a question below!</p>
          ) : (
            messages.map((msg, idx) => (
              <div
                key={idx}
                className={`chat-bubble ${msg.role === "user" ? "user" : ""}`}
              >
                {msg.role === "assistant" && msg.insufficient && (
                  <div className="alert warn" style={{ marginBottom: 8 }}>
                    Insufficient evidence — answer declined rather than invented.
                  </div>
                )}

                <div>{msg.text}</div>

                {msg.role === "assistant" && msg.sources?.length > 0 && (
                  <div className="citation-list">
                    <strong>Sources:</strong>
                    {msg.sources.map((src) => (
                      <div key={src.citation_id}>
                        <span className="badge">{src.citation_id}</span>{" "}
                        <strong>{src.source_type.toUpperCase()}</strong> ·{" "}
                        {src.record_id} ({src.section_ref}) · sim:{" "}
                        {Number(src.similarity).toFixed(2)}
                        <div className="muted">{src.excerpt}</div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ))
          )}
          {loading && <p className="muted">Retrieving evidence and generating answer...</p>}
        </div>

        <form onSubmit={handleSubmit} className="actions-row">
          <input
            style={{ flex: 1, minWidth: 220 }}
            placeholder="Ask a question (at least 3 characters)..."
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            disabled={loading}
          />
          <button
            className="btn primary"
            type="submit"
            disabled={loading || question.trim().length < 3}
          >
            {loading ? "Thinking..." : "Ask"}
          </button>
        </form>
      </div>
    </div>
  );
}

export default ChatPage;