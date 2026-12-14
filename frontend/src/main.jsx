import { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";

const API = import.meta.env.VITE_API_BASE_URL;

function App() {
  const [status, setStatus] = useState("checking...");
  useEffect(() => {
    fetch(`${API}/health`)
      .then((r) => r.json())
      .then((d) => setStatus(d.status))
      .catch(() => setStatus("backend unreachable"));
  }, []);
  return <h1>PatchPriority - backend: {status}</h1>;
}

createRoot(document.getElementById("root")).render(<App />);
