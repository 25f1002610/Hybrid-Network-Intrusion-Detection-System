import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { Activity, AlertTriangle, ShieldCheck, Wifi } from "lucide-react";
import "./styles.css";

const API = "http://localhost:8001/api";

function formatTime(value) {
  if (!value) return "—";
  return new Date(Number(value) * 1000).toLocaleTimeString();
}

function readableLabel(label) {
  return { BENIGN: "Normal traffic", PORTSCAN: "Port scan", DDOS: "DDoS", DOS: "Denial of service", BRUTE_FORCE: "Brute-force attempt", WEB_ATTACK: "Web attack", INFILTRATION: "Infiltration", ZERO_DAY: "Unknown anomaly" }[label] || label || "Unknown event";
}

function App() {
  const [summary, setSummary] = useState(null);
  const [events, setEvents] = useState([]);
  const [error, setError] = useState("");

  async function refresh() {
    try {
      const [summaryResponse, eventsResponse] = await Promise.all([fetch(`${API}/summary`), fetch(`${API}/events?limit=100`)]);
      if (!summaryResponse.ok || !eventsResponse.ok) throw new Error("API is unavailable");
      setSummary(await summaryResponse.json());
      setEvents(await eventsResponse.json());
      setError("");
    } catch (err) {
      setError(err.message);
    }
  }

  useEffect(() => { refresh(); const timer = setInterval(refresh, 3000); return () => clearInterval(timer); }, []);

  return <main className="shell">
    <header className="topbar"><div className="brand"><div className="brand-mark"><ShieldCheck size={22} /></div><div><h1>Hybrid IDS</h1><p>Network safety monitor</p></div></div><div className="live-pill"><span /> {error ? "API disconnected" : "Event feed connected"}</div></header>
    {error && <div className="notice"><AlertTriangle size={18} /> {error}. Start the API with <code>uvicorn dashboard.api:app --port 8001</code>.</div>}
    <section className="hero"><div><p className="eyebrow">SECURITY OVERVIEW</p><h2>See what is happening on your network.</h2><p className="subtitle">The detector watches network flows and highlights activity that needs attention.</p></div><div className="hero-icon"><Wifi size={40} /></div></section>
    <section className="metrics">
      <Metric icon={<Activity />} label="Recent events" value={summary?.events ?? "—"} />
      <Metric icon={<AlertTriangle />} label="Suspicious recent events" value={summary?.attacks ?? "—"} tone="warning" />
      <Metric icon={<ShieldCheck />} label="Recent critical alerts" value={summary?.critical ?? "—"} tone="danger" />
      <Metric label="Average risk" value={summary ? `${(summary.average_risk * 100).toFixed(1)}%` : "—"} />
    </section>
    <section className="panel"><div className="panel-heading"><div><h3>Recent activity</h3><p>Newest network events appear here automatically.</p></div><button onClick={refresh}>Refresh</button></div>
      {events.length === 0 ? <div className="empty"><ShieldCheck size={28} /><strong>No events yet</strong><span>Start live capture and this page will update automatically.</span></div> : <div className="event-list">{events.map((event, index) => <EventRow key={`${event.timestamp}-${index}`} event={event} />)}</div>}
    </section>
    <footer><span>Hybrid IDS</span><span>Model-powered network monitoring</span></footer>
  </main>;
}

function Metric({ icon, label, value, tone = "" }) { return <div className={`metric ${tone}`}><div className="metric-icon">{icon}</div><div><span>{label}</span><strong>{value}</strong></div></div>; }
function EventRow({ event }) { const alert = event.label !== "BENIGN"; return <article className={`event ${alert ? "alert" : ""}`}><div className="event-status">{alert ? <AlertTriangle size={18} /> : <ShieldCheck size={18} />}</div><div className="event-main"><strong>{readableLabel(event.label)}</strong><p>{event.source === "held-out dataset replay" ? `Dataset replay · expected ${readableLabel(event.expected_label)}` : alert ? "This flow looks unusual and may need investigation." : "No suspicious behavior detected."}</p></div><div className="event-meta"><span className={`severity ${String(event.severity || "LOW").toLowerCase()}`}>{event.severity || "LOW"}</span><span>{formatTime(event.timestamp)}</span></div></article>; }

createRoot(document.getElementById("root")).render(<App />);
