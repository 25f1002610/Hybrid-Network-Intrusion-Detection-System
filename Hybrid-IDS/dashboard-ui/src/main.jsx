import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { Activity, AlertTriangle, ShieldCheck, Wifi } from "lucide-react";
import demoRows from "./demo-events.json";
import "./styles.css";

const API = "http://localhost:8001/api";
const DEMO_MODE = import.meta.env.VITE_DEMO_MODE === "true";
const demoEvents = demoRows.map((row, index) => ({ ...row, timestamp: Date.now() / 1000 - index * 45 }));
const demoSummary = {
  events: demoEvents.length,
  attacks: demoEvents.filter((row) => row.label !== "BENIGN").length,
  critical: demoEvents.filter((row) => row.severity === "CRITICAL").length,
  average_risk: demoEvents.reduce((total, row) => total + row.risk, 0) / demoEvents.length,
};

function formatTime(value) {
  if (!value) return "—";
  return new Date(Number(value) * 1000).toLocaleTimeString();
}

function readableLabel(label) {
  return { BENIGN: "Normal traffic", PORTSCAN: "Port scan", DDOS: "DDoS", DOS: "Denial of service", BRUTE_FORCE: "Brute-force attempt", WEB_ATTACK: "Web attack", INFILTRATION: "Infiltration", ZERO_DAY: "Unknown anomaly" }[label] || label || "Unknown event";
}

function App() {
  const [summary, setSummary] = useState(DEMO_MODE ? demoSummary : null);
  const [events, setEvents] = useState(DEMO_MODE ? demoEvents : []);
  const [error, setError] = useState("");

  async function refresh() {
    if (DEMO_MODE) {
      setSummary(demoSummary);
      setEvents([...demoEvents]);
      return;
    }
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

  useEffect(() => {
    if (DEMO_MODE) return;
    refresh();
    const timer = setInterval(refresh, 3000);
    return () => clearInterval(timer);
  }, []);

  return <main className="shell">
    <header className="topbar"><div className="brand"><div className="brand-mark"><ShieldCheck size={22} /></div><div><h1>Hybrid IDS</h1><p>Network safety monitor</p></div></div><div className={`live-pill ${DEMO_MODE ? "demo-pill" : ""}`}><span /> {DEMO_MODE ? "Public demo · sample data" : error ? "API disconnected" : "Event feed connected"}</div></header>
    {DEMO_MODE && <div className="demo-note">Read-only preview using labeled held-out examples. No live network capture or backend is running here.</div>}
    {error && <div className="notice"><AlertTriangle size={18} /> {error}. Start the API with <code>uvicorn dashboard.api:app --port 8001</code>.</div>}
    <section className="hero"><div><p className="eyebrow">SECURITY OVERVIEW</p><h2>{DEMO_MODE ? "Explore sample network alerts." : "See what is happening on your network."}</h2><p className="subtitle">{DEMO_MODE ? "A read-only replay of labeled flows scored by the saved detector." : "The detector watches network flows and highlights activity that needs attention."}</p></div><div className="hero-icon"><Wifi size={40} /></div></section>
    <section className="metrics">
      <Metric icon={<Activity />} label="Recent events" value={summary?.events ?? "—"} />
      <Metric icon={<AlertTriangle />} label="Suspicious recent events" value={summary?.attacks ?? "—"} tone="warning" />
      <Metric icon={<ShieldCheck />} label="Recent critical alerts" value={summary?.critical ?? "—"} tone="danger" />
      <Metric label="Average risk" value={summary ? `${(summary.average_risk * 100).toFixed(1)}%` : "—"} />
    </section>
    <section className="panel"><div className="panel-heading"><div><h3>Recent activity</h3><p>{DEMO_MODE ? "Labeled examples from the saved model evaluation." : "Newest network events appear here automatically."}</p></div>{!DEMO_MODE && <button onClick={refresh}>Refresh</button>}</div>
      {events.length === 0 ? <div className="empty"><ShieldCheck size={28} /><strong>No events yet</strong><span>Start live capture and this page will update automatically.</span></div> : <div className="event-list">{events.map((event, index) => <EventRow key={`${event.timestamp}-${index}`} event={event} />)}</div>}
    </section>
    <footer><span>Hybrid IDS</span><span>Model-powered network monitoring</span></footer>
  </main>;
}

function Metric({ icon, label, value, tone = "" }) { return <div className={`metric ${tone}`}><div className="metric-icon">{icon}</div><div><span>{label}</span><strong>{value}</strong></div></div>; }
function EventRow({ event }) { const alert = event.label !== "BENIGN"; return <article className={`event ${alert ? "alert" : ""}`}><div className="event-status">{alert ? <AlertTriangle size={18} /> : <ShieldCheck size={18} />}</div><div className="event-main"><strong>{readableLabel(event.label)}</strong><p>{event.source === "held-out dataset replay" ? `Dataset replay · expected ${readableLabel(event.expected_label)}` : alert ? "This flow looks unusual and may need investigation." : "No suspicious behavior detected."}</p></div><div className="event-meta"><span className={`severity ${String(event.severity || "LOW").toLowerCase()}`}>{event.severity || "LOW"}</span><span>{formatTime(event.timestamp)}</span></div></article>; }

createRoot(document.getElementById("root")).render(<App />);
