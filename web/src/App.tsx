import { useEffect, useState } from "react";
import { NavLink, Outlet, useParams } from "react-router-dom";
import { api, type EngineStatus, type Project } from "./api";

const NAV = [
  "overview", "surface", "stack", "traffic", "findings", "facts",
  "map", "reports", "activity", "stats", "settings",
];

function compact(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`;
  return String(n);
}

export default function App() {
  const { project } = useParams();
  const [projects, setProjects] = useState<Project[]>([]);
  const [status, setStatus] = useState<EngineStatus | null>(null);
  const [clock, setClock] = useState(new Date().toLocaleTimeString());

  useEffect(() => {
    api.projects().then(setProjects).catch(console.error);
  }, []);
  useEffect(() => {
    const t = setInterval(() => setClock(new Date().toLocaleTimeString()), 1000);
    return () => clearInterval(t);
  }, []);
  useEffect(() => {
    if (!project) return;
    const poll = () => api.engineStatus(project).then(setStatus).catch(() => setStatus(null));
    poll();
    const t = setInterval(poll, 4000);
    return () => clearInterval(t);
  }, [project]);

  const running = !!status?.running;
  const run = status?.run;

  return (
    <div className="term">
      <header className="term-head">
        <div className="term-prompt">
          <span className="tp-user">huntx</span>
          <span className="tp-at">@</span>
          <select
            className="tp-project"
            value={project}
            onChange={(e) => (window.location.href = `/p/${e.target.value}/overview`)}
          >
            {projects.map((p) => (
              <option key={p.name} value={p.name}>{p.name}</option>
            ))}
          </select>
          <span className="tp-sep">:~$</span>
        </div>
        <nav className="term-tabs">
          {NAV.map((to) => (
            <NavLink key={to} to={to} className={({ isActive }) => (isActive ? "active" : "")}>
              {to}
            </NavLink>
          ))}
        </nav>
      </header>

      <main className="term-pane">
        <Outlet />
      </main>

      <footer className="term-status">
        <span className={`ts-seg ts-mode${running ? " live" : ""}`}>
          {running ? "RUNNING" : "IDLE"}
        </span>
        <span className="ts-seg">proj:{project ?? "-"}</span>
        <span className="ts-seg">host:127.0.0.1:8733</span>
        <span className="ts-spring" />
        {running && run && (
          <span className="ts-seg">
            {compact(run.spent_tokens)}/{run.budget_tokens ? compact(run.budget_tokens) : "\u221e"} tok
            {" · "}{run.spent_turns}t
          </span>
        )}
        <span className="ts-seg">
          <span className={`pulse${running ? "" : " idle"}`} /> {running ? "live" : "idle"}
        </span>
        <span className="ts-seg ts-clock">{clock}</span>
      </footer>
    </div>
  );
}
