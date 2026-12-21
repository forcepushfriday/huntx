import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, type EngineStatus, type RunConfig } from "../api";

/** Engine control as a run command line. The human holds these keys; the
 *  agents never do. The dial is saved in Settings (config/run.toml); an
 *  empty start runs exactly what is saved there. */
export default function EngineCard({ project }: { project: string }) {
  const [status, setStatus] = useState<EngineStatus | null>(null);
  const [rc, setRc] = useState<RunConfig | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(() => {
    api.engineStatus(project).then(setStatus).catch(console.error);
  }, [project]);

  useEffect(() => {
    refresh();
    const t = setInterval(refresh, 5000);
    return () => clearInterval(t);
  }, [refresh]);

  useEffect(() => {
    setRc(null);
    api.runConfig(project).then(setRc).catch((e) => setError(String(e)));
  }, [project]);

  const start = async () => {
    setBusy(true); setError(null);
    try { await api.engineStart(project); refresh(); }
    catch (e) { setError(String(e)); }
    finally { setBusy(false); }
  };
  const stop = async () => {
    setBusy(true); setError(null);
    try { await api.engineStop(project); refresh(); }
    catch (e) { setError(String(e)); }
    finally { setBusy(false); }
  };

  const run = status?.run;
  const pct =
    run && run.budget_tokens
      ? Math.min(100, Math.round((run.spent_tokens / run.budget_tokens) * 100))
      : null;
  const running = !!status?.running;
  const blocks = pct === null ? 0 : Math.round(pct / 10);
  const bar = "■".repeat(blocks) + "□".repeat(10 - blocks);

  return (
    <div className="run-line">
      <div className="rl-cmd">
        <span className="rl-dollar">$</span>
        <span className="rl-bin">huntx run</span>
        {rc && (
          <span className="rl-flags">
            --planner {rc.settings.planner} --worker {rc.settings.worker}{" "}
            --workers {rc.settings.workers} --noise {rc.settings.noise}
          </span>
        )}
        {running ? (
          <button className="button" disabled={busy} onClick={stop}>■ stop</button>
        ) : (
          <button className="button primary" disabled={busy} onClick={start}>▶ run</button>
        )}
      </div>
      <div className="rl-out">
        <span className={`rl-dot pulse${running ? "" : " idle"}`} aria-hidden="true" />
        <span className={running ? "rl-live" : "rl-idle"}>
          {running ? "running" : "idle"}
        </span>
        {pct !== null && <span className="rl-bar">[{bar}] {pct}%</span>}
        {run && (
          <span className="rl-meta">
            {run.spent_tokens}/{run.budget_tokens ?? "\u221e"} tok · {run.spent_turns} turns
          </span>
        )}
        {rc && (
          <Link className="rl-cfg" to={`/p/${project}/settings`}>edit dial →</Link>
        )}
      </div>
      {error && <div className="rl-err">! {error}</div>}
    </div>
  );
}
