import { useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { api, type Overview } from "../api";
import EngineCard from "../components/EngineCard";
import SteerBox from "../components/SteerBox";

export default function OverviewPage() {
  const { project } = useParams();
  const navigate = useNavigate();
  const [ov, setOv] = useState<Overview | null>(null);
  const [error, setError] = useState<string | null>(null);

  const reload = () => {
    if (project) api.overview(project).then(setOv).catch((e) => setError(String(e)));
  };

  useEffect(() => {
    setOv(null);
    reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [project]);

  if (error) return <div className="empty">failed to load: {error}</div>;
  if (!ov) return <div className="empty">loading…</div>;

  const findingCount = Object.values(ov.counts.findings).reduce((a, b) => a + b, 0);
  const assetCount = Object.values(ov.counts.assets).reduce((a, b) => a + b, 0);

  const closeGoal = async (id: number, state: string) => {
    if (!project) return;
    await api.goalClose(project, id, state).catch(console.error);
    reload();
  };
  const closeHint = async (id: number, state: string) => {
    if (!project) return;
    await api.hintClose(project, id, state).catch(console.error);
    reload();
  };

  const sigil = (state: string) =>
    state === "met" || state === "consumed" ? "✓" : state === "open" || state === "active" ? "●" : "×";

  return (
    <div className="term-doc">
      {project && <EngineCard project={project} />}

      <div className="readout">
        <span className="rd"><b>{findingCount}</b> findings</span>
        <span className="rd"><b>{ov.counts.intents.open ?? 0}</b> open</span>
        <span className="rd"><b>{ov.counts.intents.running ?? 0}</b> running</span>
        <span className="rd"><b>{ov.counts.facts}</b> facts</span>
        <span className="rd"><b>{assetCount}</b> assets</span>
        <span className="rd"><b>{ov.counts.traffic}</b> traffic</span>
      </div>

      <section className="term-block">
        <div className="term-cmd"><span className="tc-d">$</span> steer <span className="tc-dim">--hint --goal</span></div>
        {project && <SteerBox project={project} onChanged={reload} />}
      </section>

      <div className="term-cols">
        <section className="term-block">
          <div className="term-cmd">
            <span className="tc-d">$</span> cat goals <span className="tc-dim">({ov.goals.length})</span>
          </div>
          {ov.goals.length === 0 && <div className="term-empty"># none yet</div>}
          {ov.goals.map((g) => (
            <div key={g.id} className="term-row">
              <span className={`sigil sigil-${g.state}`}>{sigil(g.state)}</span>
              <span className="tr-text">{g.text}</span>
              {g.state === "open" ? (
                <span className="tr-act">
                  <button className="button small" onClick={() => closeGoal(g.id, "met")}>✓ met</button>
                  <button className="button small" onClick={() => closeGoal(g.id, "abandoned")}>✕</button>
                </span>
              ) : (
                <span className="tr-id">#{g.id}</span>
              )}
              {g.todos.length > 0 && (
                <ul className="tr-todos">
                  {g.todos.map((t, i) => <li key={i}>{t}</li>)}
                </ul>
              )}
            </div>
          ))}
        </section>

        <section className="term-block">
          <div className="term-cmd">
            <span className="tc-d">$</span> cat hints <span className="tc-dim">({ov.hints.length})</span>
          </div>
          {ov.hints.length === 0 && <div className="term-empty"># none yet</div>}
          {ov.hints.map((h) => (
            <div key={h.id} className="term-row">
              <span className={`sigil sigil-${h.state}`}>{sigil(h.state)}</span>
              <span className="tr-text">{h.text}</span>
              {h.state === "active" ? (
                <span className="tr-act">
                  <button className="button small" onClick={() => closeHint(h.id, "consumed")}>✓</button>
                  <button className="button small" onClick={() => closeHint(h.id, "abandoned")}>✕</button>
                </span>
              ) : (
                <span className="tr-id">#{h.id}</span>
              )}
            </div>
          ))}
        </section>
      </div>

      <div className="term-cols">
        <section className="term-block">
          <div className="term-cmd"><span className="tc-d">$</span> ps frontier</div>
          {ov.frontier.length === 0 && <div className="term-empty"># no open intents</div>}
          {ov.frontier.map((n) => (
            <div key={n.id} className="term-row">
              <span className="tr-prio">prio {n.priority}</span>
              <span className="tr-text">{n.text}</span>
              <span className="tr-id">#{n.id}</span>
            </div>
          ))}
        </section>

        <section className="term-block">
          <div className="term-cmd"><span className="tc-d">$</span> ps running</div>
          {ov.running.length === 0 && <div className="term-empty"># nothing running</div>}
          {ov.running.map((n) => (
            <div key={n.id} className="term-row">
              <span className="sigil sigil-running">▸</span>
              <span className="tr-text">{n.text}</span>
              <span className="tr-id">{n.owner} · #{n.id}</span>
            </div>
          ))}
        </section>
      </div>

      <section className="term-block">
        <div className="term-cmd">
          <span className="tc-d">$</span> ls findings <span className="tc-dim">-l ({ov.findings.length})</span>
        </div>
        {ov.findings.length === 0 && (
          <div className="term-empty"># none</div>
        )}
        {ov.findings.map((f) => (
          <button
            key={f.id}
            className="term-row tr-click"
            onClick={() => navigate(`/p/${project}/findings?node=${f.id}`)}
          >
            <span className={`badge badge-${f.severity ?? "none"}`}>{f.severity ?? "-"}</span>
            <span className="tr-score">{f.cvss_score ?? "—"}</span>
            <span className="tr-text">{f.title}</span>
            <span className="tr-cls">{f.class}</span>
            <span className={`badge badge-${f.verification === "verified" ? "green" : f.verification === "unverified" ? "amber" : "none"}`}>
              {f.verification === "not_assessed" ? "n/a" : f.verification}
            </span>
          </button>
        ))}
      </section>

      <section className="term-block">
        <div className="term-cmd"><span className="tc-d">$</span> tail activity</div>
        {ov.recent_activity.length === 0 && <div className="term-empty"># quiet</div>}
        {ov.recent_activity.map((a) => (
          <div key={a.id} className="term-row term-log">
            <span className="tr-ts">{a.created_at}</span>
            <span className="tr-actor">{a.actor}</span>
            <span className={`tr-kind k-${a.kind}`}>{a.kind}</span>
            <span className="tr-text">{a.summary}</span>
          </div>
        ))}
      </section>
    </div>
  );
}
