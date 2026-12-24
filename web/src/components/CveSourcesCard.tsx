import { useEffect, useRef, useState } from "react";
import { api, type CveStatus } from "../api";

/** The shared NVD CVE index, global to every project. One button: ensure the
 *  latest feeds are present. Absent index means stack rows simply carry no
 *  CVEs. Polls while a refresh runs (the first pull is large). */
export default function CveSourcesCard() {
  const [status, setStatus] = useState<CveStatus | null>(null);
  const timer = useRef<number | null>(null);

  const load = () => api.cveStatus().then(setStatus).catch(() => setStatus(null));

  useEffect(() => {
    load();
    return () => {
      if (timer.current) window.clearInterval(timer.current);
    };
  }, []);

  useEffect(() => {
    if (status?.running && !timer.current) {
      timer.current = window.setInterval(load, 3000);
    } else if (!status?.running && timer.current) {
      window.clearInterval(timer.current);
      timer.current = null;
    }
  }, [status?.running]);

  const refresh = async () => {
    await api.cveRefresh();
    setStatus((s) => (s ? { ...s, running: true } : s));
    load();
  };

  return (
    <section className="card">
      <div className="section-head">
        <h2>CVE sources</h2>
        <span className="dim">NVD, shared by every project</span>
      </div>
      <div className="card-row">
        {status === null ? (
          <span className="dim">loading…</span>
        ) : status.present ? (
          <span className="dim">
            {status.cve_count.toLocaleString()} CVEs · {status.years} years · feed{" "}
            {status.feed_tag ?? "?"} · updated {status.updated_at ?? "?"}
          </span>
        ) : (
          <span className="dim">no index yet - stack rows show no CVEs until you update</span>
        )}
        <button className="button small" onClick={refresh} disabled={status?.running}>
          {status?.running ? "updating…" : "Update CVE sources"}
        </button>
      </div>
      {status?.error && <div className="dim">last error: {status.error}</div>}
    </section>
  );
}
