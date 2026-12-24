import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { api, type StackHost } from "../api";
import { TrafficLink } from "../components/TrafficLink";

/** The target's technology stack, per host. The engine fingerprints each
 *  response as it is captured (headers, and the HTML body when there is one)
 *  against the vendored webappanalyzer set and records hits in the stack table;
 *  this just reads that table. Nothing is sent and nothing is recomputed. */
function catColor(categories: string[]): string {
  const c = categories.join(" ").toLowerCase();
  if (/waf|security|cdn/.test(c)) return "blue";
  if (/server|proxy|hosting|paas|iaas|caching/.test(c)) return "medium";
  if (/language|framework/.test(c)) return "low";
  if (/cms|ecommerce|e-commerce/.test(c)) return "high";
  return "none";
}

export default function Stack() {
  const { project } = useParams();
  const [hosts, setHosts] = useState<StackHost[] | null>(null);

  useEffect(() => {
    if (!project) return;
    setHosts(null);
    api.stack(project).then(setHosts).catch(console.error);
  }, [project]);

  const total = hosts?.reduce((n, h) => n + h.technologies.length, 0) ?? 0;

  return (
    <>
      <header className="page-head">
        <h1>Stack</h1>
        <span className="dim">
          {hosts === null
            ? "reading the stack…"
            : `${total} technologies across ${hosts.length} host${
                hosts.length === 1 ? "" : "s"
              } - fingerprinted as traffic was captured`}
        </span>
      </header>

      {hosts !== null && hosts.length === 0 && (
        <div className="empty">nothing fingerprinted yet - no technology seen on the wire</div>
      )}

      {hosts?.map((h) => (
        <section key={h.host} style={{ marginBottom: 20 }}>
          <div className="card-row" style={{ marginBottom: 6 }}>
            <code>{h.host}</code>
            <span className="dim">{h.req_count} req</span>
          </div>
          {h.technologies.length === 0 ? (
            <p className="dim">nothing identified from headers or sampled bodies</p>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>technology</th>
                    <th>version</th>
                    <th>category</th>
                    <th className="num">conf</th>
                    <th>evidence</th>
                    <th>CVEs</th>
                  </tr>
                </thead>
                <tbody>
                  {h.technologies.map((t) => (
                    <tr key={t.name}>
                      <td>{t.name}</td>
                      <td className="dim">{t.version ?? "-"}</td>
                      <td>
                        {t.categories.length > 0 && (
                          <span className={`badge badge-${catColor(t.categories)}`}>
                            {t.categories[0]}
                          </span>
                        )}
                      </td>
                      <td className="num dim">{t.confidence}</td>
                      <td>
                        {t.traffic_id !== null ? (
                          <TrafficLink id={t.traffic_id} />
                        ) : (
                          <span className="dim">-</span>
                        )}
                      </td>
                      <td className="dim">
                        {t.cves.length === 0
                          ? "-"
                          : t.cves.map((c, i) => (
                              <span key={c}>
                                {i > 0 ? ", " : ""}
                                <a
                                  className="traffic-link"
                                  href={`https://nvd.nist.gov/vuln/detail/${c}`}
                                  target="_blank"
                                  rel="noreferrer"
                                >
                                  {c}
                                </a>
                              </span>
                            ))}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      ))}
    </>
  );
}
