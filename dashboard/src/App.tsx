import { useEffect, useMemo, useState } from 'react';
import type { CheckResult, DemoReport, RunReport } from '../../src/types';

type Mode = 'hardened' | 'vulnerable';

const categoryLabels: Record<CheckResult['kind'], string> = {
  'access-control': 'Access control',
  'property-policy': 'Object policy',
  'rate-limit': 'Flow defense',
  cors: 'Origin policy',
  headers: 'Browser policy',
  reflection: 'Output safety',
};

function StatusGlyph({ status }: { status: CheckResult['status'] }) {
  return (
    <span className={`status-glyph status-glyph--${status}`} aria-hidden="true">
      {status === 'pass' ? '✓' : status === 'fail' ? '×' : '!'}
    </span>
  );
}

function CheckCard({ result, index }: { result: CheckResult; index: number }) {
  return (
    <article className={`check-card check-card--${result.status}`}>
      <div className="check-card__topline">
        <span>{String(index + 1).padStart(2, '0')}</span>
        <span>{categoryLabels[result.kind]}</span>
        <StatusGlyph status={result.status} />
      </div>
      <div className="check-card__body">
        <div>
          <span className={`severity severity--${result.severity}`}>
            {result.severity}
          </span>
          <p className="standard">{result.standard}</p>
        </div>
        <div>
          <h3>{result.title}</h3>
          <p>{result.description}</p>
        </div>
      </div>
      <div className="evidence">
        <span>Observed evidence</span>
        <strong>{result.evidence.observed}</strong>
        <code>{result.evidence.request}</code>
      </div>
    </article>
  );
}

function Summary({ report }: { report: RunReport }) {
  return (
    <section className="summary-grid" aria-label="Scan summary">
      <article className="metric metric--verdict">
        <span>Release verdict</span>
        <strong>{report.verdict}</strong>
        <small>{report.verdict === 'PROTECTED' ? 'BOUNDARY HELD' : 'ACTION REQUIRED'}</small>
      </article>
      <article className="metric">
        <span>Controls held</span>
        <strong>
          {report.summary.passed}<i>/{report.summary.total}</i>
        </strong>
        <small>DECLARED CONTRACTS</small>
      </article>
      <article className="metric">
        <span>Exposure score</span>
        <strong>
          {report.riskScore}<i>/100</i>
        </strong>
        <small>SEVERITY WEIGHTED</small>
      </article>
      <article className="metric">
        <span>Evidence time</span>
        <strong>
          {report.durationMs}<i>ms</i>
        </strong>
        <small>LOCAL FIXTURE RUN</small>
      </article>
    </section>
  );
}

export function App() {
  const [data, setData] = useState<DemoReport>();
  const [mode, setMode] = useState<Mode>('hardened');
  const [error, setError] = useState<string>();

  useEffect(() => {
    fetch('/bordercase-report.json')
      .then((response) => {
        if (!response.ok) throw new Error(`Report returned HTTP ${response.status}`);
        return response.json() as Promise<DemoReport>;
      })
      .then(setData)
      .catch((reason: unknown) =>
        setError(reason instanceof Error ? reason.message : String(reason)),
      );
  }, []);

  const report = useMemo(() => (data ? data[mode] : undefined), [data, mode]);

  if (error) {
    return <main className="loading">REPORT UNAVAILABLE · {error}</main>;
  }

  if (!data || !report) {
    return <main className="loading">VERIFYING DECLARED BOUNDARIES…</main>;
  }

  return (
    <>
      <header className="site-header">
        <a className="wordmark" href="#top" aria-label="Bordercase home">
          <span aria-hidden="true">[</span> BORDERCASE <span aria-hidden="true">]</span>
        </a>
        <div className="header-meta">
          <span>AUTHORIZATION REGRESSION LAB</span>
          <span className="live-signal"><i /> ENGINE ONLINE</span>
        </div>
      </header>

      <main id="top">
        <section className="hero shell">
          <div className="hero__eyebrow">
            <span>SECURITY CONTRACT / 03</span>
            <span>OWASP API + ASVS</span>
          </div>
          <div className="hero__grid">
            <div className="hero__copy">
              <p className="kicker">The happy path already has tests.</p>
              <h1>
                Prove the <em>boundary.</em>
              </h1>
              <p className="hero__lede">
                Bordercase runs the same API action as the right user, the wrong user,
                and no user at all. It turns authorization assumptions into evidence a
                release pipeline can enforce.
              </p>
            </div>
            <div className="scope-map" aria-label="Identity boundary map">
              <div className="scope-map__label">LIVE POLICY MAP</div>
              <div className="identity identity--atlas-admin">
                <span>ATLAS</span>
                <strong>ADMIN</strong>
              </div>
              <div className="identity identity--atlas-member">
                <span>ATLAS</span>
                <strong>MEMBER</strong>
              </div>
              <div className="identity identity--nova-member">
                <span>NOVA</span>
                <strong>MEMBER</strong>
              </div>
              <div className="resource-node">
                <span>RESOURCE</span>
                <strong>INV_ATLAS_101</strong>
              </div>
              <svg viewBox="0 0 520 280" role="presentation">
                <path className="path path--allow" d="M112 54 C250 54 236 142 378 142" />
                <path className="path path--allow" d="M112 132 C250 132 236 142 378 142" />
                <path className="path path--deny" d="M112 218 C250 218 236 142 378 142" />
              </svg>
              <span className="route-tag route-tag--one">ALLOW</span>
              <span className="route-tag route-tag--two">ALLOW</span>
              <span className="route-tag route-tag--three">DENY</span>
            </div>
          </div>
        </section>

        <section className="report-shell shell">
          <div className="report-heading">
            <div>
              <span className="section-index">01 / EVIDENCE</span>
              <h2>Same contract. Two implementations.</h2>
            </div>
            <div className="mode-switch" aria-label="Fixture selection">
              <button
                className={mode === 'hardened' ? 'is-active' : ''}
                onClick={() => setMode('hardened')}
                type="button"
              >
                <i /> Hardened
              </button>
              <button
                className={mode === 'vulnerable' ? 'is-active' : ''}
                onClick={() => setMode('vulnerable')}
                type="button"
              >
                <i /> Vulnerable
              </button>
            </div>
          </div>

          <div className={`verdict-band verdict-band--${report.verdict.toLowerCase()}`}>
            <span>TARGET / {report.target}</span>
            <strong>{report.verdict === 'PROTECTED' ? 'NO BOUNDARY DRIFT' : 'BOUNDARY VIOLATIONS FOUND'}</strong>
            <span>{new Date(report.startedAt).toLocaleDateString('en-US')}</span>
          </div>

          <Summary report={report} />

          <div className="check-list">
            {report.results.map((result, index) => (
              <CheckCard result={result} index={index} key={result.id} />
            ))}
          </div>
        </section>

        <section className="architecture shell">
          <div className="architecture__intro">
            <span className="section-index">02 / SYSTEM</span>
            <h2>Context before payloads.</h2>
            <p>
              Authorization defects are business logic defects. Bordercase asks the
              operator to declare actors, resources, and expected denials instead of
              pretending a black box scanner understands the application on its own.
            </p>
          </div>
          <div className="pipeline">
            <div><span>01</span><strong>Typed policy</strong><small>identities + scope</small></div>
            <i>→</i>
            <div><span>02</span><strong>Control request</strong><small>prove the route works</small></div>
            <i>→</i>
            <div><span>03</span><strong>Boundary probe</strong><small>swap actor or input</small></div>
            <i>→</i>
            <div><span>04</span><strong>CI evidence</strong><small>JSON + SARIF</small></div>
          </div>
          <pre className="contract"><code><span>checks:</span> [{'{'}
  id: <b>'BC-AUTHZ-001'</b>,
  control: {'{'} as: <b>'atlasMember'</b> {'}'},
  attempt: {'{'} as: <b>'novaMember'</b> {'}'},
  deniedStatuses: [<b>401, 403, 404</b>]
{'}'}]</code></pre>
        </section>
      </main>

      <footer>
        <span>BORDERCASE / WORKING MVP / AUG 2026</span>
        <span>BUILT FOR AUTHORIZED TARGETS ONLY</span>
      </footer>
    </>
  );
}
