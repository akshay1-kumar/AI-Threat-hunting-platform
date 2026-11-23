import React, { useEffect, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import { filterThreatEvents, sortThreatEvents } from "./threatSorting.js";
import "./styles.css";

const SEVERITIES = ["Critical", "High", "Medium", "Low"];
const numberFormat = new Intl.NumberFormat("en-US");

function Icon({ name, size = 18 }) {
  const common = {
    width: size,
    height: size,
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.7,
    strokeLinecap: "round",
    strokeLinejoin: "round",
    "aria-hidden": true,
  };
  if (name === "shield") {
    return <svg {...common}><path d="M12 3 20 6v5c0 5.2-3.3 8.6-8 10-4.7-1.4-8-4.8-8-10V6l8-3Z" /><path d="m8.7 12 2.1 2.1 4.6-4.6" /></svg>;
  }
  if (name === "search") {
    return <svg {...common}><circle cx="10.8" cy="10.8" r="6.8" /><path d="m16 16 4.5 4.5" /></svg>;
  }
  if (name === "arrow") {
    return <svg {...common}><path d="M5 12h14" /><path d="m13 6 6 6-6 6" /></svg>;
  }
  if (name === "pulse") {
    return <svg {...common}><path d="M3 12h4l2.3-6 4.4 12 2.3-6H21" /></svg>;
  }
  if (name === "alert") {
    return <svg {...common}><path d="m12 3 9 16H3l9-16Z" /><path d="M12 9v4" /><path d="M12 16h.01" /></svg>;
  }
  return <svg {...common}><circle cx="12" cy="12" r="8.5" /><path d="M12 8v4l2.7 1.8" /></svg>;
}

function SeverityBadge({ severity }) {
  const safeSeverity = SEVERITIES.includes(severity) ? severity : "Low";
  return <span className={`scr-severity scr-severity-${safeSeverity.toLowerCase()}`}>{safeSeverity}</span>;
}

function ScoreTrace({ values }) {
  const points = useMemo(() => {
    const finite = values.filter((value) => Number.isFinite(Number(value))).map(Number);
    if (!finite.length) return "";
    const min = Math.min(...finite);
    const max = Math.max(...finite);
    const spread = max - min || 1;
    const width = 680;
    const height = 104;
    const inset = 7;
    return finite.map((value, index) => {
      const x = inset + (index / Math.max(finite.length - 1, 1)) * (width - inset * 2);
      const y = height - inset - ((value - min) / spread) * (height - inset * 2);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    }).join(" ");
  }, [values]);

  const lastPoint = points.split(" ").at(-1) || "0,0";
  const [lastX, lastY] = lastPoint.split(",");
  return (
    <div className="scr-trace-wrap">
      <div className="scr-trace-heading">
        <span><Icon name="pulse" size={16} /> Top alert score profile</span>
        <span className="scr-trace-context">Ranked anomaly outputs · uploaded dataset</span>
      </div>
      <svg className="scr-trace" viewBox="0 0 680 104" role="img" aria-label="Anomaly scores for the highest-ranked flagged records, ordered by rank">
        <defs>
          <linearGradient id="scr-trace-line" x1="0" x2="1" y1="0" y2="0">
            <stop offset="0%" stopColor="#39d5ff" />
            <stop offset="62%" stopColor="#5b9bff" />
            <stop offset="100%" stopColor="#b06bff" />
          </linearGradient>
          <linearGradient id="scr-trace-fill" x1="0" x2="0" y1="0" y2="1">
            <stop offset="0%" stopColor="#39d5ff" stopOpacity=".19" />
            <stop offset="100%" stopColor="#39d5ff" stopOpacity="0" />
          </linearGradient>
        </defs>
        {[24, 52, 80].map((y) => <line key={y} x1="0" x2="680" y1={y} y2={y} className="scr-trace-grid" />)}
        {points && <>
          <polygon points={`7,104 ${points} 673,104`} fill="url(#scr-trace-fill)" />
          <polyline points={points} fill="none" stroke="url(#scr-trace-line)" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
          <circle cx={lastX} cy={lastY} r="4.5" className="scr-trace-end" />
        </>}
      </svg>
      <div className="scr-trace-axis"><span>Highest-ranked record</span><span>Relative score range</span><span>Lower-ranked record</span></div>
    </div>
  );
}

function formatAxisValue(value) {
  const magnitude = Math.abs(value);
  if (magnitude >= 1000) return new Intl.NumberFormat("en-US", { notation: "compact", maximumSignificantDigits: 3 }).format(value);
  if (magnitude > 0 && magnitude < 0.01) return value.toExponential(1);
  return Number(value).toLocaleString("en-US", { maximumFractionDigits: 2 });
}

function ScatterPlot({ data, onSelect, selectedId }) {
  const rawPoints = Array.isArray(data.scatterPoints) ? data.scatterPoints : [];
  const logScale = Boolean(data.scatterLogScale);
  const points = rawPoints.filter((point) => Number.isFinite(Number(point.plotX))
    && Number.isFinite(Number(point.plotY))
    && (!logScale || (Number(point.plotX) >= 0 && Number(point.plotY) >= 0)));
  if (!points.length) {
    return <div className="scr-scatter-empty">No numeric values are available for this scatter plot.</div>;
  }

  const bounds = (key) => {
    const values = points.map((point) => Number(point[key]));
    const transform = logScale ? (value) => Math.log10(1 + value) : (value) => value;
    const transformed = values.map(transform);
    const minimum = Math.min(...transformed);
    const maximum = Math.max(...transformed);
    return { minimum, maximum: maximum === minimum ? minimum + 1 : maximum, transform, inverse: logScale ? (value) => (10 ** value) - 1 : (value) => value };
  };
  const xBounds = bounds("plotX");
  const yBounds = bounds("plotY");
  const left = 58;
  const top = 12;
  const plotWidth = 590;
  const plotHeight = 124;
  const xPosition = (value) => left + ((xBounds.transform(Number(value)) - xBounds.minimum) / (xBounds.maximum - xBounds.minimum)) * plotWidth;
  const yPosition = (value) => top + plotHeight - ((yBounds.transform(Number(value)) - yBounds.minimum) / (yBounds.maximum - yBounds.minimum)) * plotHeight;
  const ticks = [0, 0.5, 1];
  const colors = { Critical: "#ff4168", High: "#ff8a43", Medium: "#facc15", Low: "#38bdf8" };

  return (
    <div className="scr-scatter-wrap">
      <div className="scr-trace-heading">
        <span><Icon name="pulse" size={16} /> Traffic feature scatter</span>
        <span className="scr-trace-context">{points.length} flagged records · select a point to inspect</span>
      </div>
      <svg className="scr-scatter" viewBox="0 0 680 190" role="img" aria-label={`Scatter plot of ${data.scatterXAxis} against ${data.scatterYAxis}`}>
        {ticks.map((fraction) => {
          const y = top + plotHeight - fraction * plotHeight;
          const value = yBounds.inverse(yBounds.minimum + fraction * (yBounds.maximum - yBounds.minimum));
          return <g key={`y-${fraction}`}><line x1={left} x2={left + plotWidth} y1={y} y2={y} className="scr-scatter-grid" /><text x={left - 8} y={y + 3} textAnchor="end" className="scr-scatter-tick">{formatAxisValue(value)}</text></g>;
        })}
        {ticks.map((fraction) => {
          const x = left + fraction * plotWidth;
          const value = xBounds.inverse(xBounds.minimum + fraction * (xBounds.maximum - xBounds.minimum));
          return <g key={`x-${fraction}`}><line x1={x} x2={x} y1={top} y2={top + plotHeight} className="scr-scatter-grid scr-scatter-grid-vertical" /><text x={x} y={top + plotHeight + 15} textAnchor="middle" className="scr-scatter-tick">{formatAxisValue(value)}</text></g>;
        })}
        <line x1={left} x2={left + plotWidth} y1={top + plotHeight} y2={top + plotHeight} className="scr-scatter-axis" />
        <line x1={left} x2={left} y1={top} y2={top + plotHeight} className="scr-scatter-axis" />
        {points.map((point) => {
          const selected = String(point.id) === String(selectedId);
          const radius = selected ? 5 : 3.6;
          return <circle
            key={String(point.id)}
            cx={xPosition(point.plotX)}
            cy={yPosition(point.plotY)}
            r={radius}
            fill={colors[point.severity] || colors.Low}
            className={`scr-scatter-point${selected ? " is-selected" : ""}`}
            role="button"
            tabIndex="0"
            aria-label={`${point.severity} ${point.eventType || "anomaly"}; ${data.scatterXAxis} ${formatAxisValue(Number(point.plotX))}; ${data.scatterYAxis} ${formatAxisValue(Number(point.plotY))}`}
            onClick={() => onSelect(point.id)}
            onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); onSelect(point.id); } }}
          ><title>{`${point.eventType || "Anomaly"} · ${point.severity} · ${formatAxisValue(Number(point.plotX))} × ${formatAxisValue(Number(point.plotY))}`}</title></circle>;
        })}
        <text x={left + plotWidth / 2} y="181" textAnchor="middle" className="scr-scatter-axis-label">{data.scatterXAxis}{logScale ? " · log scale" : ""}</text>
        <text x="13" y={top + plotHeight / 2} textAnchor="middle" className="scr-scatter-axis-label" transform={`rotate(-90 13 ${top + plotHeight / 2})`}>{data.scatterYAxis}{logScale ? " · log scale" : ""}</text>
      </svg>
      <div className="scr-scatter-legend" aria-label="Severity legend">
        {["Critical", "High", "Medium", "Low"].map((name) => <span key={name}><i style={{ background: colors[name] }} />{name}</span>)}
      </div>
    </div>
  );
}

function PriorityAlert({ event, onAcknowledge, onInvestigate }) {
  if (!event) return null;
  const critical = event.severity === "Critical";
  return (
    <div className="scr-alert-overlay">
      <div className={`scr-alert-card${critical ? " is-critical" : " is-high"}`} role="alertdialog" aria-modal="true" aria-labelledby="scr-alert-title" aria-describedby="scr-alert-description">
        <div className="scr-alert-kicker"><span className="scr-alert-pulse" /><span>PRIORITY THREAT REVIEW</span><SeverityBadge severity={event.severity} /></div>
        <div className="scr-alert-icon"><Icon name="alert" size={25} /></div>
        <h3 id="scr-alert-title">{critical ? "Critical threat signal" : "High-priority threat signal"}</h3>
        <p id="scr-alert-description">The uploaded dataset contains a {event.severity.toLowerCase()}-severity model finding. Review the record and surrounding telemetry before taking action.</p>
        <div className="scr-alert-event">
          <strong>{event.eventType || "Unclassified anomaly"}</strong>
          <span>{event.sourceIp || "Source unavailable"}<span aria-hidden="true"> → </span>{event.destinationIp || "Destination unavailable"}</span>
          <small>{event.timestamp || "Dataset timestamp unavailable"} · score {Number(event.score).toFixed(4)}</small>
        </div>
        <div className="scr-alert-actions">
          <button type="button" className="scr-alert-ack" onClick={onAcknowledge}>Acknowledge</button>
          <button type="button" className="scr-alert-investigate" onClick={() => onInvestigate(event)}>Investigate <Icon name="arrow" size={15} /></button>
        </div>
        <div className="scr-alert-footnote">Dataset analysis · not a live alert · severity is a relative model ranking</div>
      </div>
    </div>
  );
}

function Metric({ label, value, tone, detail }) {
  return (
    <div className={`scr-metric scr-metric-${tone}`}>
      <div className="scr-metric-label">{label}</div>
      <div className="scr-metric-value">{value}</div>
      <div className="scr-metric-detail">{detail}</div>
    </div>
  );
}

function EventRow({ event, selected, onSelect }) {
  return (
    <button type="button" className={`scr-event-row${selected ? " is-selected" : ""}`} onClick={onSelect} aria-pressed={selected}>
      <span className={`scr-event-marker scr-marker-${String(event.severity).toLowerCase()}`} />
      <span className="scr-event-main">
        <span className="scr-event-title">{event.eventType || "Unclassified anomaly"}</span>
        <span className="scr-event-address">{event.sourceIp || "Source unavailable"}<span aria-hidden="true"> → </span>{event.destinationIp || "Destination unavailable"}</span>
      </span>
      <span className="scr-event-score">{Number(event.score).toFixed(4)}</span>
      <SeverityBadge severity={event.severity} />
    </button>
  );
}

function DetailField({ label, value }) {
  return (
    <div className="scr-detail-field">
      <span>{label}</span>
      <strong title={value || "Not provided by dataset"}>{value || "Not provided by dataset"}</strong>
    </div>
  );
}

function ThreatConsole({ data, onInvestigate }) {
  const events = Array.isArray(data.events) ? data.events : [];
  const priorityAlert = events.find((event) => event.severity === "Critical" || event.severity === "High") || null;
  const alertKey = priorityAlert ? `${data.snapshotId || "dataset"}:${priorityAlert.id}:${priorityAlert.score}` : "";
  const [severity, setSeverity] = useState("All");
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState(events[0]?.id ?? null);
  const [sortBy, setSortBy] = useState("score");
  const [alertOpen, setAlertOpen] = useState(false);

  useEffect(() => {
    if (!alertKey) {
      setAlertOpen(false);
      return;
    }
    let wasAcknowledged = false;
    try { wasAcknowledged = window.sessionStorage.getItem(`soc-alert:${alertKey}`) === "acknowledged"; } catch (_) { /* Storage may be unavailable in a restricted browser. */ }
    setAlertOpen(!wasAcknowledged);
  }, [alertKey]);

  const filtered = useMemo(() => {
    const matchingEvents = filterThreatEvents(events, severity, query);
    return sortThreatEvents(matchingEvents, sortBy);
  }, [events, severity, query, sortBy]);

  useEffect(() => {
    if (!filtered.some((event) => event.id === selectedId)) setSelectedId(filtered[0]?.id ?? null);
  }, [filtered, selectedId]);

  const selected = filtered.find((event) => event.id === selectedId) || filtered[0] || null;
  const counts = data.severityCounts || {};
  const filters = ["All", ...SEVERITIES];
  const scopedCount = severity === "All" ? Number(data.suspiciousCount || 0) : Number(counts[severity] || 0);
  const selectedScore = selected ? Number(selected.score) : null;
  const selectedPercentile = selected ? Number(selected.percentile) : null;
  const acknowledgeAlert = () => {
    try { window.sessionStorage.setItem(`soc-alert:${alertKey}`, "acknowledged"); } catch (_) { /* Keep the current acknowledgement for this render. */ }
    setAlertOpen(false);
  };
  const investigateEvent = (event) => {
    setAlertOpen(false);
    onInvestigate(event);
  };

  return (
    <section className="scr-console" aria-label="Interactive threat operations console">
      <header className="scr-console-header">
        <div className="scr-brand-mark"><Icon name="shield" size={25} /></div>
        <div className="scr-heading-copy">
          <div className="scr-eyebrow">SECURITY OPERATIONS CENTER <span> / </span> ANALYST WORKSPACE</div>
          <h2>Threat operations console</h2>
          <p>{data.modelName || "Anomaly detector"} · prioritize scored network events for analyst review.</p>
        </div>
        <div className="scr-dataset-pill"><span className="scr-status-dot" /> DATASET SNAPSHOT <small>NOT LIVE</small></div>
      </header>

      <div className="scr-metrics">
        <Metric label="Scored records" value={numberFormat.format(data.totalRecords || 0)} tone="cyan" detail="Uploaded dataset snapshot" />
        <Metric label="Flagged events" value={numberFormat.format(data.suspiciousCount || 0)} tone="blue" detail="Model review candidates" />
        <Metric label="Critical priority" value={numberFormat.format(counts.Critical || 0)} tone="critical" detail="Top relative score band" />
        <Metric label="Held-out accuracy" value={data.accuracy || "Unavailable"} tone="high" detail="Only from supervised evaluation" />
      </div>

      <div className="scr-console-grid">
        <div className="scr-panel scr-queue-panel">
          <ScoreTrace values={Array.isArray(data.trendScores) ? data.trendScores : []} />
          <ScatterPlot data={data} selectedId={selected?.id} onSelect={setSelectedId} />
          <div className="scr-queue-toolbar">
            <div className="scr-toolbar-title"><span>Priority queue</span><span className="scr-result-count">{numberFormat.format(filtered.length)} shown · {numberFormat.format(scopedCount)} total</span></div>
            <label className="scr-search">
              <Icon name="search" size={16} />
              <input aria-label="Search threat queue" value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search IP or event type" />
              {query && <button type="button" aria-label="Clear search" onClick={() => setQuery("")}>×</button>}
            </label>
          </div>

          <div className="scr-filter-row" role="group" aria-label="Filter by severity">
            {filters.map((filter) => (
              <button key={filter} type="button" className={`scr-filter${severity === filter ? " is-active" : ""} ${filter !== "All" ? `filter-${filter.toLowerCase()}` : ""}`} onClick={() => setSeverity(filter)} aria-pressed={severity === filter}>
                {filter}<span>{filter === "All" ? numberFormat.format(data.suspiciousCount || 0) : numberFormat.format(counts[filter] || 0)}</span>
              </button>
            ))}
            <button type="button" className="scr-sort-control" onClick={() => { setSortBy((current) => current === "score" ? "severity" : "score"); setSelectedId(null); }} aria-label={`Sort by ${sortBy === "score" ? "severity" : "anomaly score"}`}>
              Sort: {sortBy === "score" ? "Score" : "Severity"}
            </button>
          </div>

          <div className="scr-event-list" role="list" aria-label="Flagged event list">
            {filtered.length ? filtered.map((event) => (
              <EventRow key={event.id} event={event} selected={selected?.id === event.id} onSelect={() => setSelectedId(event.id)} />
            )) : (
              <div className="scr-empty"><Icon name="search" size={20} /><strong>No matching events</strong><span>Try another severity or search term.</span></div>
            )}
          </div>
          {data.eventsTruncated && <div className="scr-list-footnote">The queue loads up to 60 highest-ranked records for each severity (240 maximum) to keep large datasets responsive. Use the severity filters to review each tier; the counts show the full dataset totals.</div>}
        </div>

        <aside className="scr-panel scr-detail-panel" aria-label="Selected threat details">
          {selected ? <>
            <div className="scr-detail-topline"><span>SELECTED SIGNAL</span><SeverityBadge severity={selected.severity} /></div>
            <h3>{selected.eventType || "Unclassified anomaly"}</h3>
            <p className="scr-detail-subtitle">Record {selected.id} · detection candidate</p>
            <div className="scr-score-block">
              <span>ANOMALY SCORE</span>
              <strong>{selectedScore !== null && Number.isFinite(selectedScore) ? selectedScore.toFixed(6) : "Not available"}</strong>
              <div className="scr-score-rail"><span style={{ width: `${Math.max(5, Math.min(100, selectedPercentile || 0))}%` }} /></div>
              <small>{selectedPercentile !== null && Number.isFinite(selectedPercentile) ? `Relative rank ${selectedPercentile.toFixed(1)}th percentile within dataset` : "Score is a model output, not an attack probability"}</small>
            </div>
            <div className="scr-detail-fields">
              <DetailField label="Source IP" value={selected.sourceIp} />
              <DetailField label="Destination IP" value={selected.destinationIp} />
              <DetailField label="Dataset time" value={selected.timestamp} />
              <DetailField label="Event label" value={selected.eventType} />
            </div>
            <div className="scr-analyst-note"><span className="scr-note-mark">i</span><span>The model marked this record as unusual. Review the source event and surrounding telemetry before drawing conclusions.</span></div>
            <button type="button" className="scr-investigate-button" onClick={() => investigateEvent(selected)}>
              Open investigation <Icon name="arrow" size={16} />
            </button>
          </> : <div className="scr-empty scr-detail-empty"><Icon name="pulse" size={22} /><strong>Queue is clear</strong><span>No flagged records match the current filters.</span></div>}
        </aside>
      </div>
      <footer className="scr-console-footer"><span>MODEL OUTPUT · ANALYST REVIEW REQUIRED</span><span>Severity is relative to this dataset and does not confirm attack impact.</span></footer>
      {alertOpen && <PriorityAlert event={priorityAlert} onAcknowledge={acknowledgeAlert} onInvestigate={investigateEvent} />}
    </section>
  );
}

const roots = new WeakMap();

export default function mountSocControlRoom(component) {
  const host = component.parentElement;
  if (!host) return undefined;

  const mountPoint = host.querySelector("[data-soc-control-room-root]") || host;
  let mounted = roots.get(host);
  if (!mounted) {
    mounted = { root: createRoot(mountPoint) };
    roots.set(host, mounted);
  }

  mounted.root.render(
    <ThreatConsole
      data={component.data || {}}
      onInvestigate={(event) => component.setTriggerValue("investigate", { recordId: event.id, severity: event.severity })}
    />
  );

  return () => {
    const current = roots.get(host);
    if (current) {
      current.root.unmount();
      roots.delete(host);
    }
  };
}
