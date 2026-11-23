const severityRank = new Map([
  ["critical", 0],
  ["high", 1],
  ["medium", 2],
  ["low", 3],
]);

function numericValue(value) {
  if (value === null || value === undefined || value === "") return null;
  const number = Number(value);
  return Number.isFinite(number) ? number : null;
}

function comparePriority(left, right) {
  const leftScore = numericValue(left.score);
  const rightScore = numericValue(right.score);
  if (leftScore === null && rightScore !== null) return 1;
  if (leftScore !== null && rightScore === null) return -1;
  if (leftScore !== null && rightScore !== null && leftScore !== rightScore) {
    return rightScore - leftScore;
  }
  return 0;
}

/** Filter searchable event fields without changing or mutating the source list. */
export function filterThreatEvents(events, severity = "All", query = "") {
  if (!Array.isArray(events)) return [];
  const selectedSeverity = String(severity || "All").toLowerCase();
  const normalizedQuery = String(query || "").trim().toLowerCase();

  return events.filter((event) => {
    const matchesSeverity = selectedSeverity === "all"
      || String(event.severity || "").toLowerCase() === selectedSeverity;
    const matchesQuery = !normalizedQuery || [event.eventType, event.sourceIp, event.destinationIp]
      .some((value) => String(value || "").toLowerCase().includes(normalizedQuery));
    return matchesSeverity && matchesQuery;
  });
}

/** Return a stable, sorted copy so filtering or sorting never removes queue rows. */
export function sortThreatEvents(events, sortBy = "score") {
  if (!Array.isArray(events)) return [];

  return events
    .map((event, index) => ({ event, index }))
    .sort((left, right) => {
      if (sortBy === "severity") {
        const leftRank = severityRank.get(String(left.event.severity || "").toLowerCase()) ?? 99;
        const rightRank = severityRank.get(String(right.event.severity || "").toLowerCase()) ?? 99;
        if (leftRank !== rightRank) return leftRank - rightRank;
      }
      return comparePriority(left.event, right.event) || left.index - right.index;
    })
    .map(({ event }) => event);
}
