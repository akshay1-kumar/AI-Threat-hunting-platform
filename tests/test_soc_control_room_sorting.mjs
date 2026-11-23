import assert from "node:assert/strict";
import test from "node:test";

import { filterThreatEvents, sortThreatEvents } from "../dashboard/components/soc_control_room/src/threatSorting.js";

const sampleEvents = [
  { id: "low", severity: "low", score: 0.05, eventType: "Low sample", sourceIp: "192.0.2.4" },
  { id: "high", severity: "High", score: 0.15, eventType: "High sample", sourceIp: "192.0.2.2" },
  { id: "critical", severity: "Critical", score: 0.2, eventType: "Critical sample", sourceIp: "192.0.2.1" },
  { id: "medium", severity: "Medium", score: 0.1, eventType: "Medium sample", sourceIp: "192.0.2.3" },
];

test("priority sort keeps every event and places strongest score first", () => {
  const sorted = sortThreatEvents(sampleEvents, "score");
  assert.deepEqual(sorted.map((event) => event.id), ["critical", "high", "medium", "low"]);
  assert.equal(sorted.length, sampleEvents.length);
  assert.deepEqual(sampleEvents.map((event) => event.id), ["low", "high", "critical", "medium"]);
});

test("severity sort is case-insensitive and uses score to break ties", () => {
  const sorted = sortThreatEvents(sampleEvents, "severity");
  assert.deepEqual(sorted.map((event) => event.id), ["critical", "high", "medium", "low"]);
  assert.equal(sorted.length, sampleEvents.length);
});

test("missing scores remain visible at the end with stable ordering", () => {
  const events = [
    { id: "missing-a", severity: "Low", score: null },
    { id: "scored", severity: "Low", score: 0.2 },
    { id: "missing-b", severity: "Low", score: "not a number" },
  ];
  assert.deepEqual(sortThreatEvents(events).map((event) => event.id), ["scored", "missing-a", "missing-b"]);
  assert.deepEqual(sortThreatEvents(null), []);
});

test("severity and search filters retain matching results regardless of severity case", () => {
  const filtered = filterThreatEvents(sampleEvents, "critical", "192.0.2.1");
  assert.deepEqual(filtered.map((event) => event.id), ["critical"]);
  assert.deepEqual(filterThreatEvents(sampleEvents, "All", "High sample").map((event) => event.id), ["high"]);
  assert.equal(filterThreatEvents(sampleEvents, "Critical", "no-match").length, 0);
  assert.equal(sampleEvents.length, 4);
});
