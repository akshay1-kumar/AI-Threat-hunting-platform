import assert from "node:assert/strict";
import test from "node:test";

import {
  LAYERS, ensureAmbientEngine, makeParticle, particleBudget, particleOpacity, stepParticle,
} from "../dashboard/effects/ambient.js";

const palette = { cyan: "0, 217, 255", blue: "57, 123, 255", violet: "155, 109, 255" };

function seeded(seed = 7) {
  let state = seed;
  return () => {
    state = (state * 1664525 + 1013904223) % 4294967296;
    return state / 4294967296;
  };
}

test("budget scales with area, drops on compact screens and is zero at density 0", () => {
  const desktop = particleBudget(1440, 900);
  assert.deepEqual(desktop, { far: 46, mid: 22, near: 4 });
  const phone = particleBudget(390, 844, { compact: true });
  const total = (b) => b.far + b.mid + b.near;
  assert.ok(total(phone) < total(desktop) / 5, JSON.stringify(phone));
  assert.equal(total(particleBudget(1440, 900, { density: 0 })), 0);
  assert.ok(total(particleBudget(1440, 900, { reducedMotion: true })) < total(desktop));
  // Huge screens are capped instead of growing without bound.
  assert.ok(total(particleBudget(7680, 4320)) <= Math.round(total(desktop) * 1.6) + 1);
});

test("layers keep depth: far particles are smallest, near ones largest", () => {
  const random = seeded();
  for (const name of Object.keys(LAYERS)) {
    for (let i = 0; i < 50; i += 1) {
      const p = makeParticle(name, 800, 600, palette, random);
      assert.ok(p.size >= LAYERS[name].size[0] && p.size <= LAYERS[name].size[1]);
      assert.ok(p.x >= 0 && p.x <= 800 && p.y >= 0 && p.y <= 600);
      assert.ok(Object.values(palette).includes(p.colour));
    }
  }
  assert.ok(LAYERS.far.size[1] < LAYERS.near.size[0]);
});

test("violet stays an occasional accent", () => {
  const random = seeded(11);
  const colours = Array.from({ length: 2000 }, () => makeParticle("mid", 10, 10, palette, random).colour);
  const violet = colours.filter((c) => c === palette.violet).length / colours.length;
  assert.ok(violet > 0.02 && violet < 0.15, String(violet));
});

test("particles drift slowly, wrap at the edges and fade within their base alpha", () => {
  const p = makeParticle("mid", 400, 300, palette, seeded(3));
  const start = { x: p.x, y: p.y };
  stepParticle(p, 1 / 60, 400, 300, 1);
  assert.ok(Math.hypot(p.x - start.x, p.y - start.y) < 1, "moves under a pixel per frame");
  p.x = 420;
  stepParticle(p, 0, 400, 300, 1);
  assert.ok(p.x < 0, "wrapped to the left edge");
  for (let t = 0; t < 60; t += 0.7) {
    const alpha = particleOpacity(p, t);
    assert.ok(alpha >= 0.1 * p.alpha - 1e-9 && alpha <= p.alpha + 1e-9);
  }
});

test("without a browser window the engine is a no-op", () => {
  assert.equal(ensureAmbientEngine(undefined), null);
  assert.equal(ensureAmbientEngine({}), null);
});
