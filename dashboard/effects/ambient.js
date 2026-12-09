// Global ambient particle layer for the dashboard (one canvas, one loop).
//
// Mounted by dashboard/effects/__init__.py as a Streamlit Components v2 module. Streamlit
// calls the default export on every rerun; the engine is a page-level singleton,
// so reruns only refresh it. It never touches the app's DOM except to add one
// fixed, pointer-events:none canvas behind everything (z-index -1 under body).
//
// Tokens (colours, density, speed) come from CSS custom properties defined in
// dashboard/effects/effects.css, so the look is tuned in one place.
//
// Performance rules:
// - particles are drawn from pre-rendered glow sprites (no per-frame shadowBlur)
// - device pixel ratio capped at 1.5
// - the loop stops while the tab is hidden, and under prefers-reduced-motion
//   a single static frame is drawn instead
// - density follows viewport area and drops on small or touch screens
// - resize handling is debounced; particle objects are reused, never re-created per frame

export const ENGINE_VERSION = 1;
const GLOBAL_KEY = "__athAmbientFx";
const CANVAS_ID = "ath-fx-canvas";

// Three depth layers: far = tiny and dim, mid = cyan/blue drifting, near = rare large glows.
export const LAYERS = {
  far: { size: [0.6, 1.4], alpha: [0.12, 0.32], speed: [3, 7], glow: 2.5 },
  mid: { size: [1.2, 2.4], alpha: [0.25, 0.55], speed: [6, 14], glow: 4 },
  near: { size: [2.6, 4.2], alpha: [0.18, 0.4], speed: [4, 9], glow: 7 },
};

/** Particle counts per layer for a viewport. Pure, so it is unit-tested. */
export function particleBudget(width, height, { density = 1, compact = false, reducedMotion = false } = {}) {
  const area = Math.max(0, width) * Math.max(0, height);
  let scale = Math.min(area / (1440 * 900), 1.6) * Math.max(0, density);
  if (compact) scale *= 0.7;
  if (reducedMotion) scale *= 0.5; // a calmer static field
  return {
    far: Math.round(46 * scale),
    mid: Math.round(22 * scale),
    near: Math.round(4 * scale),
  };
}

const between = (random, [low, high]) => low + random() * (high - low);

/** One particle for a layer. ``random`` is injectable for tests. */
export function makeParticle(layerName, width, height, palette, random = Math.random) {
  const layer = LAYERS[layerName];
  const heading = random() * Math.PI * 2;
  const speed = between(random, layer.speed);
  // Mostly cyan and blue; violet is an occasional accent.
  const pick = random();
  const colour = pick < 0.08 ? palette.violet : pick < 0.55 ? palette.cyan : palette.blue;
  return {
    layer: layerName,
    x: random() * width,
    y: random() * height,
    vx: Math.cos(heading) * speed,
    vy: Math.sin(heading) * speed - 2, // slight upward drift
    size: between(random, layer.size),
    alpha: between(random, layer.alpha),
    colour,
    // Curved paths and fading: each particle has its own slow phase.
    curve: between(random, [0.05, 0.2]) * (random() < 0.5 ? -1 : 1),
    phase: random() * Math.PI * 2,
    twinkle: between(random, [0.15, 0.4]),
  };
}

/** Advance a particle by ``dt`` seconds; wraps at the edges. Pure apart from mutating ``p``. */
export function stepParticle(p, dt, width, height, time) {
  const swirl = Math.sin(time * p.curve + p.phase);
  p.x += (p.vx + swirl * 4) * dt;
  p.y += (p.vy + Math.cos(time * p.curve + p.phase) * 3) * dt;
  const margin = 12;
  if (p.x < -margin) p.x = width + margin;
  else if (p.x > width + margin) p.x = -margin;
  if (p.y < -margin) p.y = height + margin;
  else if (p.y > height + margin) p.y = -margin;
  return p;
}

/** Opacity at ``time``: a slow fade in and out around the base alpha. */
export function particleOpacity(p, time) {
  return p.alpha * (0.55 + 0.45 * Math.sin(time * p.twinkle + p.phase));
}

function readTokens(root) {
  const style = getComputedStyle(root);
  const token = (name, fallback) => style.getPropertyValue(name).trim() || fallback;
  return {
    palette: {
      cyan: token("--fx-particle-cyan", "0, 217, 255"),
      blue: token("--fx-particle-blue", "57, 123, 255"),
      violet: token("--fx-particle-violet", "155, 109, 255"),
    },
    density: parseFloat(token("--fx-particle-density", "1")) || 0,
    linkDistance: parseFloat(token("--fx-link-distance", "120")) || 0,
    linkAlpha: parseFloat(token("--fx-link-alpha", "0.08")) || 0,
  };
}

function makeSprite(rgb, glow) {
  // Soft radial glow drawn once per colour and layer, then reused with drawImage.
  const radius = Math.ceil(glow * 4);
  const sprite = document.createElement("canvas");
  sprite.width = sprite.height = radius * 2;
  const ctx = sprite.getContext("2d");
  const gradient = ctx.createRadialGradient(radius, radius, 0, radius, radius, radius);
  gradient.addColorStop(0, `rgba(${rgb}, 1)`);
  gradient.addColorStop(0.18, `rgba(${rgb}, 0.85)`);
  gradient.addColorStop(0.45, `rgba(${rgb}, 0.22)`);
  gradient.addColorStop(1, `rgba(${rgb}, 0)`);
  ctx.fillStyle = gradient;
  ctx.fillRect(0, 0, radius * 2, radius * 2);
  return sprite;
}

function createEngine(win) {
  const doc = win.document;
  const canvas = doc.getElementById(CANVAS_ID) || doc.createElement("canvas");
  canvas.id = CANVAS_ID;
  canvas.setAttribute("aria-hidden", "true");
  if (!canvas.isConnected) doc.body.appendChild(canvas);
  const ctx = canvas.getContext("2d", { alpha: true });
  const motionQuery = win.matchMedia("(prefers-reduced-motion: reduce)");
  const coarseQuery = win.matchMedia("(pointer: coarse)");

  let tokens = readTokens(doc.documentElement);
  let sprites = {};
  let particles = [];
  let mids = [];
  let width = 0;
  let height = 0;
  let frame = 0;
  let lastTime = 0;
  let resizeTimer = 0;
  let running = false;

  function buildSprites() {
    sprites = {};
    for (const [name, layer] of Object.entries(LAYERS)) {
      for (const rgb of Object.values(tokens.palette)) sprites[`${name}|${rgb}`] = makeSprite(rgb, layer.glow);
    }
  }

  function populate() {
    const budget = particleBudget(width, height, {
      density: tokens.density,
      compact: width < 700 || coarseQuery.matches,
      reducedMotion: motionQuery.matches,
    });
    particles = [];
    for (const name of ["far", "mid", "near"]) {
      for (let i = 0; i < budget[name]; i += 1) particles.push(makeParticle(name, width, height, tokens.palette));
    }
    mids = particles.filter((p) => p.layer === "mid");
  }

  function resize() {
    const ratio = Math.min(win.devicePixelRatio || 1, 1.5);
    width = win.innerWidth;
    height = win.innerHeight;
    canvas.width = Math.round(width * ratio);
    canvas.height = Math.round(height * ratio);
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    populate();
  }

  function draw(time) {
    ctx.clearRect(0, 0, width, height);
    const linkDistance = width < 700 ? 0 : tokens.linkDistance;
    if (linkDistance && tokens.linkAlpha) {
      // Faint links between nearby mid-layer particles only (small n, O(n^2) is cheap).
      ctx.lineWidth = 0.6;
      for (let i = 0; i < mids.length; i += 1) {
        for (let j = i + 1; j < mids.length; j += 1) {
          const dx = mids[i].x - mids[j].x;
          const dy = mids[i].y - mids[j].y;
          const distance = Math.hypot(dx, dy);
          if (distance < linkDistance) {
            ctx.strokeStyle = `rgba(${tokens.palette.cyan}, ${(tokens.linkAlpha * (1 - distance / linkDistance)).toFixed(3)})`;
            ctx.beginPath();
            ctx.moveTo(mids[i].x, mids[i].y);
            ctx.lineTo(mids[j].x, mids[j].y);
            ctx.stroke();
          }
        }
      }
    }
    for (const p of particles) {
      const sprite = sprites[`${p.layer}|${p.colour}`];
      const size = p.size * LAYERS[p.layer].glow * 2;
      ctx.globalAlpha = Math.max(0, particleOpacity(p, time));
      ctx.drawImage(sprite, p.x - size / 2, p.y - size / 2, size, size);
    }
    ctx.globalAlpha = 1;
  }

  function tick(now) {
    if (!running) return;
    const seconds = now / 1000;
    const dt = Math.min(seconds - (lastTime || seconds), 0.05); // no jumps after a stall
    lastTime = seconds;
    for (const p of particles) stepParticle(p, dt, width, height, seconds);
    draw(seconds);
    frame = win.requestAnimationFrame(tick);
  }

  function start() {
    if (running || doc.hidden || motionQuery.matches || !tokens.density) {
      if (!running) draw(win.performance.now() / 1000); // static frame
      return;
    }
    running = true;
    lastTime = 0;
    frame = win.requestAnimationFrame(tick);
  }

  function stop() {
    running = false;
    win.cancelAnimationFrame(frame);
  }

  function onResize() {
    win.clearTimeout(resizeTimer);
    resizeTimer = win.setTimeout(() => { resize(); if (!running) draw(win.performance.now() / 1000); }, 150);
  }
  function onVisibility() { if (doc.hidden) stop(); else start(); }
  function onMotion() { stop(); populate(); start(); }

  win.addEventListener("resize", onResize, { passive: true });
  doc.addEventListener("visibilitychange", onVisibility);
  motionQuery.addEventListener("change", onMotion);

  buildSprites();
  resize();
  start();

  return {
    version: ENGINE_VERSION,
    refresh() {
      // Re-read tokens (theme edits) and make sure the canvas is still attached.
      if (!canvas.isConnected) doc.body.appendChild(canvas);
      const next = readTokens(doc.documentElement);
      if (JSON.stringify(next) !== JSON.stringify(tokens)) {
        tokens = next;
        buildSprites();
        populate();
      }
      start();
    },
    destroy() {
      stop();
      win.clearTimeout(resizeTimer);
      win.removeEventListener("resize", onResize);
      doc.removeEventListener("visibilitychange", onVisibility);
      motionQuery.removeEventListener("change", onMotion);
      canvas.remove();
    },
    stats: () => ({ particles: particles.length, running, width, height }),
  };
}

/** Create the page's engine once; later calls refresh it. Returns the engine. */
export function ensureAmbientEngine(win = globalThis.window) {
  if (!win || !win.document || !win.document.body) return null;
  const existing = win[GLOBAL_KEY];
  if (existing && existing.version === ENGINE_VERSION) {
    existing.refresh();
    return existing;
  }
  if (existing) existing.destroy(); // an older build after a redeploy
  win[GLOBAL_KEY] = createEngine(win);
  return win[GLOBAL_KEY];
}

// Streamlit Components v2 entry point. The layer outlives reruns on purpose, so
// the returned cleanup does nothing; the singleton prevents duplicate loops.
export default function mountAmbientLayer() {
  ensureAmbientEngine();
  return () => {};
}
