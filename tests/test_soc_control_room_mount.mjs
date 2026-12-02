import assert from "node:assert/strict";
import test from "node:test";

import { createMountRegistry } from "../dashboard/components/soc_control_room/src/mountRegistry.js";

function fakeRootFactory() {
  const created = [];
  const createRoot = (mountPoint) => {
    const root = { mountPoint, rendered: [], unmounted: false, unmount() { this.unmounted = true; } };
    created.push(root);
    return root;
  };
  return { created, createRoot };
}

test("stale cleanup from a superseded data update does not unmount the newer render", () => {
  const { created, createRoot } = fakeRootFactory();
  const mount = createMountRegistry(createRoot);
  const host = {};

  const staleCleanup = mount(host, "root", (root) => root.rendered.push("first data"));
  const latestCleanup = mount(host, "root", (root) => root.rendered.push("second data"));

  // Streamlit can run the superseded call's cleanup after the newer render.
  staleCleanup();
  assert.equal(created.length, 1);
  assert.equal(created[0].unmounted, false);
  assert.deepEqual(created[0].rendered, ["first data", "second data"]);

  // A later update must reuse the still-mounted root (filters/sort state kept).
  mount(host, "root", (root) => root.rendered.push("third data"));
  assert.equal(created.length, 1);

  latestCleanup();
  assert.equal(created[0].unmounted, false, "only the newest mount's cleanup may unmount");
});

test("the latest cleanup unmounts and a remount creates a fresh root", () => {
  const { created, createRoot } = fakeRootFactory();
  const mount = createMountRegistry(createRoot);
  const host = {};

  mount(host, "root", () => {});
  const latestCleanup = mount(host, "root", () => {});
  latestCleanup();
  assert.equal(created[0].unmounted, true);

  mount(host, "root", () => {});
  assert.equal(created.length, 2);
  assert.equal(created[1].unmounted, false);
});
