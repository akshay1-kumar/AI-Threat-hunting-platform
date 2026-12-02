/**
 * Track one React root per Streamlit host element.
 *
 * Streamlit Components v2 calls the component function again on every data
 * update and may run the cleanup of a superseded call *after* a newer call has
 * already rendered into the same root. Each mount therefore records a
 * generation number, and only the cleanup belonging to the latest mount may
 * unmount the shared root. Without this, a stale cleanup blanked the console
 * (queue, filters, and sorting all disappeared) until the next rerun.
 */
export function createMountRegistry(createRoot) {
  const roots = new WeakMap();

  return function mount(host, mountPoint, renderInto) {
    let mounted = roots.get(host);
    if (!mounted) {
      mounted = { root: createRoot(mountPoint), generation: 0 };
      roots.set(host, mounted);
    }
    mounted.generation += 1;
    const generation = mounted.generation;
    renderInto(mounted.root);

    return () => {
      const current = roots.get(host);
      if (current === mounted && current.generation === generation) {
        current.root.unmount();
        roots.delete(host);
      }
    };
  };
}
