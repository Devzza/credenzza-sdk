// Memory nullifier store. Local, ephemeral. Good for tests and single-process demos.

export function memoryStore(initial = {}) {
  const map = new Map(Object.entries(initial));
  return {
    kind: 'memory',
    async get(id) {
      return map.get(id) ?? null;
    },
    async put(id, record) {
      map.set(id, { ...record });
    },
    async has(id) {
      return map.has(id);
    },
  };
}
