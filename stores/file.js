// File nullifier store. Local-first default: one JSON file, one record per nullifier id.
// No hosting, no chain. Can be shared (git, USB, IPFS pin) if you want others to read it.

import fs from 'node:fs/promises';
import path from 'node:path';

export function fileStore(file) {
  const abs = path.resolve(file);
  let writeChain = Promise.resolve();

  async function readAll() {
    try {
      const raw = await fs.readFile(abs, 'utf8');
      return JSON.parse(raw);
    } catch (err) {
      if (err.code === 'ENOENT') return {};
      throw err;
    }
  }

  async function writeAll(data) {
    await fs.mkdir(path.dirname(abs), { recursive: true });
    const tmp = `${abs}.${process.pid}.tmp`;
    await fs.writeFile(tmp, JSON.stringify(data, null, 2) + '\n');
    await fs.rename(tmp, abs); // atomic on same volume
  }

  return {
    kind: 'file',
    file: abs,
    async get(id) {
      const all = await readAll();
      return all[id] ?? null;
    },
    // Serialise writes so concurrent revokes don't clobber each other.
    put(id, record) {
      writeChain = writeChain.then(async () => {
        const all = await readAll();
        all[id] = { ...record };
        await writeAll(all);
      });
      return writeChain;
    },
    async has(id) {
      const all = await readAll();
      return id in all;
    },
  };
}
