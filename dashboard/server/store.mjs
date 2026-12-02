// JSON files for the web server, cached by mtime so the collector's writes show up without a restart.
// Updates to one file are serialized so two requests can't lose each other's change.
import { stat } from 'node:fs/promises';
import { readJson, writeJson } from '../../src/state.mjs';

export class JsonFile {
  constructor(path, fallback) {
    this.path = path;
    this.fallback = fallback;
    this.value = undefined;
    this.key = null;
    this.chain = Promise.resolve();
  }
  async get() {
    let st;
    try {
      st = await stat(this.path);
    } catch (e) {
      if (e.code !== 'ENOENT') throw e;
      this.value = undefined;
      return structuredClone(this.fallback);
    }
    const key = `${st.mtimeMs}:${st.size}`;
    if (this.value === undefined || key !== this.key) {
      this.value = await readJson(this.path, this.fallback);
      this.key = key;
    }
    return this.value;
  }
  async set(v) {
    await writeJson(this.path, v);
    this.value = v;
    const st = await stat(this.path);
    this.key = `${st.mtimeMs}:${st.size}`;
    return v;
  }
  /** fn gets a copy to change; whatever it returns (or the copy) is written. */
  update(fn) {
    const run = this.chain.then(async () => {
      const draft = structuredClone(await this.get());
      const next = (await fn(draft)) ?? draft;
      return this.set(next);
    });
    this.chain = run.catch(() => {});
    return run;
  }
}
