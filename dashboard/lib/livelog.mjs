// Live event files: append-only JSON lines that the web server follows for the Live page.
// The collector and the watcher append (and rotate); the web server reads new lines with a Tailer.
import { appendFile, mkdir, open, rename, stat } from 'node:fs/promises';
import { dirname } from 'node:path';
import { StringDecoder } from 'node:string_decoder';

export const LIVE_MAX_BYTES = 2 * 1024 * 1024;

/** Append records as JSON lines. A file past maxBytes is renamed to <file>.1 first, so it never grows without bound. */
export async function appendLive(path, records, { maxBytes = LIVE_MAX_BYTES } = {}) {
  const list = (Array.isArray(records) ? records : [records]).filter(Boolean);
  if (!list.length) return;
  await mkdir(dirname(path), { recursive: true });
  const size = await stat(path).then(
    (s) => s.size,
    () => 0,
  );
  if (size > maxBytes) await rename(path, `${path}.1`).catch(() => {});
  await appendFile(path, list.map((r) => JSON.stringify(r)).join('\n') + '\n');
}

/**
 * One writer per process: appends land in the order they were made, and a failed write never throws
 * (the live view is a nice-to-have; it must not break the collector). await write.flush() before exiting.
 */
export function liveWriter(path, opts) {
  let chain = Promise.resolve();
  const write = (rec) => {
    chain = chain.then(() => appendLive(path, rec, opts)).catch(() => {});
    return chain;
  };
  write.flush = () => chain;
  return write;
}

const MAX_READ = 1024 * 1024;

/**
 * Follows a file the way `tail -F` does, by polling: new complete lines go to onLine. Survives the file being
 * missing, truncated or replaced (rotation). On the first look it starts backfillBytes from the end; a file that
 * shows up later is read from the start.
 */
export class Tailer {
  constructor(path, { backfillBytes = 0, onLine }) {
    this.path = path;
    this.backfill = backfillBytes;
    this.onLine = onLine;
    this.ino = null;
    this.pos = 0;
    this.looked = false;
    this.reset();
  }

  reset() {
    this.dec = new StringDecoder('utf8');
    this.buf = '';
    this.skipFirst = false;
  }

  /** Read whatever was added since the last call. Returns the number of lines delivered. */
  async poll() {
    let s;
    try {
      s = await stat(this.path);
    } catch {
      this.looked = true;
      this.ino = null;
      return 0;
    }
    if (this.ino == null) {
      this.pos = this.looked ? 0 : Math.max(0, s.size - this.backfill);
      this.reset();
      this.skipFirst = this.pos > 0; // we probably landed mid-line
    } else if (s.ino !== this.ino || s.size < this.pos) {
      this.pos = 0;
      this.reset();
    }
    this.ino = s.ino;
    this.looked = true;
    if (s.size <= this.pos) return 0;

    const len = Math.min(s.size - this.pos, MAX_READ);
    const b = Buffer.alloc(len);
    const fh = await open(this.path, 'r');
    let n = 0;
    try {
      ({ bytesRead: n } = await fh.read(b, 0, len, this.pos));
    } finally {
      await fh.close();
    }
    this.pos += n;
    const lines = (this.buf + this.dec.write(b.subarray(0, n))).split('\n');
    this.buf = lines.pop();
    if (this.skipFirst) {
      lines.shift();
      this.skipFirst = false;
    }
    let count = 0;
    for (const l of lines) {
      if (!l.trim()) continue;
      count++;
      try {
        this.onLine(l);
      } catch {
        /* one bad line must not stop the rest */
      }
    }
    return count;
  }
}
