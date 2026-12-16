// Nginx Proxy Manager's routes: which public domain is sent to which container.
// Reads the proxy host files NPM writes, plus the hand-written server blocks its custom http include pulls in.
// Only host names and upstream addresses are kept; nothing else from the files is stored.
import { readFile, readdir } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';

const MAX_INCLUDES = 40;

/** Strip # comments, keeping # inside quotes. */
function uncomment(line) {
  let q = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (q) {
      if (ch === q) q = null;
    } else if (ch === '"' || ch === "'") q = ch;
    else if (ch === '#') return line.slice(0, i);
  }
  return line;
}

/** "http://host:8080/x", "host:3000" or "host" -> { host, port }. */
function target(s) {
  const m = /^(?:[a-z]+:\/\/)?\[?([a-z0-9_.:-]*?[a-z0-9_.-])\]?(?::(\d+))?(?:\/.*)?$/i.exec(String(s).trim());
  if (!m || !m[1] || m[1].includes('$')) return null;
  return { to: m[1].toLowerCase(), port: m[2] ? Number(m[2]) : null };
}

/**
 * Server blocks in one nginx file -> [{ hosts, to, port }]. Only blocks that proxy somewhere count, so
 * redirect-only blocks (http -> https, www -> bare) are left out. NPM's own files name the upstream in
 * `set $server` / `set $port`; hand-written ones use proxy_pass, often through a variable.
 */
export function parseNginxRoutes(text) {
  const out = [];
  let depth = 0;
  let block = null;
  for (const raw of String(text).split('\n')) {
    const line = uncomment(raw);
    if (!block && depth === 0 && /^\s*server\s*\{/.test(line)) {
      block = { depth: 0, hosts: [], vars: {}, pass: null };
    }
    if (block) {
      const name = /^\s*server_name\s+([^;]+);/.exec(line);
      if (name) block.hosts.push(...name[1].trim().split(/\s+/));
      for (const m of line.matchAll(/\bset\s+\$([a-z0-9_]+)\s+("[^"]*"|'[^']*'|[^\s;]+)\s*;/gi)) block.vars[m[1]] = m[2].replace(/^["']|["']$/g, '');
      const pass = /\bproxy_pass\s+([^;\s]+)\s*;/.exec(line);
      if (pass && !block.pass) block.pass = pass[1];
    }
    for (const ch of line.replace(/"[^"]*"|'[^']*'/g, '')) {
      if (ch === '{') depth++;
      else if (ch === '}') depth--;
    }
    if (block && depth <= 0) {
      const v = block.vars;
      let t = null;
      if (v.server) t = target(`${v.server}${v.port ? `:${v.port}` : ''}`);
      else if (block.pass) t = target(block.pass.replace(/\$([a-z0-9_]+)/gi, (all, k) => v[k] ?? all));
      const hosts = [...new Set(block.hosts.map((h) => h.toLowerCase()))].filter((h) => h && h !== '_' && !/^\d+\.\d+\.\d+\.\d+$/.test(h));
      if (t && hosts.length) out.push({ hosts, ...t });
      block = null;
      depth = 0;
    }
  }
  return out;
}

/**
 * @param dataDir  the host folder mounted at /data in the NPM container
 * @returns {{ routes: { hosts: string[], to: string, port: number|null, file: string }[], errors: string[] }}
 */
export async function collectRoutes(dataDir) {
  const nginx = join(dataDir, 'nginx');
  const routes = [];
  const errors = [];
  const read = async (path) => {
    try {
      return await readFile(path, 'utf8');
    } catch (e) {
      errors.push(`${relative(nginx, path)}: ${e.code ?? e.message}`);
      return null;
    }
  };
  const add = (text, path) => {
    for (const r of parseNginxRoutes(text)) routes.push({ ...r, file: relative(nginx, path).split(sep).join('/') });
  };

  let hosts = [];
  try {
    hosts = (await readdir(join(nginx, 'proxy_host'))).filter((f) => /^\d+\.conf$/.test(f)).sort((a, b) => parseInt(a, 10) - parseInt(b, 10));
  } catch (e) {
    errors.push(`proxy_host: ${e.code ?? e.message}`);
  }
  for (const f of hosts) {
    const text = await read(join(nginx, 'proxy_host', f));
    if (text != null) add(text, join(nginx, 'proxy_host', f));
  }

  // NPM includes custom/http_top.conf and custom/http.conf at the http level; follow their includes.
  const custom = join(nginx, 'custom');
  const seen = new Set();
  const queue = ['http_top.conf', 'http.conf'];
  while (queue.length && seen.size < MAX_INCLUDES) {
    const name = queue.shift();
    if (seen.has(name)) continue;
    seen.add(name);
    let text;
    try {
      text = await readFile(join(custom, name), 'utf8');
    } catch (e) {
      if (e.code !== 'ENOENT') errors.push(`custom/${name}: ${e.code ?? e.message}`);
      continue;
    }
    add(text, join(custom, name));
    for (const m of text.matchAll(/^\s*include\s+\/data\/nginx\/custom\/([A-Za-z0-9_.-]+)\s*;/gm)) if (!m[1].includes('[')) queue.push(m[1]);
  }
  return { routes, errors };
}
