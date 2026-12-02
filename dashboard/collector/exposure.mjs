// Scans the home public IP from the dedi, which catches port forwards and UPnP rules on the router.
import { tcpProbe } from '../../src/checks/net.mjs';
import { pool } from '../../src/util.mjs';
import { isPrivateIp } from '../lib/parse.mjs';

export const HOME_PORTS = [21, 22, 23, 25, 53, 80, 443, 445, 554, 1723, 1883, 2323, 3389, 5000, 5900, 7547, 8000, 8080, 8443, 8888, 9000, 25565, 32400, 51413];

export async function scanHome(ip, { ports = HOME_PORTS, timeoutMs = 2500, probe = tcpProbe } = {}) {
  if (!ip || isPrivateIp(ip) || !/^\d+\.\d+\.\d+\.\d+$/.test(ip)) return null;
  const results = await pool(ports, 12, (p) => probe(ip, p, timeoutMs));
  return {
    t: Date.now(),
    ip,
    open: results.filter((r) => r.ok).map((r) => r.port),
    scanned: ports.length,
  };
}
