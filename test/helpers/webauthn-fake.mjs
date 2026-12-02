// A software passkey for tests: builds real attestation and assertion responses with generated keys,
// so the dashboard's WebAuthn checks run against the same bytes a browser would send.
import { generateKeyPairSync, createHash, sign, randomBytes } from 'node:crypto';

const sha256 = (b) => createHash('sha256').update(b).digest();
const b64u = (b) => Buffer.from(b).toString('base64url');

/** Minimal CBOR encoder: integers, strings, byte strings, arrays, Maps/objects, booleans and null. */
export function encodeCbor(v) {
  const head = (major, n) => {
    if (n < 24) return Buffer.from([(major << 5) | n]);
    if (n < 256) return Buffer.from([(major << 5) | 24, n]);
    if (n < 65536) {
      const b = Buffer.alloc(3);
      b[0] = (major << 5) | 25;
      b.writeUInt16BE(n, 1);
      return b;
    }
    if (n < 2 ** 32) {
      const b = Buffer.alloc(5);
      b[0] = (major << 5) | 26;
      b.writeUInt32BE(n, 1);
      return b;
    }
    const b = Buffer.alloc(9);
    b[0] = (major << 5) | 27;
    b.writeBigUInt64BE(BigInt(n), 1);
    return b;
  };
  if (v === false) return Buffer.from([0xf4]);
  if (v === true) return Buffer.from([0xf5]);
  if (v === null) return Buffer.from([0xf6]);
  if (typeof v === 'number') return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (typeof v === 'string') {
    const s = Buffer.from(v, 'utf8');
    return Buffer.concat([head(3, s.length), s]);
  }
  if (Buffer.isBuffer(v) || v instanceof Uint8Array) return Buffer.concat([head(2, v.length), Buffer.from(v)]);
  if (Array.isArray(v)) return Buffer.concat([head(4, v.length), ...v.map(encodeCbor)]);
  const entries = v instanceof Map ? [...v] : Object.entries(v);
  return Buffer.concat([head(5, entries.length), ...entries.flatMap(([k, x]) => [encodeCbor(k), encodeCbor(x)])]);
}

const KINDS = {
  ES256: () => {
    const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const j = publicKey.export({ format: 'jwk' });
    const cose = new Map([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(j.x, 'base64url')], [-3, Buffer.from(j.y, 'base64url')]]);
    return { alg: -7, cose, sign: (data) => sign('sha256', data, privateKey) };
  },
  Ed25519: () => {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const j = publicKey.export({ format: 'jwk' });
    const cose = new Map([[1, 1], [3, -8], [-1, 6], [-2, Buffer.from(j.x, 'base64url')]]);
    return { alg: -8, cose, sign: (data) => sign(null, data, privateKey) };
  },
  RS256: () => {
    const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const j = publicKey.export({ format: 'jwk' });
    const cose = new Map([[1, 3], [3, -257], [-1, Buffer.from(j.n, 'base64url')], [-2, Buffer.from(j.e, 'base64url')]]);
    return { alg: -257, cose, sign: (data) => sign('sha256', data, privateKey) };
  },
};

/**
 * @param kind  'ES256' | 'Ed25519' | 'RS256'
 * Flags: 0x01 user present, 0x04 user verified, 0x40 attested credential data included.
 */
export function makeAuthenticator(kind = 'ES256', { userHandle = null } = {}) {
  const key = KINDS[kind]();
  const credId = randomBytes(16);

  const authData = (rpId, { flags, counter = 0, attested = false }) => {
    const parts = [sha256(rpId), Buffer.from([flags])];
    const c = Buffer.alloc(4);
    c.writeUInt32BE(counter);
    parts.push(c);
    if (attested) {
      const len = Buffer.alloc(2);
      len.writeUInt16BE(credId.length);
      parts.push(Buffer.alloc(16), len, credId, encodeCbor(key.cose));
    }
    return Buffer.concat(parts);
  };

  const clientData = (type, challenge, origin, crossOrigin) => Buffer.from(JSON.stringify({ type, challenge, origin, ...(crossOrigin != null ? { crossOrigin } : {}) }));

  return {
    alg: key.alg,
    credId,
    authData,
    register({ challenge, origin, rpId, flags = 0x45, type = 'webauthn.create', crossOrigin }) {
      const ad = authData(rpId, { flags, counter: 0, attested: Boolean(flags & 0x40) });
      const attestationObject = encodeCbor(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', ad]]));
      return {
        id: b64u(credId),
        rawId: b64u(credId),
        type: 'public-key',
        response: { clientDataJSON: b64u(clientData(type, challenge, origin, crossOrigin)), attestationObject: b64u(attestationObject), transports: ['internal'] },
      };
    },
    assert({ challenge, origin, rpId, counter = 1, flags = 0x05, type = 'webauthn.get', handle = userHandle }) {
      const ad = authData(rpId, { flags, counter });
      const cd = clientData(type, challenge, origin);
      const signature = key.sign(Buffer.concat([ad, sha256(cd)]));
      return {
        id: b64u(credId),
        rawId: b64u(credId),
        type: 'public-key',
        response: { clientDataJSON: b64u(cd), authenticatorData: b64u(ad), signature: b64u(signature), ...(handle ? { userHandle: handle } : {}) },
      };
    },
  };
}
