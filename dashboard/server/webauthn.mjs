// Passkeys (WebAuthn) with no dependencies: a small CBOR decoder, authenticator-data parsing,
// COSE -> JWK conversion and signature checks with node:crypto. Attestation is "none": we trust
// whatever authenticator the signed-in user registers, which is right for a single-user dashboard.
import { createHash, createPublicKey, verify as cryptoVerify, randomBytes } from 'node:crypto';

const b64u = (buf) => Buffer.from(buf).toString('base64url');
const fromB64u = (s) => Buffer.from(String(s ?? ''), 'base64url');
const sha256 = (b) => createHash('sha256').update(b).digest();

/** Decode one CBOR item starting at `offset`. Maps come back as Map (COSE keys are integers). */
export function decodeCbor(input, offset = 0) {
  const b = Buffer.from(input);
  const need = (pos, n) => {
    if (pos + n > b.length) throw new Error('CBOR: unexpected end of data');
  };
  const readLen = (info, pos) => {
    if (info < 24) return [info, pos];
    if (info === 24) return need(pos, 1), [b.readUInt8(pos), pos + 1];
    if (info === 25) return need(pos, 2), [b.readUInt16BE(pos), pos + 2];
    if (info === 26) return need(pos, 4), [b.readUInt32BE(pos), pos + 4];
    if (info === 27) {
      need(pos, 8);
      const v = b.readBigUInt64BE(pos);
      if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('CBOR: integer too large');
      return [Number(v), pos + 8];
    }
    throw new Error('CBOR: indefinite lengths are not supported');
  };
  const item = (pos, depth) => {
    if (depth > 16) throw new Error('CBOR: nested too deeply');
    need(pos, 1);
    const ib = b[pos++];
    const major = ib >> 5;
    const info = ib & 31;
    if (major === 7) {
      if (info === 20) return [false, pos];
      if (info === 21) return [true, pos];
      if (info === 22) return [null, pos];
      if (info === 23) return [undefined, pos];
      if (info === 25) {
        need(pos, 2);
        const h = b.readUInt16BE(pos);
        const exp = (h >> 10) & 0x1f;
        const mant = h & 0x3ff;
        let v = exp === 0 ? mant * 2 ** -24 : exp === 31 ? (mant ? NaN : Infinity) : (mant + 1024) * 2 ** (exp - 25);
        if (h & 0x8000) v = -v;
        return [v, pos + 2];
      }
      if (info === 26) return need(pos, 4), [b.readFloatBE(pos), pos + 4];
      if (info === 27) return need(pos, 8), [b.readDoubleBE(pos), pos + 8];
      throw new Error('CBOR: unsupported simple value');
    }
    let len;
    [len, pos] = readLen(info, pos);
    switch (major) {
      case 0:
        return [len, pos];
      case 1:
        return [-1 - len, pos];
      case 2:
        need(pos, len);
        return [b.subarray(pos, pos + len), pos + len];
      case 3:
        need(pos, len);
        return [b.toString('utf8', pos, pos + len), pos + len];
      case 4: {
        if (len > 1000) throw new Error('CBOR: array too long');
        const arr = [];
        for (let i = 0; i < len; i++) {
          let v;
          [v, pos] = item(pos, depth + 1);
          arr.push(v);
        }
        return [arr, pos];
      }
      case 5: {
        if (len > 1000) throw new Error('CBOR: map too long');
        const m = new Map();
        for (let i = 0; i < len; i++) {
          let k, v;
          [k, pos] = item(pos, depth + 1);
          [v, pos] = item(pos, depth + 1);
          m.set(k, v);
        }
        return [m, pos];
      }
      case 6:
        return item(pos, depth + 1); // tags carry nothing WebAuthn needs
      default:
        throw new Error('CBOR: bad major type');
    }
  };
  const [value, end] = item(offset, 0);
  return { value, end };
}

/** Authenticator data: rpIdHash(32) flags(1) signCount(4) [aaguid(16) credIdLen(2) credId coseKey]. */
export function parseAuthData(input) {
  const b = Buffer.from(input);
  if (b.length < 37) throw new Error('Authenticator data is too short.');
  const flags = b[32];
  const out = { rpIdHash: b.subarray(0, 32), flags, up: Boolean(flags & 0x01), uv: Boolean(flags & 0x04), signCount: b.readUInt32BE(33) };
  if (flags & 0x40) {
    if (b.length < 55) throw new Error('Authenticator data is too short for a credential.');
    out.aaguid = b.subarray(37, 53).toString('hex');
    const len = b.readUInt16BE(53);
    if (55 + len > b.length) throw new Error('Credential id runs past the data.');
    out.credId = b.subarray(55, 55 + len);
    const { value, end } = decodeCbor(b, 55 + len);
    out.cose = value;
    out.end = end;
  }
  return out;
}

/** COSE public key -> { alg, jwk }. ES256, RS256 and EdDSA. */
export function coseToJwk(m) {
  if (!(m instanceof Map)) throw new Error('Public key is not a COSE map.');
  const kty = m.get(1);
  const alg = m.get(3);
  if (kty === 2 && alg === -7 && m.get(-1) === 1) return { alg, jwk: { kty: 'EC', crv: 'P-256', x: b64u(m.get(-2)), y: b64u(m.get(-3)) } };
  if (kty === 3 && alg === -257) return { alg, jwk: { kty: 'RSA', n: b64u(m.get(-1)), e: b64u(m.get(-2)) } };
  if (kty === 1 && alg === -8 && m.get(-1) === 6) return { alg, jwk: { kty: 'OKP', crv: 'Ed25519', x: b64u(m.get(-2)) } };
  throw new Error(`Unsupported passkey algorithm (kty ${kty}, alg ${alg}).`);
}

/** The challenge a response claims to answer, read before verifying so the server can look it up. */
export function clientChallenge(response) {
  try {
    return JSON.parse(fromB64u(response?.response?.clientDataJSON).toString('utf8')).challenge ?? null;
  } catch {
    return null;
  }
}

function checkClientData(clientDataJSON, { type, challenge, origin }) {
  const raw = fromB64u(clientDataJSON);
  let cd;
  try {
    cd = JSON.parse(raw.toString('utf8'));
  } catch {
    throw new Error('Client data is not valid JSON.');
  }
  if (cd.type !== type) throw new Error('Wrong WebAuthn ceremony.');
  if (!challenge || cd.challenge !== challenge) throw new Error('The challenge does not match.');
  if (cd.origin !== origin) throw new Error(`Origin ${cd.origin} is not ${origin}.`);
  if (cd.crossOrigin === true) throw new Error('Cross-origin requests are not allowed.');
  return raw;
}

function checkAuthData(a, rpId) {
  if (!a.rpIdHash.equals(sha256(rpId))) throw new Error('The passkey belongs to another site.');
  if (!a.up) throw new Error('User presence was not confirmed.');
  if (!a.uv) throw new Error('The device did not verify you (PIN, fingerprint or face).');
}

export function registrationOptions({ challenge, rpId, rpName = 'Night Watch', user, userId, exclude = [] }) {
  return {
    challenge,
    rp: { id: rpId, name: rpName },
    user: { id: userId, name: user, displayName: user },
    pubKeyCredParams: [
      { type: 'public-key', alg: -7 },
      { type: 'public-key', alg: -8 },
      { type: 'public-key', alg: -257 },
    ],
    timeout: 120_000,
    attestation: 'none',
    authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' },
    excludeCredentials: exclude.map((id) => ({ type: 'public-key', id })),
  };
}

export function assertionOptions({ challenge, rpId }) {
  // No allowCredentials: the browser offers any passkey it holds for this site (discoverable login).
  return { challenge, rpId, timeout: 120_000, userVerification: 'required' };
}

/** @returns the credential to store: { id, alg, jwk, signCount, aaguid, transports } */
export function verifyRegistration(resp, { challenge, origin, rpId }) {
  if (resp?.type !== 'public-key') throw new Error('Not a public-key credential.');
  checkClientData(resp.response?.clientDataJSON, { type: 'webauthn.create', challenge, origin });
  const { value: att } = decodeCbor(fromB64u(resp.response?.attestationObject));
  if (!(att instanceof Map) || !Buffer.isBuffer(att.get('authData'))) throw new Error('Attestation object is malformed.');
  const a = parseAuthData(att.get('authData'));
  checkAuthData(a, rpId);
  if (!a.credId) throw new Error('No credential in the response.');
  const id = b64u(a.credId);
  if (resp.id && resp.id !== id) throw new Error('Credential id mismatch.');
  const { alg, jwk } = coseToJwk(a.cose);
  createPublicKey({ key: jwk, format: 'jwk' }); // throws on a bad key
  const transports = Array.isArray(resp.response?.transports) ? resp.response.transports.filter((t) => typeof t === 'string').slice(0, 6) : [];
  return { id, alg, jwk, signCount: a.signCount, aaguid: a.aaguid, transports };
}

/** @returns { signCount } to store back on the credential. Throws when anything is off. */
export function verifyAssertion(resp, { challenge, origin, rpId, credential }) {
  if (resp?.type !== 'public-key') throw new Error('Not a public-key credential.');
  if (!credential) throw new Error('Unknown passkey.');
  const cdRaw = checkClientData(resp.response?.clientDataJSON, { type: 'webauthn.get', challenge, origin });
  const ad = fromB64u(resp.response?.authenticatorData);
  const a = parseAuthData(ad);
  checkAuthData(a, rpId);
  const key = createPublicKey({ key: credential.jwk, format: 'jwk' });
  const data = Buffer.concat([ad, sha256(cdRaw)]);
  const sig = fromB64u(resp.response?.signature);
  const ok = credential.alg === -8 ? cryptoVerify(null, data, key, sig) : cryptoVerify('sha256', data, key, sig);
  if (!ok) throw new Error('The passkey signature is not valid.');
  if ((a.signCount !== 0 || credential.signCount !== 0) && a.signCount <= credential.signCount) {
    throw new Error('The passkey counter went backwards, which can mean it was copied.');
  }
  return { signCount: a.signCount };
}

/** One-time challenges, kept in memory for a few minutes. */
export class Challenges {
  constructor(ttlMs = 5 * 60_000) {
    this.ttl = ttlMs;
    this.map = new Map();
  }
  issue(kind, data = {}, now = Date.now()) {
    for (const [k, v] of this.map) if (v.exp < now) this.map.delete(k);
    if (this.map.size > 500) this.map.clear();
    const challenge = b64u(randomBytes(32));
    this.map.set(challenge, { kind, exp: now + this.ttl, ...data });
    return challenge;
  }
  take(challenge, kind, now = Date.now()) {
    if (typeof challenge !== 'string') return null;
    const e = this.map.get(challenge);
    this.map.delete(challenge);
    if (!e || e.kind !== kind || e.exp < now) return null;
    return e;
  }
}
