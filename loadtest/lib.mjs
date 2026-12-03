// Shared helpers for the load-test scripts (node:crypto ES256, no deps).
import { generateKeyPairSync } from 'node:crypto';
import { writeFile } from 'node:fs/promises';

export async function exportJWKpair() {
  // ES256 P-256, raw (uncompressed) coordinates — the shapes the
  // issuer's Jwk/JwkSigner parse (kty EC, crv P-256, x/y base64url,
  // d for the private form).
  const { privateKey, publicKey } = generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
  });
  const pub = publicKey.export({ format: 'jwk' });
  const priv = privateKey.export({ format: 'jwk' });
  pub.alg = 'ES256';
  priv.alg = 'ES256';
  return { public: pub, private: priv };
}

export { writeFile };
