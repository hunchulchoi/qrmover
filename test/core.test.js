const assert = require('assert');
const QM = require('../src/core.js');
const qrcode = require('qrcode-generator');
const jsQR = require('jsqr');
const crypto = require('crypto');

// base45
for (let n = 0; n < 50; n++) {
  const b = crypto.randomBytes(n);
  assert.deepStrictEqual(Buffer.from(QM.b45decode(QM.b45encode(b))), b);
}
assert.strictEqual(QM.b45encode(Buffer.from('AB')), 'BB8'); // RFC 9285 example
assert.strictEqual(QM.crc32(Buffer.from('123456789')), 0xcbf43926);
// SHA-256: pure-JS fallback vs node crypto, across padding boundaries
for (const n of [0, 1, 3, 55, 56, 57, 63, 64, 65, 119, 120, 1000, 100000, 1 << 20]) {
  const b = crypto.randomBytes(n);
  assert.strictEqual(QM.sha256js(b), crypto.createHash('sha256').update(b).digest('hex'), 'sha256 n=' + n);
}
assert.strictEqual(QM.sha256js(Buffer.from('abc')), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');

// fountain with loss
function run(size, chunk, loss) {
  const blob = QM.buildBlob({ n: 'x.bin', s: size }, crypto.randomBytes(size));
  const enc = new QM.Encoder(blob, chunk, 1234);
  let dec = null, sent = 0, recv = 0;
  for (let seed = 0; seed < enc.K * 20; seed++) {
    sent++;
    if (Math.random() < loss) continue;
    const p = QM.parsePacket(enc.packet(seed));
    if (!dec) dec = new QM.Decoder(p.fileId, p.blobLen, p.chunkSize);
    recv++;
    dec.add(p);
    if (dec.done()) break;
  }
  assert(dec.done(), 'not decoded');
  assert.deepStrictEqual(Buffer.from(dec.blob()), Buffer.from(blob));
  return { K: enc.K, sent, recv, overhead: (recv / enc.K).toFixed(2) };
}
// small K with heavy loss: systematic packets may all be missed (regression)
for (let i = 0; i < 300; i++) run(599, 600, 0.6);
for (let i = 0; i < 100; i++) run(3000, 600, 0.6);
for (let i = 0; i < 20; i++) run(100000, 600, 0.6); // K=167, sparse path
// late join: receiver misses the whole systematic pass
function lateJoin(size, chunk) {
  const blob = QM.buildBlob({ n: 'x' }, crypto.randomBytes(size));
  const enc = new QM.Encoder(blob, chunk, 7);
  const dec = new QM.Decoder(7, blob.length, chunk);
  let n = 0;
  for (let seed = enc.K; !dec.done(); seed++) { dec.add(QM.parsePacket(enc.packet(seed))); n++; }
  assert.deepStrictEqual(Buffer.from(dec.blob()), Buffer.from(blob));
  return (n / enc.K).toFixed(2);
}
console.log('late join overhead K=10:', lateJoin(6000, 600), ' K=100:', lateJoin(60000, 600), ' K=500:', lateJoin(300000, 600));
for (const [s, c, l] of [[1, 600, 0], [599, 600, 0.3], [10000, 600, 0], [10000, 600, 0.3], [200000, 600, 0.5], [1000000, 800, 0.3]]) {
  console.log(`size=${s} chunk=${c} loss=${l}`, run(s, c, l));
}

// real QR roundtrip: render module matrix to RGBA, decode with jsQR
function qrRoundtrip(text, scale) {
  const qr = QM.makeQR(qrcode, text, 'L');
  const n = qr.getModuleCount(), q = 4, W = (n + 2 * q) * scale;
  const px = new Uint8ClampedArray(W * W * 4).fill(255);
  for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) if (qr.isDark(y, x))
    for (let dy = 0; dy < scale; dy++) for (let dx = 0; dx < scale; dx++) {
      const o = (((y + q) * scale + dy) * W + (x + q) * scale + dx) * 4;
      px[o] = px[o + 1] = px[o + 2] = 0;
    }
  const r = jsQR(px, W, W);
  return { version: (n - 17) / 4, data: r && r.data };
}
const blob = QM.buildBlob({ n: '한글.txt', s: 3000 }, crypto.randomBytes(3000));
for (const chunk of [300, 600, 800, 1000, 1200, 1500, 2000]) {
  const enc = new QM.Encoder(blob, chunk, 99);
  const text = enc.packet(enc.K + 3);
  const r = qrRoundtrip(text, 4);
  assert.strictEqual(r.data, text);
  const p = QM.parsePacket(r.data);
  assert.strictEqual(p.seed, enc.K + 3);
  console.log(`chunk=${chunk} -> QR version ${r.version}, ${text.length} chars, jsQR ok`);
}
// version mismatch is reported, not silently mixed
{
  const enc = new QM.Encoder(QM.buildBlob({ n: 'v' }, Buffer.from('x')), 300, 1);
  const raw = QM.b45decode(enc.packet(0));
  raw[1] = 1;
  assert.deepStrictEqual(QM.parsePacket(QM.b45encode(raw)), { badVersion: 1 });
  assert.strictEqual(QM.parsePacket(enc.packet(0)).seed, 0);
}
console.log('ALL OK');
