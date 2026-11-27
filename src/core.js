/*
 * QR Mover core: packet format, base45, CRC32, random linear fountain code.
 * Shared by sender.html and receiver.html (inlined at build time).
 *
 * Blob   = [u16 metaLen][meta JSON utf8][payload (gzip or raw)]
 * Packet = [0x51 'Q'][u8 ver][u32 fileId][u32 blobLen][u16 chunkSize][u32 seed][chunk bytes]
 *          -> base45 text -> QR alphanumeric mode
 * seed < K  : systematic packet, carries source block #seed
 * seed >= K : coded packet, XOR of random blocks chosen by PRNG(seed) (dense if K<=128, else 48-79 blocks)
 */
(function (root) {
  'use strict';

  var MAGIC = 0x51;
  // v2: random linear coding + SHA-256 meta. Bump whenever packet meaning changes.
  var VERSION = 2;
  var HEADER = 16;

  // ---------- base45 (RFC 9285) ----------
  var B45 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:';
  var B45_REV = {};
  for (var bi = 0; bi < B45.length; bi++) B45_REV[B45.charAt(bi)] = bi;

  function b45encode(bytes) {
    var out = [];
    for (var i = 0; i + 1 < bytes.length; i += 2) {
      var n = bytes[i] * 256 + bytes[i + 1];
      var e = Math.floor(n / 2025); n -= e * 2025;
      var d = Math.floor(n / 45);
      out.push(B45[n - d * 45], B45[d], B45[e]);
    }
    if (bytes.length % 2) {
      var m = bytes[bytes.length - 1];
      out.push(B45[m % 45], B45[Math.floor(m / 45)]);
    }
    return out.join('');
  }

  function b45decode(str) {
    var len = str.length;
    if (len % 3 === 1) throw new Error('bad base45 length');
    var out = new Uint8Array(Math.floor(len / 3) * 2 + (len % 3 ? 1 : 0));
    var o = 0;
    for (var i = 0; i < len; i += 3) {
      var c = B45_REV[str.charAt(i)], d = B45_REV[str.charAt(i + 1)];
      if (c === undefined || d === undefined) throw new Error('bad base45 char');
      if (i + 2 < len) {
        var e = B45_REV[str.charAt(i + 2)];
        if (e === undefined) throw new Error('bad base45 char');
        var n = c + d * 45 + e * 2025;
        if (n > 0xffff) throw new Error('bad base45 value');
        out[o++] = n >> 8; out[o++] = n & 0xff;
      } else {
        var m = c + d * 45;
        if (m > 0xff) throw new Error('bad base45 value');
        out[o++] = m;
      }
    }
    return out;
  }

  // ---------- CRC32 ----------
  var CRC_TABLE = (function () {
    var t = new Uint32Array(256);
    for (var n = 0; n < 256; n++) {
      var c = n;
      for (var k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      t[n] = c >>> 0;
    }
    return t;
  })();

  function crc32(bytes) {
    var c = 0xffffffff;
    for (var i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  }

  // ---------- SHA-256 ----------
  // WebCrypto when available (fast); pure-JS fallback because sender.html may run
  // from file:// or other contexts where crypto.subtle is missing.
  var SHA_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);

  function sha256js(bytes) {
    var len = bytes.length;
    var total = ((len + 9 + 63) >> 6) << 6;
    var m = new Uint8Array(total);
    m.set(bytes);
    m[len] = 0x80;
    var dv = new DataView(m.buffer);
    dv.setUint32(total - 8, Math.floor(len / 0x20000000));
    dv.setUint32(total - 4, (len << 3) >>> 0);
    var h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    var w = new Uint32Array(64);
    for (var off = 0; off < total; off += 64) {
      for (var i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
      for (i = 16; i < 64; i++) {
        var x = w[i - 15], y = w[i - 2];
        var s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
        var s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
      }
      var a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
      for (i = 0; i < 64; i++) {
        var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        var t1 = (hh + S1 + ((e & f) ^ (~e & g)) + SHA_K[i] + w[i]) | 0;
        var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        var t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        hh = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    var hex = '';
    for (i = 0; i < 8; i++) hex += ('00000000' + h[i].toString(16)).slice(-8);
    return hex;
  }

  function toHex(buf) {
    var u = new Uint8Array(buf), s = '';
    for (var i = 0; i < u.length; i++) s += (u[i] < 16 ? '0' : '') + u[i].toString(16);
    return s;
  }

  // Returns Promise<hex string>.
  function sha256(bytes) {
    var subtle = typeof crypto !== 'undefined' && crypto.subtle;
    if (subtle) {
      return subtle.digest('SHA-256', bytes).then(toHex, function () { return sha256js(bytes); });
    }
    return Promise.resolve(sha256js(bytes));
  }

  // ---------- PRNG (mulberry32) ----------
  // mulberry32 states advance by a constant, so seeds must be mixed non-linearly first,
  // otherwise two packet seeds can walk overlapping state sequences (correlated rows).
  function fmix32(h) {
    h ^= h >>> 16; h = Math.imul(h, 0x85ebca6b);
    h ^= h >>> 13; h = Math.imul(h, 0xc2b2ae35);
    h ^= h >>> 16;
    return h >>> 0;
  }
  function rng(seed) {
    var a = seed >>> 0;
    return function () {
      a = (a + 0x6d2b79f5) >>> 0;
      var t = a;
      t = Math.imul(t ^ (t >>> 15), t | 1);
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  var DENSE_K = 128;
  var SPARSE_W_MIN = 48, SPARSE_W_SPAN = 32;

  // Source block indices covered by packet `seed` (K = number of blocks).
  function packetIndices(seed, K) {
    if (seed < K) return [seed];
    var r = rng(fmix32(fmix32(seed) ^ Math.imul(K, 0x9e3779b1)));
    if (K <= DENSE_K) {
      // Small K: LT degrees are poor (most packets cover the same blocks). A dense random
      // combination (each block with p=1/2) decodes with ~2 packets over the minimum.
      var dense = [];
      while (!dense.length) for (var b = 0; b < K; b++) if (r() < 0.5) dense.push(b);
      return dense;
    }
    // Large K: fixed-weight random rows. Unlike LT's low-degree rows, these rarely land
    // entirely on blocks the receiver already has, so almost every packet adds rank.
    // Weight must vary in parity: all-even rows can never exceed rank K-1.
    var d = SPARSE_W_MIN + Math.floor(r() * SPARSE_W_SPAN);
    var picked = [];
    if (d * 2 <= K) {
      var set = {};
      while (picked.length < d) {
        var x = Math.floor(r() * K);
        if (!set[x]) { set[x] = 1; picked.push(x); }
      }
    } else {
      var arr = new Array(K);
      for (var i = 0; i < K; i++) arr[i] = i;
      for (var j = 0; j < d; j++) {
        var k = j + Math.floor(r() * (K - j));
        var tmp = arr[j]; arr[j] = arr[k]; arr[k] = tmp;
        picked.push(arr[j]);
      }
    }
    return picked;
  }

  function xorInto(dst, src) {
    var n = dst.length;
    if (!((dst.byteOffset | src.byteOffset | n) & 3)) {
      var d32 = new Uint32Array(dst.buffer, dst.byteOffset, n >>> 2);
      var s32 = new Uint32Array(src.buffer, src.byteOffset, n >>> 2);
      for (var w = 0; w < d32.length; w++) d32[w] ^= s32[w];
      return;
    }
    for (var i = 0; i < n; i++) dst[i] ^= src[i];
  }

  // ---------- blob ----------
  function utf8(str) { return new TextEncoder().encode(str); }
  function fromUtf8(bytes) { return new TextDecoder().decode(bytes); }

  function buildBlob(meta, payload) {
    var m = utf8(JSON.stringify(meta));
    var blob = new Uint8Array(2 + m.length + payload.length);
    blob[0] = m.length >> 8; blob[1] = m.length & 0xff;
    blob.set(m, 2);
    blob.set(payload, 2 + m.length);
    return blob;
  }

  function parseBlob(blob) {
    var mlen = (blob[0] << 8) | blob[1];
    var meta = JSON.parse(fromUtf8(blob.subarray(2, 2 + mlen)));
    return { meta: meta, payload: blob.subarray(2 + mlen) };
  }

  // ---------- encoder ----------
  function Encoder(blob, chunkSize, fileId) {
    this.blob = blob;
    this.chunkSize = chunkSize;
    this.fileId = fileId >>> 0;
    this.K = Math.max(1, Math.ceil(blob.length / chunkSize));
    this.blocks = [];
    for (var i = 0; i < this.K; i++) {
      var b = new Uint8Array(chunkSize);
      b.set(blob.subarray(i * chunkSize, Math.min(blob.length, (i + 1) * chunkSize)));
      this.blocks.push(b);
    }
  }

  Encoder.prototype.packet = function (seed) {
    var cs = this.chunkSize;
    var pkt = new Uint8Array(HEADER + cs);
    var dv = new DataView(pkt.buffer);
    pkt[0] = MAGIC; pkt[1] = VERSION;
    dv.setUint32(2, this.fileId);
    dv.setUint32(6, this.blob.length);
    dv.setUint16(10, cs);
    dv.setUint32(12, seed >>> 0);
    var body = pkt.subarray(HEADER);
    var idx = packetIndices(seed, this.K);
    for (var i = 0; i < idx.length; i++) xorInto(body, this.blocks[idx[i]]);
    return b45encode(pkt);
  };

  // ---------- packet parsing ----------
  function parsePacket(text) {
    var pkt = b45decode(text);
    if (pkt.length < HEADER || pkt[0] !== MAGIC) return null;
    if (pkt[1] !== VERSION) return { badVersion: pkt[1] };
    var dv = new DataView(pkt.buffer, pkt.byteOffset, pkt.byteLength);
    var cs = dv.getUint16(10);
    if (pkt.length !== HEADER + cs) return null;
    return {
      fileId: dv.getUint32(2),
      blobLen: dv.getUint32(6),
      chunkSize: cs,
      seed: dv.getUint32(12),
      data: pkt.slice(HEADER)
    };
  }

  // ---------- decoder (incremental GF(2) Gaussian elimination) ----------
  // Each packet is an equation: XOR of some source blocks = data. Rows are kept in
  // echelon form keyed by their lowest unknown block, so decoding succeeds as soon as
  // the received equations have full rank K (optimal; peeling can get stuck earlier).
  function Decoder(fileId, blobLen, chunkSize) {
    this.fileId = fileId;
    this.blobLen = blobLen;
    this.chunkSize = chunkSize;
    this.K = Math.max(1, Math.ceil(blobLen / chunkSize));
    this.words = (this.K + 31) >>> 5;
    this.pivots = new Array(this.K); // pivots[c] = { bits: Uint32Array, data: Uint8Array }, lowest bit = c
    this.known = 0;                  // rank so far
    this.seen = {};
    this.received = 0;
    this.result = null;
  }

  function lowestBit(bits, fromWord) {
    for (var w = fromWord; w < bits.length; w++) {
      var v = bits[w];
      if (v) return (w << 5) + (31 - Math.clz32(v & -v));
    }
    return -1;
  }

  Decoder.prototype.add = function (p) {
    if (this.seen[p.seed]) return false;
    this.seen[p.seed] = 1;
    this.received++;
    if (this.result) return false;
    var bits = new Uint32Array(this.words);
    var idx = packetIndices(p.seed, this.K);
    for (var i = 0; i < idx.length; i++) bits[idx[i] >>> 5] ^= 1 << (idx[i] & 31);
    var data = p.data;
    var c = lowestBit(bits, 0);
    while (c >= 0) {
      var piv = this.pivots[c];
      if (!piv) {
        this.pivots[c] = { bits: bits, data: data };
        this.known++;
        if (this.known === this.K) this._solve();
        return true;
      }
      var pb = piv.bits;
      for (var w = c >>> 5; w < bits.length; w++) bits[w] ^= pb[w];
      xorInto(data, piv.data);
      c = lowestBit(bits, c >>> 5);
    }
    return false; // linearly dependent, no new information
  };

  // Back-substitution from the last block down.
  Decoder.prototype._solve = function () {
    var K = this.K, blocks = new Array(K);
    for (var c = K - 1; c >= 0; c--) {
      var piv = this.pivots[c], bits = piv.bits, data = piv.data;
      bits[c >>> 5] &= ~(1 << (c & 31));
      var j = lowestBit(bits, c >>> 5);
      while (j >= 0) {
        xorInto(data, blocks[j]);
        bits[j >>> 5] &= ~(1 << (j & 31));
        j = lowestBit(bits, j >>> 5);
      }
      blocks[c] = data;
    }
    this.result = blocks;
    this.pivots = null;
  };

  Decoder.prototype.done = function () { return !!this.result; };

  Decoder.prototype.blob = function () {
    var out = new Uint8Array(this.K * this.chunkSize);
    for (var i = 0; i < this.K; i++) out.set(this.result[i], i * this.chunkSize);
    return out.subarray(0, this.blobLen);
  };

  // ---------- gzip helpers (browser streams) ----------
  function streamBytes(bytes, stream) {
    return new Response(new Blob([bytes]).stream().pipeThrough(stream)).arrayBuffer()
      .then(function (ab) { return new Uint8Array(ab); });
  }
  function gzip(bytes) { return streamBytes(bytes, new CompressionStream('gzip')); }
  function gunzip(bytes) { return streamBytes(bytes, new DecompressionStream('gzip')); }

  // ---------- QR building (needs qrcode-generator) ----------
  // Picks the smallest QR version that fits, skipping v23: qrcode-generator's v23 output
  // does not decode with jsQR (verified for every v1..v40, only v23 fails).
  function makeQR(qrcode, text, ecc) {
    for (var v = 1; v <= 40; v++) {
      if (v === 23) continue;
      var qr = qrcode(v, ecc || 'L');
      qr.addData(text, 'Alphanumeric');
      try { qr.make(); return qr; } catch (e) { /* too small, try next */ }
    }
    throw new Error('data too large for QR');
  }

  var QM = {
    makeQR: makeQR,
    b45encode: b45encode, b45decode: b45decode, crc32: crc32, sha256: sha256, sha256js: sha256js,
    packetIndices: packetIndices, buildBlob: buildBlob, parseBlob: parseBlob,
    Encoder: Encoder, Decoder: Decoder, parsePacket: parsePacket,
    gzip: gzip, gunzip: gunzip, HEADER: HEADER, VERSION: VERSION
  };
  root.QM = QM;
  if (typeof module !== 'undefined' && module.exports) module.exports = QM;
})(typeof globalThis !== 'undefined' ? globalThis : this);
