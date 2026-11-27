/*
 * QR Mover core: packet format, base45, CRC32, LT fountain code.
 * Shared by sender.html and receiver.html (inlined at build time).
 *
 * Blob   = [u16 metaLen][meta JSON utf8][payload (gzip or raw)]
 * Packet = [0x51 'Q'][u8 ver][u32 fileId][u32 blobLen][u16 chunkSize][u32 seed][chunk bytes]
 *          -> base45 text -> QR alphanumeric mode
 * seed < K  : systematic packet, carries source block #seed
 * seed >= K : LT packet, XOR of blocks chosen by robust-soliton(seed)
 */
(function (root) {
  'use strict';

  var MAGIC = 0x51;
  var VERSION = 1;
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

  // ---------- PRNG (mulberry32) ----------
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

  // ---------- robust soliton distribution ----------
  var cdfCache = {};
  function solitonCdf(K) {
    if (cdfCache[K]) return cdfCache[K];
    var c = 0.1, delta = 0.05;
    var S = c * Math.log(K / delta) * Math.sqrt(K);
    var spike = Math.max(1, Math.min(K, Math.round(K / S)));
    var p = new Float64Array(K + 1);
    var sum = 0;
    for (var d = 1; d <= K; d++) {
      var rho = d === 1 ? 1 / K : 1 / (d * (d - 1));
      var tau = 0;
      if (d < spike) tau = S / (K * d);
      else if (d === spike) tau = S * Math.log(S / delta) / K;
      p[d] = rho + Math.max(0, tau);
      sum += p[d];
    }
    var cdf = new Float64Array(K + 1);
    var acc = 0;
    for (var d2 = 1; d2 <= K; d2++) { acc += p[d2] / sum; cdf[d2] = acc; }
    cdf[K] = 1;
    cdfCache[K] = cdf;
    return cdf;
  }

  // Source block indices covered by packet `seed` (K = number of blocks).
  function packetIndices(seed, K) {
    if (seed < K) return [seed];
    var r = rng(seed * 2654435761 + K);
    var cdf = solitonCdf(K);
    var u = r(), d = 1;
    var lo = 1, hi = K;
    while (lo < hi) { var mid = (lo + hi) >> 1; if (cdf[mid] < u) lo = mid + 1; else hi = mid; }
    d = lo;
    if (d < 2 && K > 1) d = 2; // degree-1 already covered by systematic packets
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
    for (var i = 0; i < dst.length; i++) dst[i] ^= src[i];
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
    if (pkt.length < HEADER || pkt[0] !== MAGIC || pkt[1] !== VERSION) return null;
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

  // ---------- decoder (peeling / belief propagation) ----------
  function Decoder(fileId, blobLen, chunkSize) {
    this.fileId = fileId;
    this.blobLen = blobLen;
    this.chunkSize = chunkSize;
    this.K = Math.max(1, Math.ceil(blobLen / chunkSize));
    this.blocks = new Array(this.K);
    this.known = 0;
    this.waiting = new Array(this.K);
    this.seen = {};
    this.received = 0;
  }

  Decoder.prototype.add = function (p) {
    if (this.seen[p.seed]) return false;
    this.seen[p.seed] = 1;
    this.received++;
    if (this.known === this.K) return false;
    var idx = packetIndices(p.seed, this.K);
    var data = p.data;
    var rem = [];
    for (var i = 0; i < idx.length; i++) {
      var b = this.blocks[idx[i]];
      if (b) xorInto(data, b); else rem.push(idx[i]);
    }
    if (rem.length === 0) return false;
    if (rem.length === 1) { this._resolve(rem[0], data); return true; }
    var node = { rem: {}, n: rem.length, data: data };
    for (var j = 0; j < rem.length; j++) {
      node.rem[rem[j]] = 1;
      (this.waiting[rem[j]] || (this.waiting[rem[j]] = [])).push(node);
    }
    return true;
  };

  Decoder.prototype._resolve = function (i0, d0) {
    var stack = [[i0, d0]];
    while (stack.length) {
      var top = stack.pop(), i = top[0], data = top[1];
      if (this.blocks[i]) continue;
      this.blocks[i] = data;
      this.known++;
      var w = this.waiting[i];
      this.waiting[i] = null;
      if (!w) continue;
      for (var k = 0; k < w.length; k++) {
        var node = w[k];
        if (node.n <= 0 || !node.rem[i]) continue;
        xorInto(node.data, data);
        delete node.rem[i];
        node.n--;
        if (node.n === 1) {
          var j = +Object.keys(node.rem)[0];
          node.n = 0;
          if (!this.blocks[j]) stack.push([j, node.data]);
        }
      }
    }
  };

  Decoder.prototype.done = function () { return this.known === this.K; };

  Decoder.prototype.blob = function () {
    var out = new Uint8Array(this.K * this.chunkSize);
    for (var i = 0; i < this.K; i++) out.set(this.blocks[i], i * this.chunkSize);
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
    b45encode: b45encode, b45decode: b45decode, crc32: crc32,
    packetIndices: packetIndices, buildBlob: buildBlob, parseBlob: parseBlob,
    Encoder: Encoder, Decoder: Decoder, parsePacket: parsePacket,
    gzip: gzip, gunzip: gunzip, HEADER: HEADER
  };
  root.QM = QM;
  if (typeof module !== 'undefined' && module.exports) module.exports = QM;
})(typeof globalThis !== 'undefined' ? globalThis : this);
