// QR Mover server: serves receiver/sender pages and proxies uploads to MinIO.
// MinIO credentials stay on the server; the phone only talks to this server.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { PassThrough } = require('stream');
const Minio = require('minio');

if (fs.existsSync(path.join(__dirname, '.env'))) process.loadEnvFile(path.join(__dirname, '.env'));

const env = process.env;
const PORT = +(env.PORT || 8080);
const BUCKET = env.MINIO_BUCKET || env.S3_BUCKET || 'qrmover';
const PREFIX = (env.UPLOAD_PREFIX || '').replace(/^\/+|\/+$/g, '');
const UPLOAD_TOKEN = env.UPLOAD_TOKEN || '';
const MAX_BYTES = +(env.MAX_UPLOAD_MB || 200) * 1024 * 1024;

function minioConfig() {
  if (env.S3_ENDPOINT_URL) {
    const u = new URL(env.S3_ENDPOINT_URL);
    return { endPoint: u.hostname, port: +(u.port || (u.protocol === 'https:' ? 443 : 80)), useSSL: u.protocol === 'https:' };
  }
  return { endPoint: env.MINIO_ENDPOINT, port: +(env.MINIO_PORT || 9000), useSSL: env.MINIO_USE_SSL === 'true' };
}

const minio = new Minio.Client({
  ...minioConfig(),
  accessKey: env.MINIO_ACCESS_KEY || env.AWS_ACCESS_KEY_ID,
  secretKey: env.MINIO_SECRET_KEY || env.AWS_SECRET_ACCESS_KEY,
  region: env.AWS_REGION || 'us-east-1',
});

const pages = {
  '/': 'receiver.html',
  '/receiver.html': 'receiver.html',
  '/sender.html': 'sender.html',
};

function send(res, code, body, headers = {}) {
  const isJson = typeof body === 'object' && !Buffer.isBuffer(body);
  res.writeHead(code, {
    'Content-Type': isJson ? 'application/json; charset=utf-8' : 'text/plain; charset=utf-8',
    'Cache-Control': 'no-store',
    ...headers,
  });
  res.end(isJson ? JSON.stringify(body) : body);
}

function tokenOk(req) {
  if (!UPLOAD_TOKEN) return true;
  const got = Buffer.from(String(req.headers['x-upload-token'] || ''));
  const want = Buffer.from(UPLOAD_TOKEN);
  return got.length === want.length && crypto.timingSafeEqual(got, want);
}

// Keep the original name readable but safe as an object key segment.
function safeName(name) {
  const base = path.basename(String(name || 'file')).replace(/[\x00-\x1f\x7f\\/]/g, '_').trim();
  return (base || 'file').slice(0, 200);
}

function objectKey(name) {
  const d = new Date();
  const p2 = (n) => String(n).padStart(2, '0');
  const day = `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}`;
  const time = `${p2(d.getHours())}${p2(d.getMinutes())}${p2(d.getSeconds())}`;
  const rand = crypto.randomBytes(3).toString('hex');
  return [PREFIX, day, `${time}-${rand}-${safeName(name)}`].filter(Boolean).join('/');
}

async function handleUpload(req, res, url) {
  if (!tokenOk(req)) return send(res, 401, { error: 'invalid upload token' });
  const size = +req.headers['content-length'];
  if (!Number.isFinite(size) || size <= 0) return send(res, 411, { error: 'content-length required' });
  if (size > MAX_BYTES) return send(res, 413, { error: `file too large (max ${MAX_BYTES} bytes)` });
  const name = url.searchParams.get('name') || 'file';
  const key = objectKey(name);
  const type = req.headers['content-type'] || 'application/octet-stream';
  const claimed = String(req.headers['x-content-sha256'] || '').toLowerCase();
  if (claimed && !/^[0-9a-f]{64}$/.test(claimed)) return send(res, 400, { error: 'bad X-Content-SHA256' });
  // Hash the bytes as they stream to MinIO; the object is removed if they don't match.
  const hash = crypto.createHash('sha256');
  const body = new PassThrough();
  req.on('data', (chunk) => hash.update(chunk));
  req.pipe(body);
  try {
    const meta = {
      'Content-Type': type,
      'X-Amz-Meta-Original-Name': encodeURIComponent(name),
    };
    if (claimed) meta['X-Amz-Meta-Sha256'] = claimed;
    await minio.putObject(BUCKET, key, body, size, meta);
    const actual = hash.digest('hex');
    if (claimed && actual !== claimed) {
      await minio.removeObject(BUCKET, key).catch(() => {});
      console.warn(`sha256 mismatch for ${key}: claimed ${claimed} actual ${actual}`);
      return send(res, 422, { error: 'sha256 mismatch: upload corrupted, object removed' });
    }
    console.log(`uploaded ${key} (${size} B, sha256 ${actual})`);
    send(res, 200, { bucket: BUCKET, key, size, sha256: claimed ? actual : undefined });
  } catch (e) {
    console.error('upload failed', e);
    send(res, 502, { error: 'storage upload failed: ' + e.message });
  }
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://x');
  if (req.method === 'GET' && pages[url.pathname]) {
    return fs.readFile(path.join(__dirname, 'dist', pages[url.pathname]), (err, buf) => {
      if (err) return send(res, 500, 'build missing: run npm run build');
      send(res, 200, buf, { 'Content-Type': 'text/html; charset=utf-8' });
    });
  }
  if (req.method === 'GET' && url.pathname === '/api/config') {
    return send(res, 200, { upload: true, tokenRequired: !!UPLOAD_TOKEN, bucket: BUCKET, maxBytes: MAX_BYTES });
  }
  if (req.method === 'GET' && url.pathname === '/healthz') return send(res, 200, 'ok');
  if ((req.method === 'PUT' || req.method === 'POST') && url.pathname === '/api/upload') {
    return handleUpload(req, res, url);
  }
  send(res, 404, 'not found');
});

minio.bucketExists(BUCKET).then((ok) => {
  if (!ok) console.warn(`WARNING: bucket "${BUCKET}" does not exist`);
}).catch((e) => console.warn('WARNING: MinIO check failed:', e.message));

server.listen(PORT, () => {
  console.log(`qrmover listening on :${PORT}, bucket=${BUCKET}, token=${UPLOAD_TOKEN ? 'on' : 'OFF'}`);
});
