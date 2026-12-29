#!/usr/bin/env node
// Local multi-origin static server for the TrustGate demo.
import { createServer } from 'node:http';
import { readFileSync, existsSync, statSync } from 'node:fs';
import { join, extname, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { dirname } from 'node:path';
import { CONFIG } from '../config.js';
import { configuredFiles } from './build-static.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json',
  '.jwt': 'text/plain; charset=utf-8',
  '.css': 'text/css',
  '.md': 'text/markdown'
};

for (const site of ['trustgate', 'peer1', 'peer2', 'peer3', 'issuer']) {
  const port = Number(new URL(CONFIG.local[site]).port);
  const dir = join(ROOT, 'sites', site);
  const extra = site === 'trustgate' ? new Map([
    ['/src/verifier.js', join(ROOT, 'src', 'verifier.js')],
    ['/src/gate.js', join(ROOT, 'src', 'gate.js')],
    ['/config.js', join(ROOT, 'config.js')]
  ]) : new Map();

  const server = createServer((req, res) => {
    let pathname;
    try {
      pathname = decodeURIComponent(new URL(req.url, `http://localhost:${port}`).pathname);
      if (pathname.includes('\0')) throw new Error('Invalid path');
    } catch {
      res.writeHead(400);
      res.end('Bad request');
      return;
    }
    if (pathname === '/') pathname = '/index.html';
    const headers = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
      'Cache-Control': 'no-store'
    };
    try {
      const configured = configuredFiles('local').get(site + pathname);
      let content;
      if (configured) {
        content = JSON.stringify(configured, null, 2);
      } else {
        const filePath = extra.get(pathname) || resolve(dir, '.' + (pathname.startsWith('/') ? '' : '/') + pathname);
        if (!extra.has(pathname) && !filePath.startsWith(dir + sep)) {
          res.writeHead(403, headers);
          res.end('Forbidden');
          return;
        }
        if (!existsSync(filePath) || !statSync(filePath).isFile()) {
          res.writeHead(404, headers);
          res.end('Not found');
          return;
        }
        content = readFileSync(filePath);
      }
      res.writeHead(200, { ...headers, 'Content-Type': MIME[extname(pathname)] || 'application/octet-stream' });
      res.end(content);
    } catch {
      res.writeHead(500, headers);
      res.end('Server error');
    }
  });
  server.listen(port, '127.0.0.1', () => console.log(`Serving on http://localhost:${port} → ${dir}`));
}
console.log('TrustGate local demo. Open ' + CONFIG.local.trustgate);
