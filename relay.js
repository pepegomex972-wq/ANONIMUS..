// RELÉ DE MENSAJERÍA EN MEMORIA - v2
// Mejora del prototipo original: validación, límites, limpieza, rate-limit de login,
// sesiones más robustas, control de tamaño, CORS opcional, headers de seguridad y errores.
// Sigue siendo un prototipo: NO sustituye HTTPS, persistencia ni un protocolo E2E auditado.
'use strict';

const http = require('node:http');
const crypto = require('node:crypto');

const MAX_BODY = 200_000;
const MAX_ENVELOPE = 65_536;
const USERNAME_RE = /^[a-z0-9_]{3,24}$/;
const B64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

function createRelay(opts = {}) {
  const now = opts.now || (() => Date.now());
  const cfg = {
    maxFailedLogins: 5,
    lockMs: 5 * 60 * 1000,
    invitesPerDay: 20,
    defaultTtlMs: 30 * 24 * 3600 * 1000,
    maxMessageTtlMs: 7 * 24 * 3600 * 1000,
    sessionTtlMs: 30 * 24 * 3600 * 1000,
    maxPending: 1000,
    registrationsPerIpPerHour: 20,
    loginAttemptsPerIpPerMinute: 60,
    maxGhosts: 10_000,
    maxSeen: 100_000,
    sweepEveryMs: 30_000,
    maxConnectionsPerIp: 20,
    corsOrigin: null,
    ...opts.config,
  };

  const accounts = new Map();
  const byId = new Map();
  const sessions = new Map();          // sha256(token) -> {id, exp}
  const invites = new Map();           // sha256(code) -> invite
  const links = new Set();             // ordered pair of ids
  const blocks = new Set();            // blocker|blocked
  const mailbox = new Map();           // id -> messages
  const seen = new Map();              // from|msgId -> mailbox id
  const inviteLog = new Map();
  const loginLog = new Map();
  const ghosts = new Map();
  const regLog = new Map();
  const connections = new Map();
  const pepper = crypto.randomBytes(32);

  const h = (value) => crypto.createHash('sha256').update(String(value)).digest('hex');
  const rid = () => crypto.randomUUID();
  const pair = (a, b) => [a, b].sort().join('|');
  const isB64 = (v, bytes) => {
    if (typeof v !== 'string' || v.length < 4 || !B64_RE.test(v)) return false;
    try { return Buffer.from(v, 'base64').length === bytes; } catch { return false; }
  };
  const cleanList = (map, windowMs) => {
    for (const [k, arr] of map) {
      const fresh = arr.filter((t) => t > now() - windowMs);
      if (fresh.length) map.set(k, fresh); else map.delete(k);
    }
  };

  function rateLimit(map, key, limit, windowMs) {
    const arr = (map.get(key) || []).filter((t) => t > now() - windowMs);
    if (arr.length >= limit) return false;
    arr.push(now());
    map.set(key, arr);
    return true;
  }

  function enqueue(toId, fromId, envelope, kind, ttlMs, clientId) {
    const ttl = Math.min(Math.max(Number(ttlMs) || cfg.defaultTtlMs, 60_000), cfg.maxMessageTtlMs);
    const box = mailbox.get(toId) || [];
    const item = {
      id: rid(), from: fromId, envelope, kind,
      clientId: clientId || null,
      sentAt: now(), expiresAt: now() + ttl,
      deliveredAt: null,
    };
    box.push(item);
    mailbox.set(toId, box);
    return item;
  }

  function sweep() {
    const t = now();
    for (const [id, box] of mailbox) {
      const fresh = box.filter((m) => m.expiresAt > t);
      if (fresh.length) mailbox.set(id, fresh); else mailbox.delete(id);
    }
    for (const [k, inv] of invites) if (inv.expiresAt <= t || inv.uses >= inv.maxUses) invites.delete(k);
    for (const [k, ses] of sessions) if (ses.exp <= t) sessions.delete(k);
    for (const [k, v] of seen) if (!mailboxHas(v)) seen.delete(k);
    cleanList(inviteLog, 24 * 3600 * 1000);
    cleanList(regLog, 3600 * 1000);
    cleanList(loginLog, 60 * 1000);
  }

  function mailboxHas(messageId) {
    for (const box of mailbox.values()) if (box.some((m) => m.id === messageId)) return true;
    return false;
  }

  function deleteAccount(acc) {
    accounts.delete(acc.username);
    byId.delete(acc.id);
    mailbox.delete(acc.id);
    inviteLog.delete(acc.id);
    for (const [k, v] of sessions) if (v.id === acc.id) sessions.delete(k);
    for (const k of [...links]) if (k.split('|').includes(acc.id)) links.delete(k);
    for (const [k, v] of invites) if (v.creatorId === acc.id) invites.delete(k);
    for (const k of [...blocks]) if (k.startsWith(acc.id + '|') || k.endsWith('|' + acc.id)) blocks.delete(k);
  }

  const routes = {
    'POST /v1/register': (req, body) => {
      const ip = req.socket.remoteAddress || 'unknown';
      if (!rateLimit(regLog, ip, cfg.registrationsPerIpPerHour, 3600 * 1000))
        return [429, { error: 'demasiados_registros' }];

      const { username, kdfSalt, authKey, keyBlob, identityKey } = body;
      if (!USERNAME_RE.test(username || '')) return [400, { error: 'usuario_invalido' }];
      if (!isB64(kdfSalt, 16) || !isB64(authKey, 32) || !isB64(identityKey, 88) ||
          typeof keyBlob !== 'string' || keyBlob.length < 1 || keyBlob.length > 4096)
        return [400, { error: 'datos_invalidos' }];
      if (accounts.has(username)) return [409, { error: 'usuario_ocupado' }];

      const authSalt = crypto.randomBytes(16);
      const authHash = crypto.createHmac('sha256', authSalt)
        .update(Buffer.from(authKey, 'base64')).digest();
      const acc = {
        id: rid(), username, kdfSalt, authSalt, authHash,
        keyBlob, identityKey, failed: 0, lockedUntil: 0,
      };
      accounts.set(username, acc);
      byId.set(acc.id, acc);
      return [201, { id: acc.id }];
    },

    'POST /v1/login/params': (req, body) => {
      const username = String(body.username || '');
      const acc = accounts.get(username);
      const salt = acc ? acc.kdfSalt : crypto.createHmac('sha256', pepper)
        .update(username).digest().subarray(0, 16).toString('base64');
      return [200, { kdfSalt: salt }];
    },

    'POST /v1/login': (req, body) => {
      const ip = req.socket.remoteAddress || 'unknown';
      if (!rateLimit(loginLog, ip, cfg.loginAttemptsPerIpPerMinute, 60_000))
        return [429, { error: 'demasiados_intentos' }];

      const username = String(body.username || '');
      const acc = accounts.get(username);
      if (!acc) {
        const g = ghosts.get(username) || { failed: 0, lockedUntil: 0 };
        if (g.lockedUntil > now()) return [429, { error: 'bloqueada', retryAfterMs: g.lockedUntil - now() }];
        g.failed++;
        if (g.failed >= cfg.maxFailedLogins) { g.failed = 0; g.lockedUntil = now() + cfg.lockMs; }
        ghosts.set(username, g);
        if (ghosts.size > cfg.maxGhosts) ghosts.delete(ghosts.keys().next().value);
        return [401, { error: 'datos_incorrectos' }];
      }

      if (acc.lockedUntil > now()) return [429, { error: 'bloqueada', retryAfterMs: acc.lockedUntil - now() }];
      let ok = false;
      if (isB64(body.authKey, 32)) {
        const got = crypto.createHmac('sha256', acc.authSalt)
          .update(Buffer.from(body.authKey, 'base64')).digest();
        ok = crypto.timingSafeEqual(got, acc.authHash);
      }
      if (!ok) {
        acc.failed++;
        if (acc.failed >= cfg.maxFailedLogins) { acc.failed = 0; acc.lockedUntil = now() + cfg.lockMs; }
        return [401, { error: 'datos_incorrectos' }];
      }
      acc.failed = 0;
      const token = crypto.randomBytes(32).toString('hex');
      sessions.set(h(token), { id: acc.id, exp: now() + cfg.sessionTtlMs });
      return [200, { token, expiresAt: now() + cfg.sessionTtlMs, keyBlob: acc.keyBlob }];
    },

    'GET /v1/identity-key': (req, body, me) => {
      const u = new URL(req.url, 'http://relay').searchParams.get('username');
      const t = accounts.get(u);
      if (!t || !links.has(pair(me.id, t.id))) return [404, { error: 'sin_vinculo' }];
      return [200, { identityKey: t.identityKey }];
    },

    'DELETE /v1/session': (req) => {
      const tok = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
      if (tok) sessions.delete(h(tok));
      return [204, null];
    },

    'DELETE /v1/account': (req, body, me) => {
      deleteAccount(me);
      return [204, null];
    },

    'POST /v1/invites': (req, body, me) => {
      const day = 24 * 3600 * 1000;
      const log = (inviteLog.get(me.id) || []).filter((t) => t > now() - day);
      if (log.length >= cfg.invitesPerDay) return [429, { error: 'limite_de_invitaciones' }];
      log.push(now()); inviteLog.set(me.id, log);
      const code = crypto.randomBytes(16).toString('base64url');
      const ttl = Math.min(Math.max(Number(body.ttlMs) || 3600000, 60_000), 7 * day);
      invites.set(h(code), { creatorId: me.id, expiresAt: now() + ttl, maxUses: 1, uses: 0 });
      return [201, { code, expiresAt: now() + ttl }];
    },

    'POST /v1/invites/redeem': (req, body, me) => {
      const inv = invites.get(h(String(body.code || '')));
      if (!inv || inv.expiresAt <= now() || inv.uses >= inv.maxUses)
        return [404, { error: 'invitacion_invalida' }];
      if (inv.creatorId === me.id) return [400, { error: 'invitacion_propia' }];
      if (blocks.has(inv.creatorId + '|' + me.id) || blocks.has(me.id + '|' + inv.creatorId))
        return [404, { error: 'invitacion_invalida' }];
      inv.uses++;
      links.add(pair(inv.creatorId, me.id));
      return [200, { with: byId.get(inv.creatorId).username }];
    },

    'POST /v1/blocks': (req, body, me) => {
      const username = String(body.username || '');
      const t = accounts.get(username);
      if (!t || t.id === me.id) return [404, { error: 'no_existe' }];
      blocks.add(me.id + '|' + t.id);
      links.delete(pair(me.id, t.id));
      return [204, null];
    },

    'POST /v1/mailbox': (req, body, me) => {
      const to = accounts.get(String(body.to || ''));
      if (!to || !links.has(pair(me.id, to.id))) return [404, { error: 'sin_vinculo' }];
      if (blocks.has(to.id + '|' + me.id)) return [202, { id: rid() }];
      if (typeof body.envelope !== 'string' || Buffer.byteLength(body.envelope, 'utf8') > MAX_ENVELOPE)
        return [413, { error: 'sobre_muy_grande' }];
      if (typeof body.msgId !== 'string' || body.msgId.length < 1 || body.msgId.length > 128)
        return [400, { error: 'msgId_invalido' }];

      const pending = (mailbox.get(to.id) || []).filter((m) => m.kind === 'message').length;
      if (pending >= cfg.maxPending) return [429, { error: 'buzon_lleno' }];

      const key = me.id + '|' + body.msgId;
      if (seen.has(key)) return [202, { id: seen.get(key), duplicate: true }];
      if (seen.size >= cfg.maxSeen) seen.delete(seen.keys().next().value);

      const item = enqueue(to.id, me.id, body.envelope, 'message', body.ttlMs, body.msgId);
      seen.set(key, item.id);
      return [202, { id: item.id }];
    },

    'GET /v1/mailbox': (req, body, me) => {
      sweep();
      const box = mailbox.get(me.id) || [];
      for (const m of box) {
        if (m.kind === 'message' && !m.deliveredAt) {
          m.deliveredAt = now();
          enqueue(m.from, me.id,
            JSON.stringify({ for: m.clientId, state: 'delivered' }),
            'receipt', 24 * 3600 * 1000);
        }
      }
      return [200, { items: box.map((m) => ({
        id: m.id,
        from: byId.get(m.from)?.username || null,
        kind: m.kind,
        envelope: m.envelope,
        sentAt: m.sentAt,
      })) }];
    },

    'POST /v1/mailbox/ack': (req, body, me) => {
      if (!Array.isArray(body.ids) || body.ids.length > 1000)
        return [400, { error: 'ids_invalidos' }];
      const ids = new Set(body.ids.filter((x) => typeof x === 'string'));
      mailbox.set(me.id, (mailbox.get(me.id) || []).filter((m) => !ids.has(m.id)));
      return [204, null];
    },

    'POST /v1/receipts': (req, body, me) => {
      const to = accounts.get(String(body.to || ''));
      if (!to || !links.has(pair(me.id, to.id))) return [404, { error: 'sin_vinculo' }];
      if (blocks.has(to.id + '|' + me.id)) return [204, null];
      if (typeof body.msgId !== 'string' || body.msgId.length > 128)
        return [400, { error: 'msgId_invalido' }];
      enqueue(to.id, me.id, JSON.stringify({ for: body.msgId, state: 'read' }), 'receipt', 24 * 3600 * 1000);
      return [204, null];
    },
  };

  const PUBLIC = new Set(['POST /v1/register', 'POST /v1/login', 'POST /v1/login/params']);

  const server = http.createServer({ maxHeaderSize: 16 * 1024 }, (req, res) => {
    const ip = req.socket.remoteAddress || 'unknown';
    const active = (connections.get(ip) || 0) + 1;
    connections.set(ip, active);
    if (active > cfg.maxConnectionsPerIp) {
      connections.set(ip, active - 1);
      res.writeHead(429, { 'content-type': 'application/json; charset=utf-8' });
      return res.end(JSON.stringify({ error: 'demasiadas_conexiones' }));
    }

    res.setHeader('content-type', 'application/json; charset=utf-8');
    res.setHeader('x-content-type-options', 'nosniff');
    res.setHeader('cache-control', 'no-store');
    if (cfg.corsOrigin) {
      res.setHeader('access-control-allow-origin', cfg.corsOrigin);
      res.setHeader('access-control-allow-headers', 'content-type, authorization');
      res.setHeader('access-control-allow-methods', 'GET,POST,DELETE,OPTIONS');
    }
    if (req.method === 'OPTIONS') { res.writeHead(204); res.end(); return; }

    let raw = '';
    let aborted = false;
    req.setTimeout(15_000, () => { aborted = true; req.destroy(); });
    req.on('data', (chunk) => {
      if (aborted) return;
      raw += chunk.toString('utf8');
      if (Buffer.byteLength(raw, 'utf8') > MAX_BODY) { aborted = true; req.destroy(); }
    });
    req.on('end', () => {
      try {
        const key = req.method + ' ' + req.url.split('?')[0];
        const fn = routes[key];
        if (!fn) return send(404, { error: 'ruta' });

        let body = {};
        try { body = raw ? JSON.parse(raw) : {}; }
        catch { return send(400, { error: 'json' }); }
        if (!body || typeof body !== 'object' || Array.isArray(body))
          return send(400, { error: 'json_invalido' });

        let me = null;
        if (!PUBLIC.has(key)) {
          const tok = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
          const ses = tok ? sessions.get(h(tok)) : null;
          if (ses && ses.exp <= now()) sessions.delete(h(tok));
          me = ses && ses.exp > now() ? byId.get(ses.id) : null;
          if (!me) return send(401, { error: 'sin_sesion' });
        }

        const result = fn(req, body, me);
        return send(result[0], result[1]);
      } catch (err) {
        // No se expone el error interno al cliente.
        console.error('[relay]', err && err.stack ? err.stack : err);
        return send(500, { error: 'error_interno' });
      }
    });

    function send(code, obj) {
      if (res.writableEnded) return;
      res.writeHead(code);
      res.end(obj === null ? '' : JSON.stringify(obj));
    }

    res.on('finish', () => {
      const n = connections.get(ip) || 1;
      if (n <= 1) connections.delete(ip); else connections.set(ip, n - 1);
    });
    res.on('close', () => {
      if (!res.writableFinished) {
        const n = connections.get(ip) || 1;
        if (n <= 1) connections.delete(ip); else connections.set(ip, n - 1);
      }
    });
  });

  const timer = setInterval(sweep, cfg.sweepEveryMs);
  timer.unref?.();

  return {
    server,
    sweep,
    close: () => { clearInterval(timer); server.close(); },
    _state: { accounts, byId, sessions, invites, links, blocks, mailbox },
  };
}

module.exports = { createRelay };

if (require.main === module) {
  const { server } = createRelay();
  const port = Number(process.env.PORT || 8787);
  server.listen(port, () => console.log(`Relé de prueba escuchando en http://127.0.0.1:${port}`));
}

/*
LIMITES IMPORTANTES
- Sigue siendo memoria: reiniciar el proceso borra cuentas, sesiones y mensajes.
- El servidor debe estar detrás de HTTPS en producción. Este archivo no crea TLS.
- El servidor recibe authKey, no la contraseña; aun así, un verificador robado permite ataques
  offline contra authKey débiles. Un protocolo como OPAQUE/PAKE es una mejora de arquitectura.
- El relay no descifra envelope: el cifrado de extremo a extremo debe implementarse en el cliente.
- No hay persistencia, replicación, múltiples dispositivos ni auditoría criptográfica del protocolo.
*/
