/* ApnaSeat Worker — Google sign-in and the shared swap data, on this app's own
 * Cloudflare account resources. Nothing here reads or calls SkipWait.
 *
 * Design, and why it is this shape:
 *   - Server-side authorization-code flow with PKCE. The browser never sees the
 *     client secret; the Worker exchanges the code and verifies the ID token.
 *   - Session is an httpOnly, SameSite=Lax, Secure cookie holding a random
 *     token; the token's SHA-256 lives in D1. No user id or email in the cookie.
 *   - Privacy: a trip row stores no PNR, no name, no contact. The board returns
 *     only train, date, class, coach, berth, berth type and a generated alias.
 *     Reading a trip or a request requires the session that owns it.
 *   - No payments. No official-PNR claim. Nothing here talks to IRCTC.
 *
 * Bindings: DB (D1), ASSETS, GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET (secrets).
 */

const JSON_HEADERS = {
  'content-type': 'application/json; charset=utf-8',
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
}

const json = (body, status = 200, extra = {}) =>
  new Response(JSON.stringify(body), { status, headers: { ...JSON_HEADERS, ...extra } })

const bad = (message, status = 400) => json({ error: message }, status)

const SESSION_COOKIE = 'apnaseat_session'
const STATE_COOKIE = 'apnaseat_oauth'
const SESSION_DAYS = 30

const now = () => Date.now()

function randomToken(bytes = 32) {
  const buf = new Uint8Array(bytes)
  crypto.getRandomValues(buf)
  return [...buf].map((b) => b.toString(16).padStart(2, '0')).join('')
}

async function sha256(value) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(value)))
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('')
}

function b64url(bytes) {
  let str = ''
  for (const b of new Uint8Array(bytes)) str += String.fromCharCode(b)
  return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function readCookie(request, name) {
  const header = request.headers.get('cookie') || ''
  for (const part of header.split(';')) {
    const [key, ...rest] = part.trim().split('=')
    if (key === name) return decodeURIComponent(rest.join('='))
  }
  return null
}

function cookie(name, value, { maxAge, sameSite = 'Lax' } = {}) {
  const bits = [`${name}=${encodeURIComponent(value)}`, 'Path=/', 'HttpOnly', 'Secure', `SameSite=${sameSite}`]
  if (typeof maxAge === 'number') bits.push(`Max-Age=${maxAge}`)
  return bits.join('; ')
}

/* ---------------------------------------------------------------- schema -- */

let schemaReady = false
async function ensureSchema(env) {
  if (schemaReady) return
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      google_sub TEXT NOT NULL UNIQUE,
      email TEXT,
      created_at INTEGER NOT NULL)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS trips (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      train TEXT NOT NULL,
      travel_date TEXT NOT NULL,
      class_code TEXT NOT NULL,
      coach TEXT NOT NULL,
      berth TEXT NOT NULL,
      berth_type TEXT NOT NULL,
      alias TEXT NOT NULL,
      open INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS requests (
      id TEXT PRIMARY KEY,
      from_trip TEXT NOT NULL,
      to_trip TEXT NOT NULL,
      status TEXT NOT NULL,
      created_at INTEGER NOT NULL)`),
    env.DB.prepare('CREATE UNIQUE INDEX IF NOT EXISTS requests_pair ON requests(from_trip, to_trip)'),
    env.DB.prepare('CREATE INDEX IF NOT EXISTS trips_board ON trips(train, travel_date, open)'),
    env.DB.prepare('CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id)'),
  ])
  schemaReady = true
}

/* --------------------------------------------------------------- session -- */

async function currentUser(request, env) {
  const token = readCookie(request, SESSION_COOKIE)
  if (!token) return null
  const hash = await sha256(token)
  const row = await env.DB.prepare(
    'SELECT s.user_id, s.expires_at, u.email FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?',
  )
    .bind(hash)
    .first()
  if (!row) return null
  if (row.expires_at < now()) {
    await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(hash).run()
    return null
  }
  return { id: row.user_id, email: row.email }
}

async function startSession(env, userId) {
  const token = randomToken()
  const expires = now() + SESSION_DAYS * 24 * 60 * 60 * 1000
  await env.DB.prepare('INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)')
    .bind(await sha256(token), userId, now(), expires)
    .run()
  return { token, maxAge: SESSION_DAYS * 24 * 60 * 60 }
}

/* ------------------------------------------------------------------ auth -- */

function redirectUri(request) {
  const url = new URL(request.url)
  return `${url.origin}/auth/callback`
}

async function authStart(request, env) {
  const clientId = env.GOOGLE_CLIENT_ID
  if (!clientId) return bad('sign-in is not configured', 503)

  const state = randomToken(16)
  const verifier = randomToken(32)
  const challenge = b64url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)))

  const auth = new URL('https://accounts.google.com/o/oauth2/v2/auth')
  auth.searchParams.set('client_id', clientId)
  auth.searchParams.set('redirect_uri', redirectUri(request))
  auth.searchParams.set('response_type', 'code')
  auth.searchParams.set('scope', 'openid email profile')
  auth.searchParams.set('state', state)
  auth.searchParams.set('code_challenge', challenge)
  auth.searchParams.set('code_challenge_method', 'S256')
  auth.searchParams.set('prompt', 'select_account')

  /* State and verifier ride in an HttpOnly cookie, so the callback can prove
     the round-trip started here and finish the PKCE exchange. */
  const payload = btoa(JSON.stringify({ state, verifier })).replace(/=+$/, '')
  return new Response(null, {
    status: 302,
    headers: {
      location: auth.toString(),
      'set-cookie': cookie(STATE_COOKIE, payload, { maxAge: 600 }),
      'cache-control': 'no-store',
    },
  })
}

let jwksCache = { keys: null, at: 0 }

async function googleKeys() {
  if (jwksCache.keys && now() - jwksCache.at < 60 * 60 * 1000) return jwksCache.keys
  const res = await fetch('https://www.googleapis.com/oauth2/v3/certs')
  const body = await res.json()
  jwksCache = { keys: body.keys, at: now() }
  return body.keys
}

function decodeSegment(segment) {
  const padded = segment.replace(/-/g, '+').replace(/_/g, '/')
  const binary = atob(padded + '='.repeat((4 - (padded.length % 4)) % 4))
  const bytes = new Uint8Array([...binary].map((c) => c.charCodeAt(0)))
  return JSON.parse(new TextDecoder().decode(bytes))
}

async function verifyIdToken(idToken, clientId) {
  const [headerB64, payloadB64, signatureB64] = String(idToken).split('.')
  if (!headerB64 || !payloadB64 || !signatureB64) throw new Error('malformed id token')
  const header = decodeSegment(headerB64)
  const payload = decodeSegment(payloadB64)
  if (header.alg !== 'RS256') throw new Error('unexpected alg')

  const keys = await googleKeys()
  const jwk = (keys || []).find((k) => k.kid === header.kid)
  if (!jwk) throw new Error('unknown signing key')

  const key = await crypto.subtle.importKey(
    'jwk',
    { kty: jwk.kty, n: jwk.n, e: jwk.e, alg: 'RS256', ext: true },
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['verify'],
  )
  const signed = new TextEncoder().encode(`${headerB64}.${payloadB64}`)
  const sig = Uint8Array.from(atob(signatureB64.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, sig, signed)
  if (!ok) throw new Error('bad signature')

  const audiences = [].concat(payload.aud || [])
  if (!audiences.includes(clientId)) throw new Error('wrong audience')
  if (!['https://accounts.google.com', 'accounts.google.com'].includes(payload.iss)) throw new Error('wrong issuer')
  if (typeof payload.exp !== 'number' || payload.exp * 1000 < now() - 60_000) throw new Error('expired')
  if (!payload.sub) throw new Error('no subject')
  return payload
}

async function authCallback(request, env) {
  const url = new URL(request.url)
  const code = url.searchParams.get('code')
  const state = url.searchParams.get('state')
  const raw = readCookie(request, STATE_COOKIE)
  if (!code || !state || !raw) return bad('sign-in could not be completed', 400)

  let saved
  try {
    saved = JSON.parse(atob(raw))
  } catch {
    return bad('sign-in could not be completed', 400)
  }
  if (!saved || saved.state !== state) return bad('sign-in could not be completed', 400)

  const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      code,
      client_id: env.GOOGLE_CLIENT_ID,
      client_secret: env.GOOGLE_CLIENT_SECRET,
      redirect_uri: redirectUri(request),
      grant_type: 'authorization_code',
      code_verifier: saved.verifier,
    }),
  })
  if (!tokenRes.ok) return bad('sign-in could not be completed', 400)
  const tokens = await tokenRes.json()

  let claims
  try {
    claims = await verifyIdToken(tokens.id_token, env.GOOGLE_CLIENT_ID)
  } catch {
    return bad('sign-in could not be verified', 400)
  }

  const existing = await env.DB.prepare('SELECT id FROM users WHERE google_sub = ?').bind(claims.sub).first()
  let userId = existing?.id
  if (!userId) {
    userId = crypto.randomUUID()
    await env.DB.prepare('INSERT INTO users (id, google_sub, email, created_at) VALUES (?, ?, ?, ?)')
      .bind(userId, claims.sub, claims.email || null, now())
      .run()
  }

  const session = await startSession(env, userId)
  const headers = new Headers({ location: '/' })
  headers.append('set-cookie', cookie(SESSION_COOKIE, session.token, { maxAge: session.maxAge }))
  headers.append('set-cookie', cookie(STATE_COOKIE, '', { maxAge: 0 }))
  headers.set('cache-control', 'no-store')
  return new Response(null, { status: 302, headers })
}

async function authMe(request, env) {
  const user = await currentUser(request, env)
  if (!user) return json({ signedIn: false })
  return json({ signedIn: true, email: user.email })
}

async function authOut(request, env) {
  const token = readCookie(request, SESSION_COOKIE)
  if (token) await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(await sha256(token)).run()
  return json({ signedIn: false }, 200, { 'set-cookie': cookie(SESSION_COOKIE, '', { maxAge: 0 }) })
}

/* ------------------------------------------------------------------ data -- */

function publicTrip(row) {
  return {
    id: row.id,
    train: row.train,
    date: row.travel_date,
    classCode: row.class_code,
    coach: row.coach,
    berth: row.berth,
    berthType: row.berth_type,
    alias: row.alias,
    open: !!row.open,
  }
}

const clean = (value, max) => String(value ?? '').trim().slice(0, max)

async function readJson(request) {
  try {
    return await request.json()
  } catch {
    return null
  }
}

async function createTrip(request, env, user) {
  const body = await readJson(request)
  if (!body) return bad('body must be JSON')
  const train = clean(body.train, 8)
  const date = clean(body.date, 10)
  const classCode = clean(body.classCode, 4)
  const coach = clean(body.coach, 6)
  const berth = clean(body.berth, 6)
  const berthType = clean(body.berthType, 16)
  if (!train || !date || !classCode || !coach || !berth) {
    return bad('train, date, classCode, coach and berth are required')
  }
  const id = crypto.randomUUID()
  const alias = `Coach ${coach} · Berth ${berth}`
  await env.DB.prepare(
    `INSERT INTO trips (id, user_id, train, travel_date, class_code, coach, berth, berth_type, alias, open, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`,
  )
    .bind(id, user.id, train, date, classCode, coach, berth, berthType, alias, now())
    .run()
  const row = await env.DB.prepare('SELECT * FROM trips WHERE id = ?').bind(id).first()
  return json({ trip: publicTrip(row) })
}

async function myTrips(env, user) {
  const { results } = await env.DB.prepare('SELECT * FROM trips WHERE user_id = ? ORDER BY created_at DESC LIMIT 50')
    .bind(user.id)
    .all()
  return json({ trips: (results ?? []).map(publicTrip) })
}

async function setOpen(request, env, user, id) {
  const body = await readJson(request)
  const row = await env.DB.prepare('SELECT * FROM trips WHERE id = ?').bind(id).first()
  if (!row) return bad('unknown trip', 404)
  if (row.user_id !== user.id) return bad('not your trip', 403)
  const open = body?.open === false ? 0 : 1
  await env.DB.prepare('UPDATE trips SET open = ? WHERE id = ?').bind(open, id).run()
  return json({ trip: { ...publicTrip(row), open: !!open } })
}

async function board(url, env) {
  const train = clean(url.searchParams.get('train'), 8)
  const date = clean(url.searchParams.get('date'), 10)
  if (!train || !date) return bad('train and date are required')
  const { results } = await env.DB.prepare(
    'SELECT * FROM trips WHERE train = ? AND travel_date = ? AND open = 1 ORDER BY created_at LIMIT 50',
  )
    .bind(train, date)
    .all()
  return json({ trips: (results ?? []).map(publicTrip) })
}

async function askSwap(request, env, user) {
  const body = await readJson(request)
  const fromId = clean(body?.fromTripId, 64)
  const toId = clean(body?.toTripId, 64)
  if (!fromId || !toId) return bad('fromTripId and toTripId are required')
  if (fromId === toId) return bad('cannot ask yourself')

  const from = await env.DB.prepare('SELECT * FROM trips WHERE id = ?').bind(fromId).first()
  if (!from) return bad('unknown trip', 404)
  if (from.user_id !== user.id) return bad('not your trip', 403)

  const to = await env.DB.prepare('SELECT * FROM trips WHERE id = ?').bind(toId).first()
  if (!to) return bad('unknown trip', 404)
  if (to.train !== from.train || to.travel_date !== from.travel_date) {
    return bad('that berth is on a different train or date')
  }

  const existing = await env.DB.prepare('SELECT * FROM requests WHERE from_trip = ? AND to_trip = ?')
    .bind(fromId, toId)
    .first()
  if (existing) {
    if (existing.status === 'declined') {
      await env.DB.prepare("UPDATE requests SET status = 'sent', created_at = ? WHERE id = ?")
        .bind(now(), existing.id)
        .run()
      return json({ request: { id: existing.id, status: 'sent' } })
    }
    return json({ request: { id: existing.id, status: existing.status } })
  }

  const id = crypto.randomUUID()
  await env.DB.prepare("INSERT INTO requests (id, from_trip, to_trip, status, created_at) VALUES (?, ?, ?, 'sent', ?)")
    .bind(id, fromId, toId, now())
    .run()
  return json({ request: { id, status: 'sent' } })
}

async function inbox(env, user) {
  const { results } = await env.DB.prepare(
    `SELECT r.id, r.status, r.created_at, t.id AS trip_id, t.coach, t.berth, t.berth_type, t.class_code
       FROM requests r
       JOIN trips t ON t.id = r.from_trip
       JOIN trips mine ON mine.id = r.to_trip
      WHERE mine.user_id = ? ORDER BY r.created_at DESC LIMIT 50`,
  )
    .bind(user.id)
    .all()
  return json({
    requests: (results ?? []).map((r) => ({
      id: r.id,
      status: r.status,
      from: { tripId: r.trip_id, classCode: r.class_code, coach: r.coach, berth: r.berth, berthType: r.berth_type },
    })),
  })
}

async function answerRequest(request, env, user, id) {
  const body = await readJson(request)
  const status = body?.status === 'declined' ? 'declined' : 'accepted'
  const row = await env.DB.prepare(
    `SELECT r.*, mine.user_id AS owner FROM requests r JOIN trips mine ON mine.id = r.to_trip WHERE r.id = ?`,
  )
    .bind(id)
    .first()
  if (!row) return bad('unknown request', 404)
  if (row.owner !== user.id) return bad('not your request', 403)
  if (row.status !== 'sent') return json({ request: { id, status: row.status } })
  await env.DB.prepare('UPDATE requests SET status = ? WHERE id = ?').bind(status, id).run()
  return json({ request: { id, status } })
}

async function myOutbox(env, user) {
  const { results } = await env.DB.prepare(
    `SELECT r.id, r.status, t.id AS trip_id, t.coach, t.berth, t.berth_type, t.class_code
       FROM requests r
       JOIN trips t ON t.id = r.to_trip
       JOIN trips mine ON mine.id = r.from_trip
      WHERE mine.user_id = ? ORDER BY r.created_at DESC LIMIT 50`,
  )
    .bind(user.id)
    .all()
  return json({
    sent: (results ?? []).map((r) => ({
      id: r.id,
      status: r.status,
      to: { tripId: r.trip_id, classCode: r.class_code, coach: r.coach, berth: r.berth, berthType: r.berth_type },
    })),
  })
}

/* ------------------------------------------------------------------ api -- */

async function api(request, env, url) {
  const path = url.pathname
  const method = request.method.toUpperCase()

  if (path === '/api/health') return json({ ok: true, auth: !!env.GOOGLE_CLIENT_ID })

  if (path === '/auth/google/start') return authStart(request, env)
  if (path === '/auth/callback') return authCallback(request, env)
  if (path === '/api/me') return authMe(request, env)
  if (path === '/api/signout' && method === 'POST') return authOut(request, env)

  const needsSession = path.startsWith('/api/trips') || path.startsWith('/api/requests') || path === '/api/board' || path === '/api/inbox'
  if (!needsSession) return bad('not found', 404)

  await ensureSchema(env)
  const user = await currentUser(request, env)
  if (!user) return bad('sign in first', 401)

  if (path === '/api/trips' && method === 'GET') return myTrips(env, user)
  if (path === '/api/trips' && method === 'POST') return createTrip(request, env, user)
  if (path === '/api/board' && method === 'GET') return board(url, env)
  if (path === '/api/requests' && method === 'POST') return askSwap(request, env, user)
  if (path === '/api/inbox' && method === 'GET') return inbox(env, user)
  if (path === '/api/outbox' && method === 'GET') return myOutbox(env, user)

  const openMatch = path.match(/^\/api\/trips\/([^/]+)\/open$/)
  if (openMatch && method === 'POST') return setOpen(request, env, user, openMatch[1])

  const answerMatch = path.match(/^\/api\/requests\/([^/]+)\/answer$/)
  if (answerMatch && method === 'POST') return answerRequest(request, env, user, answerMatch[1])

  return bad('not found', 404)
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url)
    if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/auth/')) {
      try {
        return await api(request, env, url)
      } catch (error) {
        return json({ error: 'server error' }, 500)
      }
    }
    return env.ASSETS.fetch(request)
  },
}
