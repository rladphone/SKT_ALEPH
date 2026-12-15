import express from 'express';
import cors from 'cors';
import session from 'express-session';
import connectPgSimple from 'connect-pg-simple';
import rateLimit from 'express-rate-limit';
import pg from 'pg';
import { randomUUID } from 'node:crypto';
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} from '@simplewebauthn/server';

const { Pool } = pg;
const app = express();
const PORT = process.env.PORT || 3000;
const DATABASE_URL = process.env.DATABASE_URL;
const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN || 'https://rladphone.github.io';
const RP_ID = process.env.RP_ID || 'rladphone.github.io';
const RP_NAME = process.env.RP_NAME || 'Kim Yeju Portfolio';

if (!DATABASE_URL || !process.env.SESSION_SECRET) {
  console.error('DATABASE_URL and SESSION_SECRET environment variables are required.');
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ...(process.env.PGSSL === 'true' ? { ssl: { rejectUnauthorized: false } } : {}),
});

await pool.query(`
  CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY,
    username VARCHAR(40) UNIQUE NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );
  CREATE TABLE IF NOT EXISTS passkeys (
    credential_id TEXT PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    public_key BYTEA NOT NULL,
    counter BIGINT NOT NULL DEFAULT 0,
    transports TEXT[] NOT NULL DEFAULT '{}',
    device_type TEXT,
    backed_up BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );
  CREATE INDEX IF NOT EXISTS passkeys_user_id_idx ON passkeys(user_id);
  CREATE TABLE IF NOT EXISTS private_items (
    id BIGSERIAL PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );
`);

const PgStore = connectPgSimple(session);
app.set('trust proxy', 1);
app.use(cors({
  origin(origin, callback) {
    if (!origin || origin === FRONTEND_ORIGIN) return callback(null, true);
    return callback(new Error('Origin not allowed'));
  },
  credentials: true,
  methods: ['GET', 'POST', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type'],
}));
app.use(express.json({ limit: '32kb' }));
app.use(session({
  store: new PgStore({ pool, tableName: 'user_sessions', createTableIfMissing: true }),
  name: 'portfolio.sid',
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: true,
    sameSite: 'none',
    maxAge: 1000 * 60 * 60 * 8,
  },
}));

const limiter = rateLimit({ windowMs: 60_000, limit: 20, standardHeaders: 'draft-8', legacyHeaders: false });
app.use('/api/', limiter);

app.get('/health', (_req, res) => res.json({ ok: true }));

function cleanUsername(value) {
  if (typeof value !== 'string') return null;
  const username = value.trim().toLowerCase();
  return /^[a-z0-9_-]{3,40}$/.test(username) ? username : null;
}

function requireAuth(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: '패스키 로그인이 필요합니다.' });
  next();
}

function takeChallenge(req, kind) {
  const challenge = req.session.challenge;
  const challengeKind = req.session.challengeKind;
  delete req.session.challenge;
  delete req.session.challengeKind;
  if (!challenge || challengeKind !== kind) throw new Error('인증 요청이 만료되었거나 이미 사용되었습니다.');
  return challenge;
}

app.post('/api/register/options', async (req, res) => {
  try {
    const username = cleanUsername(req.body.username);
    if (!username) return res.status(400).json({ error: '아이디는 영문 소문자, 숫자, _, - 조합 3~40자로 입력하세요.' });

    let result = await pool.query('SELECT * FROM users WHERE username = $1', [username]);
    let user = result.rows[0];
    if (user && req.session.userId !== user.id) {
      const registered = await pool.query('SELECT 1 FROM passkeys WHERE user_id = $1 LIMIT 1', [user.id]);
      if (registered.rowCount) {
        return res.status(403).json({ error: '이미 패스키가 있는 계정입니다. 먼저 해당 계정으로 로그인하세요.' });
      }
    }
    if (!user) {
      const id = randomUUID();
      result = await pool.query(
        'INSERT INTO users (id, username) VALUES ($1, $2) RETURNING *',
        [id, username],
      );
      user = result.rows[0];
      await pool.query(
        `INSERT INTO private_items (user_id, title, body) VALUES
         ($1, '프로젝트 메모', '직접 작성한 프로젝트 진행 상황과 개선할 점을 기록하는 공간입니다.'),
         ($1, '개인 회고', '이번 작업에서 배운 점과 다음에 시도할 내용을 기록하는 공간입니다.'),
         ($1, '학습 계획', '앞으로 학습할 기술과 실습 목표를 정리하는 공간입니다.')`,
        [user.id],
      );
    }

    const existing = await pool.query('SELECT credential_id, transports FROM passkeys WHERE user_id = $1', [user.id]);
    const options = await generateRegistrationOptions({
      rpName: RP_NAME,
      rpID: RP_ID,
      userID: new Uint8Array(Buffer.from(user.id)),
      userName: user.username,
      userDisplayName: user.username,
      attestationType: 'none',
      excludeCredentials: existing.rows.map((item) => ({
        id: item.credential_id,
        transports: item.transports,
      })),
      authenticatorSelection: {
        residentKey: 'preferred',
        userVerification: 'required',
      },
    });

    req.session.pendingUserId = user.id;
    req.session.challenge = options.challenge;
    req.session.challengeKind = 'registration';
    res.json(options);
  } catch (error) {
    console.error('Registration options error:', error);
    res.status(500).json({ error: '패스키 등록 요청을 만들지 못했습니다.' });
  }
});

app.post('/api/register/verify', async (req, res) => {
  try {
    const challenge = takeChallenge(req, 'registration');
    const userId = req.session.pendingUserId;
    delete req.session.pendingUserId;
    if (!userId) return res.status(400).json({ error: '등록 요청이 만료되었습니다.' });

    const verification = await verifyRegistrationResponse({
      response: req.body,
      expectedChallenge: challenge,
      expectedOrigin: FRONTEND_ORIGIN,
      expectedRPID: RP_ID,
      requireUserVerification: true,
    });
    if (!verification.verified || !verification.registrationInfo) {
      return res.status(400).json({ error: '패스키 등록 검증에 실패했습니다.' });
    }

    const { credential, credentialDeviceType, credentialBackedUp } = verification.registrationInfo;
    await pool.query(
      `INSERT INTO passkeys
       (credential_id, user_id, public_key, counter, transports, device_type, backed_up)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [
        credential.id,
        userId,
        Buffer.from(credential.publicKey),
        credential.counter,
        credential.transports || [],
        credentialDeviceType,
        credentialBackedUp,
      ],
    );
    res.json({ verified: true, message: '패스키가 등록되었습니다.' });
  } catch (error) {
    console.error('Registration verification error:', error);
    res.status(400).json({ error: '패스키 등록에 실패했습니다. 새 요청으로 다시 시도하세요.' });
  }
});

app.post('/api/login/options', async (req, res) => {
  try {
    const username = cleanUsername(req.body.username);
    if (!username) return res.status(400).json({ error: '아이디 형식을 확인하세요.' });
    const userResult = await pool.query('SELECT * FROM users WHERE username = $1', [username]);
    if (!userResult.rowCount) return res.status(404).json({ error: '등록된 계정을 찾을 수 없습니다.' });
    const user = userResult.rows[0];
    const keys = await pool.query('SELECT credential_id, transports FROM passkeys WHERE user_id = $1', [user.id]);
    if (!keys.rowCount) return res.status(404).json({ error: '등록된 패스키가 없습니다.' });

    const options = await generateAuthenticationOptions({
      rpID: RP_ID,
      allowCredentials: keys.rows.map((key) => ({
        id: key.credential_id,
        transports: key.transports,
      })),
      userVerification: 'required',
    });
    req.session.loginUserId = user.id;
    req.session.challenge = options.challenge;
    req.session.challengeKind = 'authentication';
    res.json(options);
  } catch (error) {
    console.error('Login options error:', error);
    res.status(500).json({ error: '로그인 요청을 만들지 못했습니다.' });
  }
});

app.post('/api/login/verify', async (req, res) => {
  try {
    const challenge = takeChallenge(req, 'authentication');
    const userId = req.session.loginUserId;
    delete req.session.loginUserId;
    if (!userId) return res.status(400).json({ error: '로그인 요청이 만료되었습니다.' });

    const keyResult = await pool.query(
      'SELECT * FROM passkeys WHERE credential_id = $1 AND user_id = $2',
      [req.body.id, userId],
    );
    if (!keyResult.rowCount) return res.status(401).json({ error: '이 계정에 등록되지 않은 패스키입니다.' });
    const key = keyResult.rows[0];

    const verification = await verifyAuthenticationResponse({
      response: req.body,
      expectedChallenge: challenge,
      expectedOrigin: FRONTEND_ORIGIN,
      expectedRPID: RP_ID,
      credential: {
        id: key.credential_id,
        publicKey: new Uint8Array(key.public_key),
        counter: Number(key.counter),
        transports: key.transports,
      },
      requireUserVerification: false,
    });
    if (!verification.verified) return res.status(401).json({ error: '패스키 인증에 실패했습니다.' });

    await pool.query('UPDATE passkeys SET counter = $1 WHERE credential_id = $2', [
      verification.authenticationInfo.newCounter,
      key.credential_id,
    ]);
    await new Promise((resolve, reject) => req.session.regenerate((err) => err ? reject(err) : resolve()));
    req.session.userId = userId;
    await new Promise((resolve, reject) => req.session.save((err) => err ? reject(err) : resolve()));
    res.json({ verified: true, message: '로그인되었습니다.' });
  } catch (error) {
    console.error('Login verification error:', error);
    res.status(401).json({ error: '패스키 인증에 실패했습니다. 새 로그인 요청으로 다시 시도하세요.' });
  }
});

app.get('/api/passkeys', requireAuth, async (req, res) => {
  const result = await pool.query(
    'SELECT credential_id, device_type, backed_up, created_at FROM passkeys WHERE user_id = $1 ORDER BY created_at',
    [req.session.userId],
  );
  res.json({ passkeys: result.rows });
});

app.delete('/api/passkeys/:credentialId', requireAuth, async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const count = await client.query('SELECT COUNT(*)::int AS count FROM passkeys WHERE user_id = $1', [req.session.userId]);
    if (count.rows[0].count <= 1) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: '마지막 패스키는 삭제할 수 없습니다.' });
    }
    const removed = await client.query(
      'DELETE FROM passkeys WHERE credential_id = $1 AND user_id = $2 RETURNING credential_id',
      [req.params.credentialId, req.session.userId],
    );
    await client.query('COMMIT');
    if (!removed.rowCount) return res.status(404).json({ error: '패스키를 찾을 수 없습니다.' });
    res.json({ deleted: true });
  } catch (error) {
    await client.query('ROLLBACK');
    console.error('Passkey deletion error:', error);
    res.status(500).json({ error: '패스키를 삭제하지 못했습니다.' });
  } finally {
    client.release();
  }
});

app.get('/api/private', requireAuth, async (req, res) => {
  const result = await pool.query(
    'SELECT id, title, body, created_at FROM private_items WHERE user_id = $1 ORDER BY id',
    [req.session.userId],
  );
  res.set('Cache-Control', 'no-store');
  res.json({ items: result.rows });
});

app.post('/api/logout', (req, res) => {
  req.session.destroy((error) => {
    if (error) return res.status(500).json({ error: '로그아웃에 실패했습니다.' });
    res.clearCookie('portfolio.sid', { httpOnly: true, secure: true, sameSite: 'none' });
    res.json({ loggedOut: true });
  });
});

app.listen(PORT, () => console.log(`WebAuthn API listening on port ${PORT}`));
