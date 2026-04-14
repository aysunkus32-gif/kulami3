// ══════════════════════════════════════════════════════════════════════
// Kulami Pro — Backend API
// Neon Serverless Postgres + Express.js
// Vercel veya Railway'e deploy edilebilir.
//
// Kurulum:
//   npm install express @neondatabase/serverless jsonwebtoken bcrypt cors
//
// .env dosyası:
//   DATABASE_URL=postgresql://user:pass@ep-xxx.neon.tech/kulamidb?sslmode=require
//   JWT_SECRET=gizli_anahtar_buraya
//   PORT=3000
// ══════════════════════════════════════════════════════════════════════

const express    = require('express');
const { neon }   = require('@neondatabase/serverless');
const jwt        = require('jsonwebtoken');
const bcrypt     = require('bcrypt');
const cors       = require('cors');

const app = express();
app.use(express.json());
app.use(cors());

const sql = neon(process.env.DATABASE_URL);
const JWT_SECRET = process.env.JWT_SECRET || 'kulami_secret_key';

// ══════════════════════════════════════════════════════════════════════
// VERİTABANI KURULUMU (ilk çalıştırmada bir kez çağırın: GET /setup)
// ══════════════════════════════════════════════════════════════════════
app.get('/setup', async (req, res) => {
  await sql`
    CREATE TABLE IF NOT EXISTS users (
      id          SERIAL PRIMARY KEY,
      username    VARCHAR(50) UNIQUE NOT NULL,
      email       VARCHAR(120) UNIQUE NOT NULL,
      password    VARCHAR(200) NOT NULL,
      score       INT DEFAULT 0,
      wins        INT DEFAULT 0,
      losses      INT DEFAULT 0,
      is_online   BOOLEAN DEFAULT FALSE,
      in_game     BOOLEAN DEFAULT FALSE,
      last_seen   TIMESTAMPTZ DEFAULT NOW(),
      vibrate_flag BOOLEAN DEFAULT FALSE,
      created_at  TIMESTAMPTZ DEFAULT NOW()
    )`;

  await sql`
    CREATE TABLE IF NOT EXISTS chat_messages (
      id         SERIAL PRIMARY KEY,
      username   VARCHAR(50) NOT NULL,
      message    TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    )`;

  await sql`
    CREATE TABLE IF NOT EXISTS invites (
      id          SERIAL PRIMARY KEY,
      from_user   VARCHAR(50) NOT NULL,
      to_user     VARCHAR(50) NOT NULL,
      game_id     VARCHAR(100) NOT NULL,
      status      VARCHAR(20) DEFAULT 'pending',
      created_at  TIMESTAMPTZ DEFAULT NOW()
    )`;

  await sql`
    CREATE TABLE IF NOT EXISTS games (
      id           VARCHAR(100) PRIMARY KEY,
      player1      VARCHAR(50) NOT NULL,
      player2      VARCHAR(50) NOT NULL,
      status       VARCHAR(20) DEFAULT 'active',
      winner       VARCHAR(50),
      score1       INT DEFAULT 0,
      score2       INT DEFAULT 0,
      created_at   TIMESTAMPTZ DEFAULT NOW()
    )`;

  res.json({ ok: true, message: 'Tablolar oluşturuldu.' });
});

// ══════════════════════════════════════════════════════════════════════
// YARDIMCI: Token doğrulama middleware
// ══════════════════════════════════════════════════════════════════════
function authMiddleware(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith('Bearer ')) {
    // Body'den de token kabul et
    const token = req.body?.token;
    if (!token) return res.status(401).json({ error: 'Yetkilendirme gerekli.' });
    try {
      req.user = jwt.verify(token, JWT_SECRET);
      return next();
    } catch {
      return res.status(401).json({ error: 'Geçersiz token.' });
    }
  }
  try {
    req.user = jwt.verify(auth.split(' ')[1], JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Geçersiz token.' });
  }
}

function generateGameId() {
  return 'game_' + Date.now() + '_' + Math.random().toString(36).substr(2, 8);
}

// ══════════════════════════════════════════════════════════════════════
// AUTH — Kayıt / Giriş
// ══════════════════════════════════════════════════════════════════════

// POST /api/auth/register
app.post('/api/auth/register', async (req, res) => {
  const { username, email, password } = req.body;
  if (!username || !email || !password) return res.status(400).json({ error: 'Tüm alanlar gerekli.' });
  if (password.length < 6) return res.status(400).json({ error: 'Şifre en az 6 karakter.' });

  try {
    const hash = await bcrypt.hash(password, 10);
    const rows = await sql`
      INSERT INTO users (username, email, password)
      VALUES (${username}, ${email}, ${hash})
      RETURNING id, username, score, wins, losses`;

    const user = rows[0];
    const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '30d' });

    res.json({ token, username: user.username, score: 0, wins: 0, losses: 0 });
  } catch (err) {
    if (err.message.includes('duplicate')) {
      res.status(409).json({ error: 'Bu kullanıcı adı veya e-posta zaten kayıtlı.' });
    } else {
      res.status(500).json({ error: 'Sunucu hatası.' });
    }
  }
});

// POST /api/auth/login
app.post('/api/auth/login', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Kullanıcı adı ve şifre gerekli.' });

  const rows = await sql`SELECT * FROM users WHERE username = ${username}`;
  if (rows.length === 0) return res.status(401).json({ error: 'Kullanıcı bulunamadı.' });

  const user = rows[0];
  const match = await bcrypt.compare(password, user.password);
  if (!match) return res.status(401).json({ error: 'Şifre yanlış.' });

  // Çevrimiçi yap
  await sql`UPDATE users SET is_online = true, last_seen = NOW() WHERE id = ${user.id}`;

  const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '30d' });

  // Skor tablosundaki sıra
  const rankRows = await sql`
    SELECT COUNT(*) + 1 AS rank FROM users WHERE score > ${user.score}`;

  res.json({
    token,
    username: user.username,
    score:    user.score,
    wins:     user.wins,
    losses:   user.losses,
    rank:     parseInt(rankRows[0].rank)
  });
});

// ══════════════════════════════════════════════════════════════════════
// ONLINE — Oyuncu listesi
// ══════════════════════════════════════════════════════════════════════

// GET /api/online/players
app.get('/api/online/players', authMiddleware, async (req, res) => {
  // Çevrimiçi say (5 dakika içinde last_seen olanlar)
  const rows = await sql`
    SELECT u.username, u.score, u.in_game, u.is_online,
      (SELECT COUNT(*) + 1 FROM users u2 WHERE u2.score > u.score) AS rank
    FROM users u
    WHERE u.is_online = true
      AND u.last_seen > NOW() - INTERVAL '5 minutes'
      AND u.username != ${req.user.username}
    ORDER BY u.score DESC
    LIMIT 50`;

  // Kendi heartbeat'i güncelle
  await sql`UPDATE users SET last_seen = NOW() WHERE id = ${req.user.id}`;

  const players = rows.map(r => ({
    username: r.username,
    score:    r.score,
    rank:     parseInt(r.rank),
    inGame:   r.in_game
  }));

  res.json({ players });
});

// ══════════════════════════════════════════════════════════════════════
// DAVET
// ══════════════════════════════════════════════════════════════════════

// POST /api/online/invite
app.post('/api/online/invite', authMiddleware, async (req, res) => {
  const { to } = req.body;
  if (!to) return res.status(400).json({ error: 'Hedef kullanıcı gerekli.' });

  const targetRows = await sql`SELECT * FROM users WHERE username = ${to}`;
  if (targetRows.length === 0) return res.status(404).json({ error: 'Kullanıcı bulunamadı.' });
  if (targetRows[0].in_game) return res.status(409).json({ error: 'Kullanıcı şu an oyunda.' });

  const gameId = generateGameId();

  // Eski bekleme davetlerini temizle
  await sql`DELETE FROM invites WHERE from_user = ${req.user.username} AND status = 'pending'`;

  await sql`
    INSERT INTO invites (from_user, to_user, game_id)
    VALUES (${req.user.username}, ${to}, ${gameId})`;

  res.json({ ok: true, gameId });
});

// GET /api/online/invites/pending
app.get('/api/online/invites/pending', authMiddleware, async (req, res) => {
  const rows = await sql`
    SELECT * FROM invites
    WHERE to_user = ${req.user.username}
      AND status = 'pending'
      AND created_at > NOW() - INTERVAL '30 seconds'
    ORDER BY created_at DESC
    LIMIT 1`;

  if (rows.length === 0) return res.json({ invite: null });

  const inv = rows[0];
  res.json({
    invite: {
      from:   inv.from_user,
      gameId: inv.game_id
    }
  });
});

// POST /api/online/accept
app.post('/api/online/accept', authMiddleware, async (req, res) => {
  const { gameId } = req.body;

  const invRows = await sql`
    SELECT * FROM invites WHERE game_id = ${gameId} AND to_user = ${req.user.username}`;
  if (invRows.length === 0) return res.status(404).json({ error: 'Davet bulunamadı.' });

  const inv = invRows[0];
  await sql`UPDATE invites SET status = 'accepted' WHERE id = ${inv.id}`;

  // Oyunu oluştur
  await sql`
    INSERT INTO games (id, player1, player2)
    VALUES (${gameId}, ${inv.from_user}, ${inv.to_user})
    ON CONFLICT (id) DO NOTHING`;

  // Her iki oyuncuyu oyunda işaretle
  await sql`UPDATE users SET in_game = true WHERE username IN (${inv.from_user}, ${inv.to_user})`;

  res.json({ ok: true, gameId });
});

// POST /api/online/reject
app.post('/api/online/reject', authMiddleware, async (req, res) => {
  const { gameId } = req.body;
  await sql`UPDATE invites SET status = 'rejected' WHERE game_id = ${gameId}`;
  res.json({ ok: true });
});

// ══════════════════════════════════════════════════════════════════════
// TİTREŞİM
// ══════════════════════════════════════════════════════════════════════

// POST /api/online/vibrate  — tüm çevrimiçi oyunculara bayrak koy
app.post('/api/online/vibrate', authMiddleware, async (req, res) => {
  await sql`
    UPDATE users SET vibrate_flag = true
    WHERE is_online = true
      AND username != ${req.user.username}
      AND last_seen > NOW() - INTERVAL '5 minutes'`;
  res.json({ ok: true });
});

// GET /api/online/vibrate/check — kendi bayrağını kontrol et
app.get('/api/online/vibrate/check', authMiddleware, async (req, res) => {
  const rows = await sql`SELECT vibrate_flag FROM users WHERE id = ${req.user.id}`;
  const flag = rows[0]?.vibrate_flag || false;
  if (flag) {
    await sql`UPDATE users SET vibrate_flag = false WHERE id = ${req.user.id}`;
  }
  res.json({ vibrate: flag.toString() });
});

// ══════════════════════════════════════════════════════════════════════
// SOHBET
// ══════════════════════════════════════════════════════════════════════

// GET /api/chat/messages?limit=50
app.get('/api/chat/messages', authMiddleware, async (req, res) => {
  const limit = parseInt(req.query.limit) || 50;
  const rows = await sql`
    SELECT username, message,
      TO_CHAR(created_at AT TIME ZONE 'Europe/Istanbul', 'HH24:MI') AS time
    FROM chat_messages
    ORDER BY created_at DESC
    LIMIT ${limit}`;

  res.json({ messages: rows.reverse() });
});

// POST /api/chat/send
app.post('/api/chat/send', authMiddleware, async (req, res) => {
  const { message } = req.body;
  if (!message || message.trim() === '') return res.status(400).json({ error: 'Mesaj boş olamaz.' });
  if (message.length > 200) return res.status(400).json({ error: 'Mesaj çok uzun.' });

  await sql`
    INSERT INTO chat_messages (username, message)
    VALUES (${req.user.username}, ${message.trim()})`;

  // 200'den fazla mesaj varsa eskilerini temizle
  await sql`
    DELETE FROM chat_messages
    WHERE id NOT IN (
      SELECT id FROM chat_messages ORDER BY created_at DESC LIMIT 200
    )`;

  res.json({ ok: true });
});

// ══════════════════════════════════════════════════════════════════════
// SKOR TABLOSU
// ══════════════════════════════════════════════════════════════════════

// GET /api/scores/top100
app.get('/api/scores/top100', authMiddleware, async (req, res) => {
  const rows = await sql`
    SELECT username, score, wins, losses
    FROM users
    ORDER BY score DESC, wins DESC
    LIMIT 100`;

  res.json({ scores: rows });
});

// POST /api/scores/submit
app.post('/api/scores/submit', authMiddleware, async (req, res) => {
  const { won, score, opponentScore } = req.body;

  // Puan hesapla
  let pointsEarned = 0;
  if (won) {
    pointsEarned = 10 + Math.max(0, score - opponentScore);
  } else {
    pointsEarned = Math.max(0, 2 - Math.floor((opponentScore - score) / 10));
  }

  if (won) {
    await sql`
      UPDATE users
      SET score  = score + ${pointsEarned},
          wins   = wins + 1,
          in_game = false
      WHERE id = ${req.user.id}`;
  } else {
    await sql`
      UPDATE users
      SET score  = GREATEST(0, score + ${pointsEarned}),
          losses = losses + 1,
          in_game = false
      WHERE id = ${req.user.id}`;
  }

  const rankRows = await sql`
    SELECT COUNT(*) + 1 AS rank
    FROM users u
    JOIN users me ON me.id = ${req.user.id}
    WHERE u.score > me.score`;

  res.json({
    ok:           true,
    pointsEarned,
    newScore:     (await sql`SELECT score FROM users WHERE id = ${req.user.id}`)[0].score,
    rank:         parseInt(rankRows[0].rank)
  });
});

// ══════════════════════════════════════════════════════════════════════
// LOGOUT (is_online = false)
// ══════════════════════════════════════════════════════════════════════
app.post('/api/auth/logout', authMiddleware, async (req, res) => {
  await sql`UPDATE users SET is_online = false, in_game = false WHERE id = ${req.user.id}`;
  res.json({ ok: true });
});

// ══════════════════════════════════════════════════════════════════════
// SUNUCUYU BAŞLAT
// ══════════════════════════════════════════════════════════════════════
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Kulami API çalışıyor → http://localhost:${PORT}`);
  console.log(`Veritabanı kurulumu için: GET /setup`);
});

module.exports = app; // Vercel için
