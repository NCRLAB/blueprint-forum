 const express = require('express');
const cors = require('cors');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
app.use(cors());
app.use(express.json());

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL && !process.env.DATABASE_URL.includes('localhost')
    ? { rejectUnauthorized: false }
    : false
});

const JWT_SECRET = process.env.JWT_SECRET || 'blueprint_dev_secret';

async function initDB() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      is_banned BOOLEAN DEFAULT FALSE,
      ban_until TIMESTAMP NULL,
      ban_reason TEXT,
      is_muted BOOLEAN DEFAULT FALSE,
      mute_until TIMESTAMP NULL,
      mute_reason TEXT,
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS posts (
      id SERIAL PRIMARY KEY,
      title TEXT NOT NULL,
      body TEXT NOT NULL,
      author_id INTEGER REFERENCES users(id),
      author_name TEXT,
      status TEXT DEFAULT 'published',
      pinned BOOLEAN DEFAULT FALSE,
      locked BOOLEAN DEFAULT FALSE,
      created_at TIMESTAMP DEFAULT NOW(),
      deleted_at TIMESTAMP NULL,
      deleted_by INTEGER NULL,
      delete_reason TEXT
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS reports (
      id SERIAL PRIMARY KEY,
      post_id INTEGER REFERENCES posts(id),
      reporter_id INTEGER REFERENCES users(id),
      reason TEXT,
      status TEXT DEFAULT 'pending',
      handled_by INTEGER NULL,
      handled_at TIMESTAMP NULL,
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS login_logs (
      id SERIAL PRIMARY KEY,
      username TEXT,
      ip TEXT,
      status TEXT,
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS audit_logs (
      id SERIAL PRIMARY KEY,
      actor_id INTEGER,
      actor_name TEXT,
      action TEXT,
      target_type TEXT,
      target_id INTEGER,
      detail TEXT,
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS notices (
      id SERIAL PRIMARY KEY,
      title TEXT,
      content TEXT,
      type TEXT DEFAULT 'community',
      level TEXT DEFAULT 'normal',
      author_id INTEGER,
      author_name TEXT,
      pinned BOOLEAN DEFAULT FALSE,
      require_ack BOOLEAN DEFAULT FALSE,
      expires_at TIMESTAMP NULL,
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS admin_notices (
      id SERIAL PRIMARY KEY,
      actor_id INTEGER,
      actor_name TEXT,
      action TEXT,
      target_user TEXT,
      target_post TEXT,
      detail TEXT,
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS chat_messages (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      username TEXT,
      role TEXT,
      content TEXT,
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  const ownerCheck = await pool.query(`SELECT id FROM users WHERE role = 'owner' LIMIT 1`);
  if (ownerCheck.rows.length === 0) {
    const hash = await bcrypt.hash('123456', 10);
    await pool.query(
      `INSERT INTO users (username, password_hash, role) VALUES ($1, $2, 'owner')`,
      ['blueprint', hash]
    );
  }
}

function signToken(user) {
  return jwt.sign(
    { id: user.id, username: user.username, role: user.role },
    JWT_SECRET,
    { expiresIn: '7d' }
  );
}

function auth(required = true) {
  return (req, res, next) => {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : null;

    if (!token) {
      if (required) return res.status(401).json({ success: false, message: '请先登录' });
      req.user = null;
      return next();
    }

    try {
      req.user = jwt.verify(token, JWT_SECRET);
      next();
    } catch (e) {
      if (required) return res.status(401).json({ success: false, message: '登录已过期' });
      req.user = null;
      next();
    }
  };
}

app.get('/api/health', (req, res) => {
  res.json({ ok: true, service: 'blueprint-forum' });
});

app.post('/api/register', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ success: false, message: '账号密码不能为空' });
  }

  try {
    const exist = await pool.query('SELECT id FROM users WHERE username = $1', [username]);
    if (exist.rows.length) {
      return res.status(400).json({ success: false, message: '用户名已存在' });
    }

    const hash = await bcrypt.hash(password, 10);
    const result = await pool.query(
      'INSERT INTO users (username, password_hash, role) VALUES ($1, $2, $3) RETURNING id, username, role',
      [username, hash, 'user']
    );

    res.json({ success: true, user: result.rows[0] });
  } catch (e) {
    console.error(e);
    res.status(500).json({ success: false, message: '注册失败' });
  }
});

app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress || '未知';

  try {
    const result = await pool.query('SELECT * FROM users WHERE username = $1', [username]);
    const user = result.rows[0];
    const ok = user && await bcrypt.compare(password, user.password_hash);

    await pool.query(
      'INSERT INTO login_logs (username, ip, status) VALUES ($1, $2, $3)',
      [username, ip, ok ? '成功' : '失败']
    );

    if (!ok) {
      return res.status(401).json({ success: false, message: '账号或密码错误' });
    }

    if (user.is_banned) {
      return res.status(403).json({
        success: false,
        message: '账号已被封禁：' + (user.ban_reason || '违规')
      });
    }

    res.json({
      success: true,
      token: signToken(user),
      user: {
        id: user.id,
        username: user.username,
        role: user.role
      }
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ success: false, message: '登录失败' });
  }
});

app.get('/api/posts', async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, title, body, author_name, status, pinned, locked, created_at
       FROM posts
       WHERE status = 'published'
       ORDER BY pinned DESC, id DESC`
    );
    res.json(result.rows);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: '获取帖子失败' });
  }
});

app.post('/api/posts', auth(true), async (req, res) => {
  const { title, body } = req.body;
  if (!title || !body) {
    return res.status(400).json({ success: false, message: '标题和内容不能为空' });
  }

  try {
    const result = await pool.query(
      `INSERT INTO posts (title, body, author_id, author_name, status)
       VALUES ($1, $2, $3, $4, 'published')
       RETURNING id`,
      [title, body, req.user.id, req.user.username]
    );

    res.json({ success: true, id: result.rows[0].id });
  } catch (e) {
    console.error(e);
    res.status(500).json({ success: false, message: '发帖失败' });
  }
});

app.get('/api/admin/logs', auth(true), async (req, res) => {
  if (!['admin', 'super_admin', 'owner'].includes(req.user.role)) {
    return res.status(403).json({ error: '越权访问' });
  }

  try {
    const result = await pool.query('SELECT * FROM login_logs ORDER BY id DESC LIMIT 50');
    res.json(result.rows);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: '获取日志失败' });
  }
});

const PORT = process.env.PORT || 3000;

initDB()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`✅ Blueprint DB Server running on ${PORT}`);
    });
  })
  .catch(err => {
    console.error('DB init failed:', err);
    process.exit(1);
  });
