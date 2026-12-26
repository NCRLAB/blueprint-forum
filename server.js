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
const ADMIN_LIMIT = 8;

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
    CREATE TABLE IF NOT EXISTS comments (
      id SERIAL PRIMARY KEY,
      post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
      user_id INTEGER REFERENCES users(id),
      username TEXT,
      content TEXT NOT NULL,
      created_at TIMESTAMP DEFAULT NOW(),
      is_deleted BOOLEAN DEFAULT FALSE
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
    CREATE TABLE IF NOT EXISTS chat_messages (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id),
      username TEXT,
      role TEXT,
      content TEXT,
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS ip_bans (
      id SERIAL PRIMARY KEY,
      ip TEXT UNIQUE,
      reason TEXT,
      expires_at TIMESTAMP NULL,
      created_by INTEGER,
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
      return next();
    }
  };
}

function requireRole(roles) {
  return (req, res, next) => {
    if (!req.user || !roles.includes(req.user.role)) {
      return res.status(403).json({ success: false, message: '无权限执行此操作' });
    }
    next();
  };
}

async function logAudit(actor, action, targetType, targetId, detail) {
  await pool.query(
    `INSERT INTO audit_logs (actor_id, actor_name, action, target_type, target_id, detail)
     VALUES ($1,$2,$3,$4,$5,$6)`,
    [actor.id, actor.username, action, targetType, targetId, detail]
  );
}

async function logAdminNotice(actor, action, targetUser, targetPost, detail) {
  await pool.query(
    `INSERT INTO admin_notices (actor_id, actor_name, action, target_user, target_post, detail)
     VALUES ($1,$2,$3,$4,$5,$6)`,
    [actor.id, actor.username, action, targetUser, targetPost, detail]
  );
}

async function checkIpBan(req, res, next) {
  const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress || '';
  const result = await pool.query(
    `SELECT * FROM ip_bans WHERE ip = $1 AND (expires_at IS NULL OR expires_at > NOW())`,
    [ip]
  );
  if (result.rows.length) {
    return res.status(403).json({ success: false, message: '该 IP 已被限制访问' });
  }
  next();
}

app.use(checkIpBan);

app.get('/api/health', (req, res) => {
  res.json({ ok: true, service: 'blueprint-forum' });
});

app.post('/api/register', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ success: false, message: '账号密码不能为空' });
  }
  if (username.length < 3 || password.length < 6) {
    return res.status(400).json({ success: false, message: '用户名至少3位，密码至少6位' });
  }
  try {
    const exist = await pool.query('SELECT id FROM users WHERE username = $1', [username]);
    if (exist.rows.length) {
      return res.status(400).json({ success: false, message: '用户名已存在' });
    }
    const hash = await bcrypt.hash(password, 10);
    const result = await pool.query(
      'INSERT INTO users (username, password_hash, role) VALUES ($1,$2,$3) RETURNING id, username, role',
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
      'INSERT INTO login_logs (username, ip, status) VALUES ($1,$2,$3)',
      [username, ip, ok ? '成功' : '失败']
    );

    if (!ok) {
      return res.status(401).json({ success: false, message: '账号或密码错误' });
    }
    if (user.is_banned && (!user.ban_until || user.ban_until > new Date())) {
      return res.status(403).json({ success: false, message: '账号已被封禁：' + (user.ban_reason || '违规') });
    }

    res.json({
      success: true,
      token: signToken(user),
      user: { id: user.id, username: user.username, role: user.role }
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ success: false, message: '登录失败' });
  }
});

app.get('/api/posts', async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, title, body, author_id, author_name, status, pinned, locked, created_at
       FROM posts WHERE status = 'published'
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
    const me = await pool.query('SELECT is_muted, mute_until, mute_reason FROM users WHERE id = $1', [req.user.id]);
    const u = me.rows[0];
    if (u && u.is_muted && (!u.mute_until || u.mute_until > new Date())) {
      return res.status(403).json({ success: false, message: '你当前处于禁言状态：' + (u.mute_reason || '违规') });
    }

    const result = await pool.query(
      `INSERT INTO posts (title, body, author_id, author_name, status)
       VALUES ($1,$2,$3,$4,'published') RETURNING id`,
      [title, body, req.user.id, req.user.username]
    );
    res.json({ success: true, id: result.rows[0].id });
  } catch (e) {
    console.error(e);
    res.status(500).json({ success: false, message: '发帖失败' });
  }
});

app.delete('/api/posts/:id', auth(true), async (req, res) => {
  const id = req.params.id;
  const reason = req.body.reason || '作者撤回';
  try {
    const postRes = await pool.query('SELECT * FROM posts WHERE id = $1', [id]);
    const post = postRes.rows[0];
    if (!post) return res.status(404).json({ success: false, message: '帖子不存在' });

    const isOwner = post.author_id === req.user.id;
    const isAdmin = ['admin','super_admin','owner'].includes(req.user.role);
    if (!isOwner && !isAdmin) {
      return res.status(403).json({ success: false, message: '无权限删除该帖子' });
    }

    if (isAdmin && !isOwner) {
      const authorRes = await pool.query('SELECT role FROM users WHERE id = $1', [post.author_id]);
      const authorRole = authorRes.rows[0]?.role;
      if (authorRole === 'owner' || (authorRole === 'super_admin' && req.user.role !== 'owner')) {
        return res.status(403).json({ success: false, message: '不能删除该用户帖子' });
      }
    }

    await pool.query(
      'UPDATE posts SET status=\'deleted\', deleted_at=NOW(), deleted_by=$1, delete_reason=$2 WHERE id=$3',
      [req.user.id, reason, id]
    );

    await logAudit(req.user, 'delete_post', 'post', id, `删除帖子《${post.title}》，原因：${reason}`);
    await logAdminNotice(req.user, 'delete_post', post.author_name, post.title, `撤回帖子，原因：${reason}`);
    res.json({ success: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ success: false, message: '删帖失败' });
  }
});

app.get('/api/posts/:id/comments', async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, user_id, username, content, created_at
       FROM comments
       WHERE post_id = $1 AND is_deleted = FALSE
       ORDER BY id ASC`,
      [req.params.id]
    );
    res.json(result.rows);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: '获取评论失败' });
  }
});

app.post('/api/posts/:id/comments', auth(true), async (req, res) => {
  const content = (req.body.content || '').trim();
  if (!content) {
    return res.status(400).json({ success: false, message: '评论不能为空' });
  }

  try {
    const post = await pool.query(
      'SELECT id FROM posts WHERE id = $1 AND status = $2',
      [req.params.id, 'published']
    );
    if (!post.rows.length) {
      return res.status(404).json({ success: false, message: '帖子不存在' });
    }

    const result = await pool.query(
      `INSERT INTO comments (post_id, user_id, username, content)
       VALUES ($1,$2,$3,$4)
       RETURNING id, user_id, username, content, created_at`,
      [req.params.id, req.user.id, req.user.username, content]
    );

    res.json({ success: true, comment: result.rows[0] });
  } catch (e) {
    console.error(e);
    res.status(500).json({ success: false, message: '评论失败' });
  }
});

app.delete('/api/comments/:id', auth(true), async (req, res) => {
  const id = req.params.id;
  try {
    const commentRes = await pool.query('SELECT * FROM comments WHERE id = $1', [id]);
    const comment = commentRes.rows[0];
    if (!comment) return res.status(404).json({ success: false, message: '评论不存在' });

    const isOwner = comment.user_id === req.user.id;
    const isAdmin = ['admin','super_admin','owner'].includes(req.user.role);
    if (!isOwner && !isAdmin) {
      return res.status(403).json({ success: false, message: '无权限删除该评论' });
    }

    await pool.query('UPDATE comments SET is_deleted = TRUE WHERE id = $1', [id]);
    await logAudit(req.user, 'delete_comment', 'comment', id, '撤回评论');
    res.json({ success: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ success: false, message: '删评论失败' });
  }
});

app.post('/api/reports', auth(true), async (req, res) => {
  const { post_id, reason } = req.body;
  if (!post_id || !reason) {
    return res.status(400).json({ success: false, message: '参数不完整' });
  }
  try {
    await pool.query(
      'INSERT INTO reports (post_id, reporter_id, reason) VALUES ($1,$2,$3)',
      [post_id, req.user.id, reason]
    );
    res.json({ success: true });
  } catch (e) {
    console.error(e);
    res.status(500).json({ success: false, message: '举报失败' });
  }
});

app.get('/api/admin/logs', auth(true), requireRole(['admin','super_admin','owner']), async (req, res) => {
  const result = await pool.query('SELECT * FROM login_logs ORDER BY id DESC LIMIT 50');
  res.json(result.rows);
});

app.get('/api/admin/audit', auth(true), requireRole(['admin','super_admin','owner']), async (req, res) => {
  const result = await pool.query('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100');
  res.json(result.rows);
});

app.get('/api/admin/notices', auth(true), requireRole(['admin','super_admin','owner']), async (req, res) => {
  const result = await pool.query('SELECT * FROM admin_notices ORDER BY id DESC LIMIT 100');
  res.json(result.rows);
});

app.get('/api/admin/reports', auth(true), requireRole(['admin','super_admin','owner']), async (req, res) => {
  const result = await pool.query(
    `SELECT r.*, p.title AS post_title, u.username AS reporter_name
     FROM reports r
     LEFT JOIN posts p ON p.id = r.post_id
     LEFT JOIN users u ON u.id = r.reporter_id
     WHERE r.status = 'pending'
     ORDER BY r.id DESC`
  );
  res.json(result.rows);
});

app.put('/api/admin/reports/:id', auth(true), requireRole(['admin','super_admin','owner']), async (req, res) => {
  const { status } = req.body;
  const id = req.params.id;
  await pool.query(
    'UPDATE reports SET status=$1, handled_by=$2, handled_at=NOW() WHERE id=$3',
    [status, req.user.id, id]
  );
  await logAudit(req.user, 'handle_report', 'report', id, '处理举报: ' + status);
  res.json({ success: true });
});

app.get('/api/admin/users', auth(true), requireRole(['admin','super_admin','owner']), async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, username, role, is_banned, ban_until, ban_reason,
              is_muted, mute_until, mute_reason, created_at
       FROM users ORDER BY id ASC LIMIT 200`
    );
    res.json(result.rows);
  } catch (e) {
    console.error(e);
    res.status(500).json({ success: false, message: '获取用户列表失败' });
  }
});

app.put('/api/admin/posts/:id/pin', auth(true), requireRole(['super_admin','owner']), async (req, res) => {
  const id = req.params.id;
  const { pinned } = req.body;
  await pool.query('UPDATE posts SET pinned=$1 WHERE id=$2', [!!pinned, id]);
  await logAudit(req.user, pinned ? 'pin_post' : 'unpin_post', 'post', id, '置顶状态变更');
  res.json({ success: true });
});

app.put('/api/admin/users/:id/role', auth(true), requireRole(['super_admin','owner']), async (req, res) => {
  const id = req.params.id;
  const { role } = req.body;
  if (!['user','admin','super_admin','owner'].includes(role)) {
    return res.status(400).json({ success: false, message: '无效角色' });
  }

  const targetRes = await pool.query('SELECT * FROM users WHERE id = $1', [id]);
  const target = targetRes.rows[0];
  if (!target) return res.status(404).json({ success: false, message: '用户不存在' });
  if (target.role === 'owner') return res.status(403).json({ success: false, message: '不能修改站长权限' });

  if (role === 'super_admin' && req.user.role !== 'owner') {
    return res.status(403).json({ success: false, message: '只有站长能任免最高管理员' });
  }
  if (role === 'super_admin') {
    const count = await pool.query(`SELECT COUNT(*)::int AS c FROM users WHERE role='super_admin'`);
    if (count.rows[0].c >= 1) return res.status(400).json({ success: false, message: '最高管理员名额已满' });
  }
  if (role === 'admin') {
    const count = await pool.query(`SELECT COUNT(*)::int AS c FROM users WHERE role='admin'`);
    if (count.rows[0].c >= ADMIN_LIMIT) return res.status(400).json({ success: false, message: '普通管理员名额已满' });
  }

  await pool.query('UPDATE users SET role=$1 WHERE id=$2', [role, id]);
  await logAudit(req.user, 'change_role', 'user', id, `角色改为 ${role}`);
  await logAdminNotice(req.user, 'change_role', target.username, '', `权限变更为 ${role}`);
  res.json({ success: true });
});

app.post('/api/admin/users/:id/ban', auth(true), requireRole(['admin','super_admin','owner']), async (req, res) => {
  const id = req.params.id;
  const { durationHours, reason } = req.body;

  const targetRes = await pool.query('SELECT * FROM users WHERE id = $1', [id]);
  const target = targetRes.rows[0];
  if (!target) return res.status(404).json({ success: false, message: '用户不存在' });
  if (target.role === 'owner' || target.role === 'super_admin' || (target.role === 'admin' && req.user.role === 'admin')) {
    return res.status(403).json({ success: false, message: '不能封禁该用户' });
  }

  let until = null;
  if (durationHours) until = new Date(Date.now() + durationHours * 3600 * 1000);

  await pool.query(
    'UPDATE users SET is_banned=true, ban_until=$1, ban_reason=$2 WHERE id=$3',
    [until, reason || '违规', id]
  );
  await logAudit(req.user, 'ban_user', 'user', id, `封禁 ${durationHours || '永久'} 小时，原因：${reason || '违规'}`);
  await logAdminNotice(req.user, 'ban_user', target.username, '', `封禁，原因：${reason || '违规'}`);
  res.json({ success: true });
});

app.post('/api/admin/users/:id/unban', auth(true), requireRole(['admin','super_admin','owner']), async (req, res) => {
  const id = req.params.id;
  await pool.query('UPDATE users SET is_banned=false, ban_until=NULL, ban_reason=NULL WHERE id=$1', [id]);
  await logAudit(req.user, 'unban_user', 'user', id, '解封');
  res.json({ success: true });
});

app.post('/api/admin/users/:id/mute', auth(true), requireRole(['admin','super_admin','owner']), async (req, res) => {
  const id = req.params.id;
  const { durationHours, reason } = req.body;

  const targetRes = await pool.query('SELECT * FROM users WHERE id = $1', [id]);
  const target = targetRes.rows[0];
  if (!target) return res.status(404).json({ success: false, message: '用户不存在' });
  if (target.role === 'owner' || target.role === 'super_admin' || (target.role === 'admin' && req.user.role === 'admin')) {
    return res.status(403).json({ success: false, message: '不能禁言该用户' });
  }

  let until = null;
  if (durationHours) until = new Date(Date.now() + durationHours * 3600 * 1000);

  await pool.query(
    'UPDATE users SET is_muted=true, mute_until=$1, mute_reason=$2 WHERE id=$3',
    [until, reason || '违规', id]
  );
  await logAudit(req.user, 'mute_user', 'user', id, `禁言 ${durationHours || '永久'} 小时，原因：${reason || '违规'}`);
  res.json({ success: true });
});

app.post('/api/admin/ip-ban', auth(true), requireRole(['super_admin','owner']), async (req, res) => {
  const { ip, durationHours, reason } = req.body;
  if (!ip) return res.status(400).json({ success: false, message: '缺少 IP' });

  let until = null;
  if (durationHours) until = new Date(Date.now() + durationHours * 3600 * 1000);

  await pool.query(
    `INSERT INTO ip_bans (ip, reason, expires_at, created_by)
     VALUES ($1,$2,$3,$4)
     ON CONFLICT (ip) DO UPDATE SET reason=EXCLUDED.reason, expires_at=EXCLUDED.expires_at`,
    [ip, reason || '恶意访问', until, req.user.id]
  );
  await logAudit(req.user, 'ip_ban', 'ip', null, `封禁 IP ${ip}，原因：${reason || '恶意访问'}`);
  res.json({ success: true });
});

app.post('/api/admin/notices', auth(true), requireRole(['admin','super_admin','owner']), async (req, res) => {
  const { title, content, type, level, pinned, require_ack, expires_at } = req.body;
  if (!title || !content) return res.status(400).json({ success: false, message: '标题和内容不能为空' });

  const result = await pool.query(
    `INSERT INTO notices (title, content, type, level, author_id, author_name, pinned, require_ack, expires_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id`,
    [title, content, type || 'community', level || 'normal', req.user.id, req.user.username, !!pinned, !!require_ack, expires_at || null]
  );
  await logAudit(req.user, 'create_notice', 'notice', result.rows[0].id, `发布通知：${title}`);
  res.json({ success: true, id: result.rows[0].id });
});

app.get('/api/notices', async (req, res) => {
  const result = await pool.query(
    `SELECT * FROM notices
     WHERE expires_at IS NULL OR expires_at > NOW()
     ORDER BY pinned DESC, id DESC LIMIT 20`
  );
  res.json(result.rows);
});

app.get('/api/chat/messages', async (req, res) => {
  const result = await pool.query('SELECT * FROM chat_messages ORDER BY id DESC LIMIT 50');
  res.json(result.rows.reverse());
});

app.post('/api/chat/messages', auth(true), async (req, res) => {
  const { content } = req.body;
  if (!content) return res.status(400).json({ success: false, message: '消息不能为空' });
  const result = await pool.query(
    'INSERT INTO chat_messages (user_id, username, role, content) VALUES ($1,$2,$3,$4) RETURNING *',
    [req.user.id, req.user.username, req.user.role, content]
  );
  res.json({ success: true, message: result.rows[0] });
});

const PORT = process.env.PORT || 3000;

initDB()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`Blueprint DB Server running on ${PORT}`);
    });
  })
  .catch(err => {
    console.error('DB init failed:', err);
    process.exit(1);
  });
