const express = require('express');
const cors = require('cors');
const app = express();

app.use(cors());
app.use(express.json());
app.use(express.static('public'));

// 云端简易内存数据库
let posts = [
  { id: 1, title: "欢迎来到云端论坛", author: "Blueprint", time: "刚刚", body: "这是部署在 Render 上的真实后端！" }
];
let users = [
  { username: 'blueprint', password: '123456', role: 'super_admin' }
];

// 获取帖子
app.get('/api/posts', (req, res) => {
  res.json(posts);
});

// 发帖
app.post('/api/posts', (req, res) => {
  const { title, body, author } = req.body;
  const time = new Date().toLocaleString();
  const newPost = { id: Date.now(), title, author: author || '匿名', body, time };
  posts.unshift(newPost);
  res.json({ success: true });
});

// 登录
app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  const user = users.find(u => u.username === username && u.password === password);
  if (user) {
    res.json({ success: true, role: user.role, message: '登录成功' });
  } else {
    res.status(401).json({ success: false, message: '账号或密码错误' });
  }
});

// 越权日志
app.get('/api/admin/logs', (req, res) => {
  if (req.query.role !== 'super_admin') return res.status(403).json({ error: '越权访问！' });
  res.json([{ username: 'hacker', ip: '127.0.0.1', status: '失败', time: '刚刚' }]);
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`✅ 云端服务器已启动，监听端口 ${PORT}`);
});
