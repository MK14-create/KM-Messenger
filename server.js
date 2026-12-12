const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const nodemailer = require('nodemailer');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const db = require('./db');

const app = express();
const server = http.createServer(app);
const io = new Server(server);

const uploadDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir);

const sessionMiddleware = session({
  secret: process.env.SESSION_SECRET || 'km-secret-key-2026',
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, maxAge: 1000 * 60 * 60 * 24 * 7 }
});

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(sessionMiddleware);
app.use(express.static(path.join(__dirname, 'public')));
app.use('/uploads', express.static(uploadDir));
io.engine.use(sessionMiddleware);

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, uploadDir),
  filename: (req, file, cb) => {
    const safeExt = path.extname(file.originalname);
    cb(null, `${Date.now()}-${crypto.randomBytes(6).toString('hex')}${safeExt}`);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 30 * 1024 * 1024 }
});

const otpStore = new Map();

const transporter = process.env.SMTP_USER ? nodemailer.createTransport({
  service: 'gmail',
  auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
}) : null;

app.get('/', (req, res) => {
  if (req.session.userId) return res.redirect('/chat.html');
  res.redirect('/login.html');
});

app.post('/api/send-otp', async (req, res) => {
  const email = (req.body.email || '').trim().toLowerCase();
  if (!email || !email.includes('@')) {
    return res.status(400).json({ error: 'Enter a valid email address.' });
  }

  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  if (existing) {
    return res.status(409).json({ error: 'Email already registered. Please login.' });
  }

  const code = Math.floor(100000 + Math.random() * 900000).toString();
  otpStore.set(email, { code, expires: Date.now() + 10 * 60 * 1000, verified: false });

  console.log(`\n========================================`);
  console.log(`[KM EMAIL OTP] Code for ${email}: ${code}`);
  console.log(`========================================\n`);

  if (transporter) {
    try {
      await transporter.sendMail({
        from: process.env.SMTP_USER,
        to: email,
        subject: 'KM - Email Verification Code',
        text: `Your KM verification code is: ${code}`
      });
    } catch (err) {
      console.error('Mail send error:', err);
    }
  }

  res.json({ ok: true, message: 'Verification code sent! (Check server console if testing locally)' });
});

app.post('/api/verify-otp', (req, res) => {
  const email = (req.body.email || '').trim().toLowerCase();
  const code = (req.body.code || '').trim();
  const record = otpStore.get(email);

  if (!record) return res.status(400).json({ error: 'Request an OTP first.' });
  if (Date.now() > record.expires) return res.status(400).json({ error: 'OTP expired.' });
  if (record.code !== code) return res.status(400).json({ error: 'Invalid verification code.' });

  record.verified = true;
  res.json({ ok: true });
});

app.post('/api/register', async (req, res) => {
  const email = (req.body.email || '').trim().toLowerCase();
  const username = (req.body.username || '').trim();
  const password = req.body.password || '';

  const record = otpStore.get(email);
  if (!record || !record.verified) {
    return res.status(403).json({ error: 'Please verify your email first.' });
  }
  if (username.length < 3 || password.length < 6) {
    return res.status(400).json({ error: 'Username must be at least 3 chars and password 6 chars.' });
  }

  const userTaken = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
  if (userTaken) return res.status(409).json({ error: 'Username already taken.' });

  try {
    const hash = await bcrypt.hash(password, 10);
    const uniqueUid = 'KM-' + Math.floor(100000 + Math.random() * 900000);

    const info = db.prepare(
      'INSERT INTO users (user_uid, email, username, password_hash) VALUES (?, ?, ?, ?)'
    ).run(uniqueUid, email, username, hash);

    otpStore.delete(email);
    req.session.userId = info.lastInsertRowid;
    res.json({ ok: true, user_uid: uniqueUid });
  } catch (err) {
    res.status(500).json({ error: 'Registration failed.' });
  }
});

app.post('/api/login', async (req, res) => {
  const loginId = (req.body.loginId || '').trim();
  const password = req.body.password || '';
// Forgot Password - Step 1: Send Reset OTP
app.post('/api/forgot-password/send-otp', async (req, res) => {
  const email = (req.body.email || '').trim().toLowerCase();
  if (!email || !email.includes('@')) {
    return res.status(400).json({ error: 'Enter a valid email address.' });
  }

  const user = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  if (!user) {
    return res.status(404).json({ error: 'No account found with this email.' });
  }

  const code = Math.floor(100000 + Math.random() * 900000).toString();
  otpStore.set('reset_' + email, { code, expires: Date.now() + 10 * 60 * 1000, verified: false });

  console.log(`\n========================================`);
  console.log(`[KM PASSWORD RESET OTP] Code for ${email}: ${code}`);
  console.log(`========================================\n`);

  if (transporter) {
    try {
      await transporter.sendMail({
        from: process.env.SMTP_USER,
        to: email,
        subject: 'KM - Password Reset Verification Code',
        text: `Your KM password reset code is: ${code}`
      });
    } catch (err) {
      console.error('Mail send error:', err);
    }
  }

  res.json({ ok: true, message: 'Reset code sent! (Check server console if testing locally)' });
});

// Forgot Password - Step 2: Verify Reset OTP
app.post('/api/forgot-password/verify-otp', (req, res) => {
  const email = (req.body.email || '').trim().toLowerCase();
  const code = (req.body.code || '').trim();
  const record = otpStore.get('reset_' + email);

  if (!record) return res.status(400).json({ error: 'Request a reset code first.' });
  if (Date.now() > record.expires) return res.status(400).json({ error: 'Reset code expired.' });
  if (record.code !== code) return res.status(400).json({ error: 'Invalid verification code.' });

  record.verified = true;
  res.json({ ok: true });
});

// Forgot Password - Step 3: Save New Password
app.post('/api/forgot-password/reset', async (req, res) => {
  const email = (req.body.email || '').trim().toLowerCase();
  const newPassword = req.body.newPassword || '';

  const record = otpStore.get('reset_' + email);
  if (!record || !record.verified) {
    return res.status(403).json({ error: 'Please verify your email code first.' });
  }
  if (newPassword.length < 6) {
    return res.status(400).json({ error: 'New password must be at least 6 characters.' });
  }

  try {
    const hash = await bcrypt.hash(newPassword, 10);
    db.prepare('UPDATE users SET password_hash = ? WHERE email = ?').run(hash, email);
    otpStore.delete('reset_' + email);
    res.json({ ok: true, message: 'Password updated! You can now sign in.' });
  } catch (err) {
    res.status(500).json({ error: 'Could not reset password.' });
  }
});

  const user = db.prepare(
    'SELECT * FROM users WHERE user_uid = ? OR username = ? OR email = ?'
  ).get(loginId, loginId, loginId.toLowerCase());

  if (!user) return res.status(401).json({ error: 'Invalid User ID or Password.' });

  const valid = await bcrypt.compare(password, user.password_hash);
  if (!valid) return res.status(401).json({ error: 'Invalid User ID or Password.' });

  req.session.userId = user.id;
  res.json({ ok: true });
});

app.post('/api/logout', (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('connect.sid');
    res.json({ ok: true });
  });
});

app.get('/api/me', (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
  const user = db.prepare('SELECT id, user_uid, email, username FROM users WHERE id = ?').get(req.session.userId);
  if (!user) return res.status(401).json({ error: 'Unauthorized' });
  res.json(user);
});

app.get('/api/users', (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
  const users = db.prepare(
    'SELECT id, user_uid, username FROM users WHERE id != ? ORDER BY username ASC'
  ).all(req.session.userId);
  res.json(users);
});

app.get('/api/messages/:peerId', (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
  const myId = req.session.userId;
  const peerId = Number(req.params.peerId);
  const now = Math.floor(Date.now() / 1000);

  db.prepare('UPDATE messages SET is_read = 1 WHERE sender_id = ? AND receiver_id = ? AND is_read = 0').run(peerId, myId);
  io.to(`user_${peerId}`).emit('messages_read', { reader_id: myId });

  const msgs = db.prepare(`
    SELECT * FROM messages
    WHERE (sender_id = ? AND receiver_id = ?)
       OR (sender_id = ? AND receiver_id = ?)
    ORDER BY created_at ASC, id ASC
  `).all(myId, peerId, peerId, myId);

  const visibleMsgs = msgs
    .filter(m => !(m.disappear_after > 0 && (now - m.created_at) >= m.disappear_after))
    .map(m => (m.one_time === 1 && m.viewed === 1) ? { ...m, file_url: null } : m);

  res.json(visibleMsgs);
});

app.post('/api/upload', (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });

  upload.single('file')(req, res, (err) => {
    if (err instanceof multer.MulterError && err.code === 'LIMIT_FILE_SIZE') {
      return res.status(400).json({ error: 'File exceeds 30 MB limit.' });
    } else if (err) {
      return res.status(400).json({ error: err.message });
    }
    if (!req.file) return res.status(400).json({ error: 'No file selected.' });

    const mime = req.file.mimetype;
    let mediaType = 'document';
    if (mime.startsWith('image/')) mediaType = 'image';
    else if (mime.startsWith('video/')) mediaType = 'video';
    else if (mime.startsWith('audio/')) mediaType = 'audio';

    res.json({
      ok: true,
      file_url: `/uploads/${req.file.filename}`,
      file_name: req.file.originalname,
      file_size: req.file.size,
      media_type: mediaType
    });
  });
});

app.post('/api/messages/:id/view-once', (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
  const msgId = Number(req.params.id);
  const msg = db.prepare('SELECT * FROM messages WHERE id = ?').get(msgId);

  if (!msg || msg.one_time !== 1) return res.status(404).json({ error: 'Not found' });
  if (msg.receiver_id !== req.session.userId) {
    return res.status(403).json({ error: 'Only the recipient can open one-time media.' });
  }
  if (msg.viewed === 1) {
    return res.status(410).json({ error: 'Media already viewed and expired.' });
  }

  db.prepare('UPDATE messages SET viewed = 1, is_read = 1 WHERE id = ?').run(msgId);
  io.to(`user_${msg.sender_id}`).to(`user_${msg.receiver_id}`).emit('one_time_opened', { id: msgId });
  io.to(`user_${msg.sender_id}`).emit('messages_read', { reader_id: msg.receiver_id });

  res.json({ ok: true, file_url: msg.file_url, media_type: msg.media_type, file_name: msg.file_name });
});

const onlineUsers = new Set();

io.use((socket, next) => {
  const s = socket.request.session;
  if (!s || !s.userId) return next(new Error('Unauthorized'));
  const user = db.prepare('SELECT id, user_uid, username FROM users WHERE id = ?').get(s.userId);
  if (!user) return next(new Error('Unauthorized'));
  socket.user = user;
  next();
});

io.on('connection', (socket) => {
  const user = socket.user;
  socket.join(`user_${user.id}`);
  onlineUsers.add(user.id);
  io.emit('online_users', Array.from(onlineUsers));

  socket.on('send_message', (data) => {
    const receiverId = Number(data.receiver_id);
    if (!receiverId) return;

    const text = (data.text || '').trim();
    const mediaType = data.media_type || 'text';
    const fileUrl = data.file_url || null;
    const fileName = data.file_name || null;
    const fileSize = data.file_size || null;
    const oneTime = data.one_time ? 1 : 0;
    const disappearAfter = Number(data.disappear_after) || 0;
    const replyToId = data.reply_to_id ? Number(data.reply_to_id) : null;
    const replyPreview = data.reply_preview ? String(data.reply_preview).slice(0, 120) : null;
    const replySender = data.reply_sender ? String(data.reply_sender) : null;
    if (!text && !fileUrl) return;

    const now = Math.floor(Date.now() / 1000);
    const info = db.prepare(`
      INSERT INTO messages (
        sender_id, receiver_id, text, media_type, file_url, file_name, file_size,
        one_time, viewed, is_read, disappear_after, reply_to_id, reply_preview,
        reply_sender, reactions, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?, ?, '{}', ?)
    `).run(user.id, receiverId, text, mediaType, fileUrl, fileName, fileSize, oneTime,
      disappearAfter, replyToId, replyPreview, replySender, now);

    const savedMsg = {
      id: info.lastInsertRowid,
      sender_id: user.id,
      receiver_id: receiverId,
      text,
      media_type: mediaType,
      file_url: fileUrl,
      file_name: fileName,
      file_size: fileSize,
      one_time: oneTime,
      viewed: 0,
      is_read: 0,
      disappear_after: disappearAfter,
      reply_to_id: replyToId,
      reply_preview: replyPreview,
      reply_sender: replySender,
      reactions: '{}',
      created_at: now
    };

    io.to(`user_${user.id}`).to(`user_${receiverId}`).emit('new_message', savedMsg);
  });

  socket.on('toggle_reaction', ({ message_id, emoji }) => {
    const msgId = Number(message_id);
    if (!msgId || !emoji) return;

    const msg = db.prepare('SELECT * FROM messages WHERE id = ?').get(msgId);
    if (!msg) return;

    let reactions = {};
    try { reactions = JSON.parse(msg.reactions || '{}'); } catch (e) {}

    const userKey = String(user.id);
    if (reactions[userKey] === emoji) {
      delete reactions[userKey];
    } else {
      reactions[userKey] = emoji;
    }

    const updatedJson = JSON.stringify(reactions);
    db.prepare('UPDATE messages SET reactions = ? WHERE id = ?').run(updatedJson, msgId);

    io.to(`user_${msg.sender_id}`).to(`user_${msg.receiver_id}`).emit('message_reacted', {
      id: msgId,
      reactions: updatedJson
    });
  });

  socket.on('mark_read', ({ sender_id }) => {
    db.prepare('UPDATE messages SET is_read = 1 WHERE sender_id = ? AND receiver_id = ? AND is_read = 0')
      .run(Number(sender_id), user.id);
    io.to(`user_${sender_id}`).emit('messages_read', { reader_id: user.id });
  });

  socket.on('typing', ({ receiver_id }) => {
    io.to(`user_${receiver_id}`).emit('user_typing', { sender_id: user.id });
  });

  socket.on('disconnect', () => {
    const room = io.sockets.adapter.rooms.get(`user_${user.id}`);
    if (!room || room.size === 0) {
      onlineUsers.delete(user.id);
      io.emit('online_users', Array.from(onlineUsers));
    }
  });
});

const PORT = process.env.PORT || 3000;
db.ready.then(() => {
  server.listen(PORT, () => console.log(`KM Server running at http://localhost:${PORT}`));
});