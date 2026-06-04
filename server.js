 const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const sqlite3 = require('sqlite3').verbose();
const path = require('path');
const http = require('http');
const socketIo = require('socket.io');
const fs = require('fs');

const app = express();
const server = http.createServer(app);

// Configuration CORS pour accepter les requêtes du frontend
const allowedOrigins = [
  'http://localhost:3000',
  'https://tech-community-jade.vercel.app',
  'https://customer-refinance-shorty.ngrok-free.dev'
];

const io = socketIo(server, {
  cors: {
    origin: allowedOrigins,
    methods: ["GET", "POST"],
    credentials: true
  }
});

app.use(cors({
  origin: allowedOrigins,
  credentials: true
}));
app.use(express.json({ limit: '50mb' }));
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

const uploadsDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadsDir)) {
  fs.mkdirSync(uploadsDir);
}

const db = new sqlite3.Database(path.join(__dirname, 'database.db'));

// Création des tables
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    bio TEXT,
    skills TEXT,
    avatar TEXT,
    profile_pic TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);
  
  db.run(`CREATE TABLE IF NOT EXISTS posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    type TEXT CHECK(type IN ('idea', 'project')) NOT NULL,
    tech_tags TEXT,
    github_link TEXT,
    file_url TEXT,
    file_type TEXT,
    user_id INTEGER NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id)
  )`);
  
  db.run(`CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    username TEXT NOT NULL,
    message TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id)
  )`);
  
  db.run(`CREATE TABLE IF NOT EXISTS likes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    post_id INTEGER NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id),
    FOREIGN KEY(post_id) REFERENCES posts(id),
    UNIQUE(user_id, post_id)
  )`);
  
  db.run(`CREATE TABLE IF NOT EXISTS questions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    author TEXT NOT NULL,
    tags TEXT,
    answers INTEGER DEFAULT 0,
    date TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);
  
  db.run(`CREATE TABLE IF NOT EXISTS answers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    content TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    username TEXT NOT NULL,
    question_id INTEGER NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME,
    FOREIGN KEY(user_id) REFERENCES users(id),
    FOREIGN KEY(question_id) REFERENCES questions(id)
  )`);
  
  console.log('✅ Tables créées');
});

const SECRET_KEY = 'ma_super_cle_secrete_2024';

const verifyToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  
  if (!token) {
    return res.status(401).json({ error: 'Accès non autorisé' });
  }
  
  try {
    const decoded = jwt.verify(token, SECRET_KEY);
    req.userId = decoded.id;
    req.username = decoded.username;
    next();
  } catch (err) {
    return res.status(403).json({ error: 'Token invalide' });
  }
};

// ===== ROUTES STATISTIQUES =====

app.get('/api/stats/users', (req, res) => {
  db.get(`SELECT COUNT(*) as count FROM users`, [], (err, result) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ count: result.count });
  });
});

app.get('/api/stats/ideas', (req, res) => {
  db.get(`SELECT COUNT(*) as count FROM posts WHERE type = 'idea'`, [], (err, result) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ count: result.count });
  });
});

app.get('/api/stats/projects', (req, res) => {
  db.get(`SELECT COUNT(*) as count FROM posts WHERE type = 'project'`, [], (err, result) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ count: result.count });
  });
});

// ===== ROUTES D'AUTHENTIFICATION =====

app.post('/api/register', (req, res) => {
  const { username, email, password } = req.body;
  
  db.get('SELECT * FROM users WHERE email = ?', [email], (err, user) => {
    if (user) {
      return res.status(400).json({ error: 'Cet email est déjà utilisé' });
    }
    
    const hashedPassword = bcrypt.hashSync(password, 10);
    
    db.run('INSERT INTO users (username, email, password) VALUES (?, ?, ?)',
      [username, email, hashedPassword],
      function(err) {
        if (err) {
          return res.status(500).json({ error: err.message });
        }
        
        const token = jwt.sign({ id: this.lastID, username }, SECRET_KEY);
        res.json({ success: true, token, user: { id: this.lastID, username, email } });
      });
  });
});

app.post('/api/login', (req, res) => {
  const { email, password } = req.body;
  
  db.get('SELECT * FROM users WHERE email = ?', [email], (err, user) => {
    if (!user) {
      return res.status(401).json({ error: 'Email ou mot de passe incorrect' });
    }
    
    const valid = bcrypt.compareSync(password, user.password);
    if (!valid) {
      return res.status(401).json({ error: 'Email ou mot de passe incorrect' });
    }
    
    const token = jwt.sign({ id: user.id, username: user.username }, SECRET_KEY);
    res.json({ success: true, token, user: { id: user.id, username: user.username, email: user.email } });
  });
});

// ===== ROUTES PROFIL UTILISATEUR =====

app.get('/api/users/:id', (req, res) => {
  const { id } = req.params;
  
  db.get(`SELECT id, username, email, bio, skills, avatar, profile_pic, created_at 
          FROM users WHERE id = ?`, [id], (err, user) => {
    if (err) return res.status(500).json({ error: err.message });
    if (!user) return res.status(404).json({ error: 'Utilisateur non trouvé' });
    res.json(user);
  });
});

app.get('/api/users/:id/posts', (req, res) => {
  const { id } = req.params;
  
  db.all(`SELECT * FROM posts WHERE user_id = ? ORDER BY created_at DESC`, [id], (err, posts) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(posts);
  });
});

app.get('/api/users', (req, res) => {
  db.all(`SELECT id, username, email, bio, skills, profile_pic, created_at FROM users ORDER BY created_at DESC`, [], (err, users) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(users);
  });
});

app.put('/api/profile', verifyToken, (req, res) => {
  const { bio, skills, avatar, profile_pic, username } = req.body;
  
  db.get(`SELECT username FROM users WHERE id = ?`, [req.userId], (err, currentUser) => {
    if (err) return res.status(500).json({ error: err.message });
    
    if (!currentUser) {
      return res.status(404).json({ error: 'Utilisateur non trouvé' });
    }
    
    const usernameChanged = username && username !== currentUser.username;
    
    if (usernameChanged) {
      db.get(`SELECT id FROM users WHERE username = ? AND id != ?`, [username, req.userId], (err, existing) => {
        if (err) return res.status(500).json({ error: err.message });
        if (existing) return res.status(400).json({ error: 'Ce pseudo est déjà utilisé' });
        
        db.run(`UPDATE users SET bio = ?, skills = ?, avatar = ?, profile_pic = ?, username = ? WHERE id = ?`,
          [bio || '', skills || '', avatar || '', profile_pic || '', username, req.userId],
          function(err) {
            if (err) return res.status(500).json({ error: err.message });
            
            const newToken = jwt.sign({ id: req.userId, username: username }, SECRET_KEY);
            res.json({ success: true, message: 'Profil mis à jour', token: newToken, username: username });
          }
        );
      });
    } else {
      db.run(`UPDATE users SET bio = ?, skills = ?, avatar = ?, profile_pic = ? WHERE id = ?`,
        [bio || '', skills || '', avatar || '', profile_pic || '', req.userId],
        function(err) {
          if (err) return res.status(500).json({ error: err.message });
          res.json({ success: true, message: 'Profil mis à jour' });
        }
      );
    }
  });
});

app.get('/api/profile', verifyToken, (req, res) => {
  db.get(`SELECT id, username, email, bio, skills, avatar, profile_pic, created_at 
          FROM users WHERE id = ?`, [req.userId], (err, user) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(user);
  });
});

// ===== ROUTES DES POSTS =====

app.post('/api/posts', verifyToken, (req, res) => {
  const { title, content, type, tech_tags, github_link, file_url, file_type } = req.body;
  
  db.run(`INSERT INTO posts (title, content, type, tech_tags, github_link, file_url, file_type, user_id)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    [title, content, type, tech_tags || '', github_link || '', file_url || '', file_type || '', req.userId],
    function(err) {
      if (err) {
        return res.status(500).json({ error: err.message });
      }
      res.json({ success: true, id: this.lastID });
    });
});

app.get('/api/posts', (req, res) => {
  db.all(`SELECT posts.*, users.username 
          FROM posts 
          JOIN users ON posts.user_id = users.id 
          ORDER BY posts.created_at DESC`, [], (err, rows) => {
    if (err) {
      return res.status(500).json({ error: err.message });
    }
    res.json(rows);
  });
});

app.put('/api/posts/:id', verifyToken, (req, res) => {
  const { id } = req.params;
  const { title, content, type, tech_tags, github_link, file_url, file_type } = req.body;
  
  db.get('SELECT * FROM posts WHERE id = ? AND user_id = ?', [id, req.userId], (err, post) => {
    if (err) return res.status(500).json({ error: err.message });
    
    if (!post) {
      return res.status(404).json({ error: 'Post non trouvé ou non autorisé' });
    }
    
    db.run(
      `UPDATE posts 
       SET title = ?, content = ?, type = ?, tech_tags = ?, github_link = ?, file_url = ?, file_type = ?
       WHERE id = ?`,
      [title, content, type, tech_tags || '', github_link || '', file_url || '', file_type || '', id],
      function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true, message: 'Post modifié avec succès' });
      }
    );
  });
});

app.delete('/api/posts/:id', verifyToken, (req, res) => {
  const { id } = req.params;
  
  db.get('SELECT * FROM posts WHERE id = ? AND user_id = ?', [id, req.userId], (err, post) => {
    if (err) return res.status(500).json({ error: err.message });
    
    if (!post) {
      return res.status(404).json({ error: 'Post non trouvé ou non autorisé' });
    }
    
    if (post.file_url) {
      const filePath = path.join(__dirname, 'uploads', path.basename(post.file_url));
      if (fs.existsSync(filePath)) {
        fs.unlinkSync(filePath);
      }
    }
    
    db.run('DELETE FROM posts WHERE id = ?', [id], function(err) {
      if (err) return res.status(500).json({ error: err.message });
      res.json({ success: true, message: 'Post supprimé avec succès' });
    });
  });
});

// ===== ROUTES LIKES =====

app.post('/api/posts/:id/like', verifyToken, (req, res) => {
  const { id } = req.params;
  
  db.get('SELECT * FROM likes WHERE user_id = ? AND post_id = ?', [req.userId, id], (err, like) => {
    if (err) return res.status(500).json({ error: err.message });
    
    if (like) {
      db.run('DELETE FROM likes WHERE user_id = ? AND post_id = ?', [req.userId, id], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ liked: false });
      });
    } else {
      db.run('INSERT INTO likes (user_id, post_id) VALUES (?, ?)', [req.userId, id], function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ liked: true });
      });
    }
  });
});

app.get('/api/posts/:id/likes', (req, res) => {
  const { id } = req.params;
  
  db.get('SELECT COUNT(*) as count FROM likes WHERE post_id = ?', [id], (err, result) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ count: result.count });
  });
});

app.get('/api/posts/:id/liked', verifyToken, (req, res) => {
  const { id } = req.params;
  
  db.get('SELECT * FROM likes WHERE user_id = ? AND post_id = ?', [req.userId, id], (err, like) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ liked: !!like });
  });
});

// ===== ROUTES UPLOAD =====

app.post('/api/upload', verifyToken, (req, res) => {
  const { file, fileName, fileType } = req.body;
  
  if (!file) {
    return res.status(400).json({ error: 'Aucun fichier fourni' });
  }
  
  const base64Data = file.replace(/^data:image\/\w+;base64,/, '');
  const timestamp = Date.now();
  const sanitizedFileName = fileName.replace(/[^a-zA-Z0-9.-]/g, '_');
  const finalFileName = `${timestamp}_${sanitizedFileName}`;
  const filePath = path.join(uploadsDir, finalFileName);
  
  fs.writeFile(filePath, base64Data, 'base64', (err) => {
    if (err) {
      console.error('Erreur sauvegarde:', err);
      return res.status(500).json({ error: 'Erreur lors de la sauvegarde' });
    }
    
    const fileUrl = `/uploads/${finalFileName}`;
    res.json({ success: true, fileUrl, fileType });
  });
});

// ===== ROUTES CHAT =====

app.get('/api/messages', (req, res) => {
  db.all(`SELECT * FROM messages ORDER BY created_at ASC LIMIT 100`, [], (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

// ===== ROUTES QUESTIONS =====

app.get('/api/questions', (req, res) => {
  db.all(`SELECT * FROM questions ORDER BY created_at DESC`, [], (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

app.post('/api/questions', verifyToken, (req, res) => {
  const { title, content, tags, author } = req.body;
  
  db.run(`INSERT INTO questions (title, content, author, tags, date) VALUES (?, ?, ?, ?, ?)`,
    [title, content, author, tags || '', new Date().toISOString().split('T')[0]],
    function(err) {
      if (err) return res.status(500).json({ error: err.message });
      res.json({ success: true, id: this.lastID });
    }
  );
});

app.get('/api/questions/:id/answers', (req, res) => {
  const { id } = req.params;
  
  db.all(`SELECT * FROM answers WHERE question_id = ? ORDER BY created_at ASC`, [id], (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

app.post('/api/questions/:id/answers', verifyToken, (req, res) => {
  const { id } = req.params;
  const { content } = req.body;
  
  db.run(`INSERT INTO answers (content, user_id, username, question_id) VALUES (?, ?, ?, ?)`,
    [content, req.userId, req.username, id],
    function(err) {
      if (err) return res.status(500).json({ error: err.message });
      res.json({ success: true, id: this.lastID });
    }
  );
});

app.put('/api/answers/:id', verifyToken, (req, res) => {
  const { id } = req.params;
  const { content } = req.body;
  
  db.get(`SELECT * FROM answers WHERE id = ? AND user_id = ?`, [id, req.userId], (err, answer) => {
    if (err) return res.status(500).json({ error: err.message });
    if (!answer) return res.status(404).json({ error: 'Réponse non trouvée' });
    
    const createdAt = new Date(answer.created_at);
    const now = new Date();
    const diffMinutes = (now - createdAt) / (1000 * 60);
    
    if (diffMinutes > 5) {
      return res.status(403).json({ error: 'Délai dépassé ! Vous ne pouvez modifier votre réponse qu\'après 5 minutes' });
    }
    
    db.run(`UPDATE answers SET content = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`,
      [content, id],
      function(err) {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ success: true });
      }
    );
  });
});

// ===== ROUTE TEST =====

app.get('/api/health', (req, res) => {
  res.json({ message: 'Serveur OK' });
});

// ===== WEBSOCKETS CHAT =====

let connectedUsers = {};

io.on('connection', (socket) => {
  console.log('🔌 Nouvel utilisateur connecté');
  
  let currentUser = null;

  socket.on('user_connected', (data) => {
    currentUser = { id: data.userId, username: data.username, socketId: socket.id };
    connectedUsers[socket.id] = currentUser;
    io.emit('users_list', Object.values(connectedUsers));
    console.log(`✅ ${data.username} est connecté`);
  });

  socket.on('send_message', (data) => {
    const { userId, username, message } = data;
    console.log(`📩 ${username}: ${message}`);
    
    db.run(`INSERT INTO messages (user_id, username, message) VALUES (?, ?, ?)`,
      [userId, username, message],
      function(err) {
        if (!err) {
          io.emit('receive_message', {
            id: this.lastID,
            user_id: userId,
            username: username,
            message: message,
            created_at: new Date().toISOString()
          });
        }
      }
    );
  });

  socket.on('typing', (data) => {
    socket.broadcast.emit('user_typing', { username: data.username });
  });

  socket.on('stop_typing', () => {
    socket.broadcast.emit('user_stop_typing');
  });

  socket.on('disconnect', () => {
    if (currentUser) {
      delete connectedUsers[socket.id];
      io.emit('users_list', Object.values(connectedUsers));
      console.log(`🔌 ${currentUser.username} déconnecté`);
    }
  });
});

// Démarrage
const PORT = 5000;
server.listen(PORT, '0.0.0.0', () => {
  console.log(`🚀 Serveur démarré sur http://localhost:${PORT}`);
  console.log(`   🔌 WebSocket chat activé`);
  console.log(`   ❤️ Système de likes activé`);
  console.log(`   📁 Upload de fichiers activé`);
  console.log(`   ✏️ Changement pseudo à volonté`);
  console.log(`   🌐 CORS configuré pour Vercel et ngrok`);
  console.log(`   📊 Routes API disponibles`);
});