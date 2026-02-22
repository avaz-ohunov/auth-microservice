// server.js
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const bodyParser = require('body-parser');
require('dotenv').config(); // Для работы с переменными окружения

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key';
const REFRESH_SECRET = process.env.REFRESH_SECRET || 'your-refresh-secret'; // Отдельный секрет для refresh-токенов

app.use(bodyParser.json());


// Массив с данными пользователей
let users = [];
let resetTokens = new Map(); // userId → {token, expires} для сброса пароля

// Ограничитель попыток входа: максимум 3 попытки в минуту с одного IP
const loginLimiter = rateLimit({
  windowMs: 60 * 1000,  // 1 минута
  max: 3,               // не более 3 запросов за окно
  message: { error: 'Слишком много попыток входа. Попробуйте снова через 1 минуту' },
  standardHeaders: true,
  legacyHeaders: false,
});


// Middleware — проверка JWT-токена и защита от параллельных сессий
const authenticate = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  if (!authHeader) {
    return res.status(401).json({ error: 'Токен не предоставлен' });
  }

  const token = authHeader.split(' ')[1];
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = users.find(u => u.id === decoded.userId);
    if (!user) {
      return res.status(401).json({ error: 'Недействительный токен' });
    }

    // Защита от параллельных сессий: если токен старше времени последнего входа → сессия устарела
    if (decoded.iat * 1000 < user.lastLogin.getTime()) {
      return res.status(401).json({ error: 'Сессия аннулирована из-за нового входа' });
    }

    req.user = decoded;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Недействительный или просроченный токен' });
  }
};

// Middleware — проверка роли пользователя
const checkRole = (allowedRoles) => (req, res, next) => {
  if (!allowedRoles.includes(req.user.role)) {
    return res.status(403).json({ error: 'Доступ запрещён' });
  }
  next();
};

// Функция логирования попыток входа
const logAttempt = (username, success, ip) => {
  console.log(`[${new Date().toISOString()}] Попытка входа: ${username} | IP: ${ip} | ${success ? 'УСПЕХ' : 'НЕУДАЧА'}`);
};


// Регистрация нового пользователя
app.post('/register', async (req, res) => {
  const { username, password, role = 'user' } = req.body;
  if (!username || !password) {
    return res.status(400).json({ error: 'Не указан username или password' });
  }

  if (users.some(u => u.username === username)) {
    return res.status(409).json({ error: 'Пользователь с таким именем уже существует' });
  }

  const passwordHash = await bcrypt.hash(password, 10);

  const newUser = {
    id: users.length + 1,
    username,
    passwordHash,
    role,                    // 'user' | 'moderator' | 'admin'
    lastLogin: new Date(0),  // начальное значение — давно
  };

  users.push(newUser);
  res.status(201).json({ message: 'Пользователь успешно зарегистрирован' });
});


// Вход в систему
app.post('/login', loginLimiter, async (req, res) => {
  const { username, password } = req.body;
  const ip = req.ip;

  const user = users.find(u => u.username === username);
  if (!user) {
    logAttempt(username, false, ip);
    return res.status(401).json({ error: 'Неверный логин' });
  }

  const passwordCorrect = await bcrypt.compare(password, user.passwordHash);
  if (!passwordCorrect) {
    logAttempt(username, false, ip);
    return res.status(401).json({ error: 'Неверный пароль' });
  }

  // Обновляем время последнего входа → все предыдущие токены становятся недействительными
  user.lastLogin = new Date();

  // Access-токен (короткоживущий)
  const accessToken = jwt.sign(
    { userId: user.id, role: user.role },
    JWT_SECRET,
    { expiresIn: '15m' }
  );

  // Refresh-токен (долгоживущий)
  const refreshToken = jwt.sign(
    { userId: user.id },
    REFRESH_SECRET,
    { expiresIn: '7d' }
  );

  logAttempt(username, true, ip);
  res.json({ accessToken, refreshToken });
});


// Обновление access-токена с помощью refresh-токена
app.post('/refresh', (req, res) => {
  const { refreshToken } = req.body;
  if (!refreshToken) {
    return res.status(400).json({ error: 'Refresh-токен обязателен' });
  }

  try {
    const decoded = jwt.verify(refreshToken, REFRESH_SECRET);
    const user = users.find(u => u.id === decoded.userId);
    if (!user) {
      return res.status(401).json({ error: 'Недействительный refresh-токен' });
    }

    const newAccessToken = jwt.sign(
      { userId: user.id, role: user.role },
      JWT_SECRET,
      { expiresIn: '15m' }
    );

    res.json({ accessToken: newAccessToken });
  } catch (err) {
    return res.status(401).json({ error: 'Недействительный или просроченный refresh-токен' });
  }
});


// Запрос на сброс пароля (генерация одноразового токена)
app.post('/reset-request', (req, res) => {
  const { username } = req.body;
  const user = users.find(u => u.username === username);
  if (!user) {
    return res.status(404).json({ error: 'Пользователь не найден' });
  }

  // Одноразовый токен на 1 час
  const resetToken = jwt.sign(
    { userId: user.id },
    JWT_SECRET,
    { expiresIn: '1h' }
  );

  const expires = new Date(Date.now() + 60 * 60 * 1000);
  resetTokens.set(user.id, { token: resetToken, expires });

  res.json({
    message: 'Токен для сброса пароля сгенерирован',
    resetToken
  });
});

// Подтверждение сброса пароля
app.post('/reset-confirm', async (req, res) => {
  const { resetToken, newPassword } = req.body;
  if (!resetToken || !newPassword) {
    return res.status(400).json({ error: 'Токен и новый пароль обязательны' });
  }

  try {
    const decoded = jwt.verify(resetToken, JWT_SECRET);
    const user = users.find(u => u.id === decoded.userId);
    if (!user) {
      return res.status(401).json({ error: 'Недействительный токен' });
    }

    const stored = resetTokens.get(user.id);
    if (!stored || stored.token !== resetToken || stored.expires < new Date()) {
      return res.status(401).json({ error: 'Токен недействителен или истёк' });
    }

    // Меняем пароль
    user.passwordHash = await bcrypt.hash(newPassword, 10);
    resetTokens.delete(user.id); // одноразовый токен использован

    res.json({ message: 'Пароль успешно изменён' });
  } catch (err) {
    return res.status(401).json({ error: 'Недействительный или просроченный токен' });
  }
});


// Примеры защищённых маршрутов
app.get('/user', authenticate, checkRole(['user', 'moderator', 'admin']), (req, res) => {
  res.json({ message: `Добро пожаловать, ${req.user.role}` });
});

app.get('/moderator', authenticate, checkRole(['moderator', 'admin']), (req, res) => {
  res.json({ message: 'Панель модератора' });
});

app.get('/admin', authenticate, checkRole(['admin']), (req, res) => {
  res.json({ message: 'Панель администратора' });
});


// Запуск сервера
app.listen(PORT, () => {
  console.log(`Сервер запущен на порту ${PORT}`);
});