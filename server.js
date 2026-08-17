const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const cors = require('cors');
const sqlite3 = require('sqlite3').verbose();
const swaggerUi = require('swagger-ui-express');
const YAML = require('yamljs');
const path = require('path');
const PORT = process.env.PORT || 3000;
const app = express();
app.use(express.json());
app.use(cors());

const JWT_SECRET = 'super_secret_jwt_key_123';

// --- ИНИЦИАЛИЗАЦИЯ БАЗЫ ДАННЫХ SQLITE ---
const db = new sqlite3.Database('./database.db', (err) => {
    if (err) console.error('Ошибка БД:', err.message);
    else console.log('Подключено к локальной базе SQLite (database.db)');
});

db.serialize(() => {
    // Таблица пользователей
    db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT,
    email TEXT UNIQUE,
    password TEXT
  )`);

    // Таблица стран (храним данные в JSON для гибкости)
    db.run(`CREATE TABLE IF NOT EXISTS countries (
    code TEXT PRIMARY KEY,
    data TEXT
  )`);

    // Начальный сид данных (если таблица пуста)
    db.get("SELECT COUNT(*) AS count FROM countries", (err, row) => {
        if (row && row.count === 0) {
            const initialCountry = {
                code: 'US',
                name: { common: 'United States', official: 'United States of America' },
                continent: 'North America',
                region: 'Americas',
                subregion: 'Northern America',
                languages: ['English'],
                capital: ['Washington, D.C.'],
                population: 331002651,
                area: 9833520,
                currencies: [{ code: 'USD', name: 'United States dollar', symbol: '$' }],
                timezones: ['UTC-05:00']
            };
            db.run("INSERT INTO countries (code, data) VALUES (?, ?)", ['US', JSON.stringify(initialCountry)]);
        }
    });
});

// --- ПОДКЛЮЧЕНИЕ SWAGGER UI ---
try {
    const swaggerDocument = YAML.load(path.join(__dirname, 'openapi.yaml'));
    app.use('/api-docs', swaggerUi.serve, swaggerUi.setup(swaggerDocument));
    console.log('Swagger UI доступен по адресу: http://localhost:3000/api-docs');
} catch (e) {
    console.warn('Файл openapi.yaml не найден. Интерактивная документация /api-docs не загружена.');
}

// Middleware проверки JWT
const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) return res.status(401).json({ code: 401, message: 'Access token missing' });

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ code: 403, message: 'Invalid token' });
        req.user = user;
        next();
    });
};

// --- AUTH ENDPOINTS ---

app.post('/auth/register', async (req, res) => {
    const { username, email, password } = req.body;
    if (!username || !email || !password) {
        return res.status(400).json({ code: 400, message: 'All fields required' });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    db.run(`INSERT INTO users (username, email, password) VALUES (?, ?, ?)`,
        [username, email, hashedPassword],
        function (err) {
            if (err) return res.status(400).json({ code: 400, message: 'User already exists' });
            res.status(201).json({ message: 'User registered successfully' });
        }
    );
});

app.post('/auth/login', (req, res) => {
    const { email, password } = req.body;

    db.get(`SELECT * FROM users WHERE email = ?`, [email], async (err, user) => {
        if (err || !user || !(await bcrypt.compare(password, user.password))) {
            return res.status(401).json({ code: 401, message: 'Invalid credentials' });
        }
        const access_token = jwt.sign({ email: user.email }, JWT_SECRET, { expiresIn: '1h' });
        res.json({ access_token });
    });
});

// --- COUNTRY ENDPOINTS ---

app.get('/countries', authenticateToken, (req, res) => {
    db.all(`SELECT data FROM countries`, [], (err, rows) => {
        if (err) return res.status(500).json({ code: 500, message: err.message });

        let list = rows.map(r => JSON.parse(r.data));
        const { continent, region, language, limit, offset } = req.query;

        if (continent) list = list.filter(c => c.continent.toLowerCase() === continent.toLowerCase());
        if (region) list = list.filter(c => c.region.toLowerCase() === region.toLowerCase());
        if (language) list = list.filter(c => c.languages.some(l => l.toLowerCase() === language.toLowerCase()));

        const start = parseInt(offset) || 0;
        const end = limit ? start + parseInt(limit) : list.length;
        res.json(list.slice(start, end));
    });
});

app.get('/countries/:code', authenticateToken, (req, res) => {
    const code = req.params.code.toUpperCase();
    db.get(`SELECT data FROM countries WHERE code = ?`, [code], (err, row) => {
        if (!row) return res.status(404).json({ code: 404, message: 'Country not found' });
        res.json(JSON.parse(row.data));
    });
});

app.post('/countries', authenticateToken, (req, res) => {
    const country = req.body;
    if (!country.code || !country.name) {
        return res.status(400).json({ code: 400, message: 'Code and name required' });
    }

    const code = country.code.toUpperCase();
    db.run(`INSERT INTO countries (code, data) VALUES (?, ?)`, [code, JSON.stringify(country)], (err) => {
        if (err) return res.status(400).json({ code: 400, message: 'Country code already exists' });
        res.status(201).json(country);
    });
});

app.put('/countries/:code', authenticateToken, (req, res) => {
    const code = req.params.code.toUpperCase();
    db.get(`SELECT data FROM countries WHERE code = ?`, [code], (err, row) => {
        if (!row) return res.status(404).json({ code: 404, message: 'Country not found' });

        const current = JSON.parse(row.data);
        const updated = { ...current, ...req.body };

        db.run(`UPDATE countries SET data = ? WHERE code = ?`, [JSON.stringify(updated), code], () => {
            res.json(updated);
        });
    });
});

app.delete('/countries/:code', authenticateToken, (req, res) => {
    const code = req.params.code.toUpperCase();
    db.run(`DELETE FROM countries WHERE code = ?`, [code], function () {
        if (this.changes === 0) return res.status(404).json({ code: 404, message: 'Country not found' });
        res.status(204).send();
    });
});

app.listen(PORT, () => {
    console.log(`Server runs on ${PORT}`);
});