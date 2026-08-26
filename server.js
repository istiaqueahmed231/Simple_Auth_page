const express = require('express');
const mysql = require('mysql2/promise');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
const validator = require('validator');
const path = require('path');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'qa_super_secure_secret_key_2026';

// 1. Security Headers via Helmet
app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            scriptSrc: ["'self'"],
            styleSrc: ["'self'", "'unsafe-inline'"]
        }
    }
}));

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// 2. MySQL Connection Pool (Prepared Statements)
const pool = mysql.createPool({
    host: process.env.DB_HOST || 'localhost',
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '',
    database: process.env.DB_NAME || 'auth_qa_db',
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
});

// 3. Rate Limiting Middleware (Brute Force Defense)
const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 5, // Limit each IP to 5 requests per windowMs
    message: { error: 'Too many attempts from this IP. Please try again after 15 minutes.' },
    standardHeaders: true,
    legacyHeaders: false,
});

// Helper: Password Complexity Check
const isStrongPassword = (pass) => {
    return validator.isStrongPassword(pass, {
        minLength: 8,
        minLowercase: 1,
        minUppercase: 1,
        minNumbers: 1,
        minSymbols: 1
    });
};

// ==================== SIGN-UP ROUTE ====================
app.post('/api/signup', async (req, res) => {
    try {
        const { name, email, password } = req.body;

        // Input Validation
        if (!name || !email || !password) {
            return res.status(400).json({ error: 'All fields are required.' });
        }
        if (!validator.isEmail(email)) {
            return res.status(400).json({ error: 'Invalid email address.' });
        }
        if (!isStrongPassword(password)) {
            return res.status(400).json({
                error: 'Password must be at least 8 characters long and contain uppercase, lowercase, numbers, and symbols.'
            });
        }

        const sanitizedEmail = validator.normalizeEmail(email);
        const sanitizedName = validator.escape(name.trim());

        // Check if user exists (Parameterized query)
        const [existing] = await pool.execute('SELECT id FROM users WHERE email = ?', [sanitizedEmail]);
        if (existing.length > 0) {
            return res.status(409).json({ error: 'An account with this email already exists.' });
        }

        // Hash Password (Bcrypt salt rounds: 12)
        const saltRounds = 12;
        const passwordHash = await bcrypt.hash(password, saltRounds);

        // Store user
        await pool.execute(
            'INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)',
            [sanitizedName, sanitizedEmail, passwordHash]
        );

        return res.status(201).json({ message: 'User registered successfully.' });
    } catch (err) {
        return res.status(500).json({ error: 'Internal server error.' });
    }
});

// ==================== LOGIN ROUTE ====================
app.post('/api/login', authLimiter, async (req, res) => {
    try {
        const { email, password } = req.body;

        if (!email || !password) {
            return res.status(400).json({ error: 'Email and password are required.' });
        }

        const sanitizedEmail = validator.normalizeEmail(email);

        // Fetch User
        const [users] = await pool.execute(
            'SELECT id, name, email, password_hash, failed_attempts, locked_until FROM users WHERE email = ?',
            [sanitizedEmail]
        );

        // Generic Error Message to prevent user enumeration
        const invalidCredentialsResponse = () => res.status(401).json({ error: 'Invalid email or password.' });

        if (users.length === 0) {
            // Fake hash compare to mitigate timing attacks
            await bcrypt.compare(password, '$2b$12$e8Y6lO7wQd.N2U4Ld9Gj2.7h8U/3.x3gZ.9Z0x8k9W.8Y7x9gZ8e');
            return invalidCredentialsResponse();
        }

        const user = users[0];

        // Check Account Lockout
        if (user.locked_until && new Date(user.locked_until) > new Date()) {
            return res.status(403).json({ error: 'Account temporarily locked due to multiple failed attempts. Try later.' });
        }

        const isMatch = await bcrypt.compare(password, user.password_hash);

        if (!isMatch) {
            const newAttempts = user.failed_attempts + 1;
            if (newAttempts >= 5) {
                const lockoutTime = new Date(Date.now() + 15 * 60 * 1000); // 15 mins lock
                await pool.execute('UPDATE users SET failed_attempts = 0, locked_until = ? WHERE id = ?', [lockoutTime, user.id]);
                return res.status(403).json({ error: 'Account locked for 15 minutes due to too many failed attempts.' });
            } else {
                await pool.execute('UPDATE users SET failed_attempts = ? WHERE id = ?', [newAttempts, user.id]);
                return invalidCredentialsResponse();
            }
        }

        // Reset failed attempts on successful login
        await pool.execute('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?', [user.id]);

        // Generate JWT Token
        const token = jwt.sign(
            { userId: user.id, email: user.email },
            JWT_SECRET,
            { expiresIn: '1h' }
        );

        return res.status(200).json({
            message: 'Login successful.',
            token,
            user: { name: user.name, email: user.email }
        });
    } catch (err) {
        return res.status(500).json({ error: 'Internal server error.' });
    }
});

// Serve frontend
app.get('{*splat}', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
    console.log(`Server running securely on http://localhost:${PORT}`);
});