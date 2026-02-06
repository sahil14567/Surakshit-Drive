// app.js
const express = require('express');
const session = require('express-session');
const bodyParser = require('body-parser');
const path = require('path');
const bcrypt = require('bcryptjs');
const admin = require('firebase-admin');
const multer = require('multer');
const crypto = require('crypto');
const fs = require('fs');

const app = express();
const PORT = 3000;

// ---------------- Firebase Setup ----------------
const serviceAccount = require('./serviceAccountKey.json');
admin.initializeApp({
    credential: admin.credential.cert(serviceAccount)
});
const db = admin.firestore();

// ---------------- Middleware ----------------
app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());

// ✅ Serve public folder which is outside backend
app.use(express.static(path.join(__dirname, '../public')));

app.use(session({
    secret: 'supersecretkey',
    resave: false,
    saveUninitialized: true
}));

// ---------------- Multer Setup ----------------
const storage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, path.join(__dirname, 'uploads')),
    filename: (req, file, cb) => cb(null, Date.now() + '_' + file.originalname)
});
const upload = multer({ storage });

// ---------------- PBKDF2 AES Encryption Helpers ----------------
function encryptBuffer(buffer, passphrase) {
    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(16);
    const key = crypto.pbkdf2Sync(passphrase, salt, 150000, 32, 'sha256');
    const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);
    const encrypted = Buffer.concat([cipher.update(buffer), cipher.final()]);
    return Buffer.concat([salt, iv, encrypted]); // salt + iv + encrypted
}

function decryptBuffer(buffer, passphrase) {
    const salt = buffer.slice(0, 16);
    const iv = buffer.slice(16, 32);
    const encrypted = buffer.slice(32);
    const key = crypto.pbkdf2Sync(passphrase, salt, 150000, 32, 'sha256');
    const decipher = crypto.createDecipheriv('aes-256-cbc', key, iv);
    return Buffer.concat([decipher.update(encrypted), decipher.final()]);
}

// ---------------- ROUTES ----------------

// Landing Page
app.get('/', (req, res) => res.sendFile(path.join(__dirname, '../public/index.html')));

// Register Page
app.get('/register', (req, res) => res.sendFile(path.join(__dirname, '../public/register.html')));

app.post('/register', async (req, res) => {
    const { username, email, password } = req.body;
    if (!username || !email || !password) return res.send('All fields required');

    try {
        const userRef = db.collection('users');
        const snapshot = await userRef.where('email', '==', email).get();
        if (!snapshot.empty) return res.send('Email already exists');

        const hashedPassword = await bcrypt.hash(password, 10);
        await userRef.add({
            username,
            email,
            password: hashedPassword,
            createdAt: admin.firestore.FieldValue.serverTimestamp()
        });

        res.redirect('/login');
    } catch (err) {
        console.error(err);
        res.send('Error creating account');
    }
});

// ✅ Login
app.get('/login', (req, res) => res.sendFile(path.join(__dirname, '../public/login.html')));

app.post('/login', async (req, res) => {
    const { email, password } = req.body;
    if (!email || !password) return res.send('All fields required');

    try {
        const userRef = db.collection('users');
        const snapshot = await userRef.where('email', '==', email).get();
        if (snapshot.empty) return res.send('Invalid email or password');

        const doc = snapshot.docs[0];
        const userData = { id: doc.id, ...doc.data() };
        const match = await bcrypt.compare(password, userData.password);
        if (!match) return res.send('Invalid email or password');

        req.session.userId = userData.id;
        req.session.username = userData.username;
        return res.redirect('/dashboard');
    } catch (err) {
        console.error(err);
        res.send('Error logging in');
    }
});

// Dashboard
app.get('/dashboard', (req, res) => {
    if (!req.session.userId) return res.redirect('/login');
    res.sendFile(path.join(__dirname, '../public/dashboard.html'));
});

// Get user data
app.get('/get-user-data', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ username: 'Guest' });

    try {
        const userDoc = await db.collection('users').doc(req.session.userId).get();
        if (!userDoc.exists) return res.json({ username: 'Unknown', email: 'Unknown' });
        const userData = userDoc.data();
        res.json({ username: userData.username, email: userData.email });
    } catch (err) {
        console.error(err);
        res.status(500).json({ username: 'Error', email: 'Error' });
    }
});

// Logout
app.get('/logout', (req, res) => {
    req.session.destroy(err => {
        if (err) return res.send('Error logging out');
        res.redirect('/login');
    });
});

// ---------------- File Upload (Encrypt + Save + Firestore Metadata) ----------------
app.post('/upload', upload.single('file'), async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    const { passphrase } = req.body;
    if (!passphrase) return res.status(400).json({ error: 'Passphrase required' });

    try {
        const file = req.file;
        if (!file) return res.status(400).json({ error: 'No file uploaded' });

        const fileBuffer = fs.readFileSync(file.path);
        const encryptedBuffer = encryptBuffer(fileBuffer, passphrase);

        const encryptedName = Date.now() + '_' + file.originalname;
        const savePath = path.join(__dirname, 'uploads_encrypted', encryptedName);
        fs.writeFileSync(savePath, encryptedBuffer);

        // Save metadata to Firestore
        await db.collection('files').add({
            userId: req.session.userId,
            originalName: file.originalname,
            storedName: encryptedName,
            storagePath: savePath,
            createdAt: admin.firestore.FieldValue.serverTimestamp()
        });

        fs.unlinkSync(file.path); // remove unencrypted file
        res.json({ success: true, message: 'File encrypted & stored successfully' });
    } catch (err) {
        console.error('UPLOAD ERROR', err);
        res.status(500).json({ error: 'Upload failed' });
    }
});

// ---------------- List User Files ----------------
app.get('/files', async (req, res) => {
    if (!req.session.userId) return res.status(401).json([]);
    try {
        const snapshot = await db.collection('files')
            .where('userId', '==', req.session.userId).get();
        const files = snapshot.docs.map(doc => ({ id: doc.id, ...doc.data() }));
        res.json(files);
    } catch (err) {
        console.error(err);
        res.status(500).json([]);
    }
});

// ---------------- Download File (Decrypt from Local) ----------------
app.post('/download', async (req, res) => {
    if (!req.session.userId) return res.status(401).json({ error: 'Unauthorized' });
    const { fileId, passphrase } = req.body;
    if (!fileId || !passphrase)
        return res.status(400).json({ error: 'File ID & passphrase required' });

    try {
        const fileDoc = await db.collection('files').doc(fileId).get();
        if (!fileDoc.exists) return res.status(404).json({ error: 'File not found' });

        const fileData = fileDoc.data();
        if (fileData.userId !== req.session.userId)
            return res.status(403).json({ error: 'Access denied' });

        const encBuffer = fs.readFileSync(fileData.storagePath);
        let decrypted;
        try {
            decrypted = decryptBuffer(encBuffer, passphrase);
        } catch (err) {
            console.error('DECRYPT ERROR', err);
            return res.status(403).json({ error: 'Wrong passphrase or file corrupted' });
        }

        res.setHeader(
            'Content-Disposition',
            `attachment; filename="${fileData.originalName}"`
        );
        res.send(decrypted);
    } catch (err) {
        console.error('DOWNLOAD ERROR', err);
        res.status(500).json({ error: 'Download failed' });
    }
});

// ---------------- Start Server ----------------
app.listen(PORT, () => console.log(`🚀 Surakshit Drive running at http://localhost:${PORT}`));
