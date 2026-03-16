/* server.js - Головний файл серверної частини (Backend) — Lab 3: DAC + MAC */

// --- 1. ПІДКЛЮЧЕННЯ НЕОБХІДНИХ МОДУЛІВ ---
const express = require('express');
const fs = require('fs');
const path = require('path');
const bodyParser = require('body-parser');

const app = express();
const PORT = 3000;

// --- 2. НАЛАШТУВАННЯ ШЛЯХІВ ---
const FILES_DIR = path.join(__dirname, 'filesystem');
const PUBLIC_DIR = path.join(__dirname, 'public');
const USERS_FILE = path.join(__dirname, 'users.json');
const METADATA_FILE = path.join(FILES_DIR, 'metadata.json');
const ACL_FILE = path.join(__dirname, 'acl.json');
const CONFIG_FILE = path.join(__dirname, 'config.json');
const GROUPS_FILE = path.join(__dirname, 'groups.json');

app.use(bodyParser.json());
app.use(express.static(PUBLIC_DIR));

// --- 3. ІНІЦІАЛІЗАЦІЯ ПРИ ПЕРШОМУ ЗАПУСКУ ---
if (!fs.existsSync(FILES_DIR)) fs.mkdirSync(FILES_DIR);
if (!fs.existsSync(METADATA_FILE)) fs.writeFileSync(METADATA_FILE, JSON.stringify([]));

if (!fs.existsSync(USERS_FILE)) {
    const defaultUsers = [
        { user: 'Azarov', pass: 'Admin123!', mode: 'complex', clearance: 3, fileRights: 3, canDownload: true },
        { user: 'User1', pass: '12345', mode: 'simple', clearance: 0, fileRights: 1, canDownload: false }
    ];
    fs.writeFileSync(USERS_FILE, JSON.stringify(defaultUsers, null, 2));
}

if (!fs.existsSync(ACL_FILE)) fs.writeFileSync(ACL_FILE, JSON.stringify({}));
if (!fs.existsSync(CONFIG_FILE)) fs.writeFileSync(CONFIG_FILE, JSON.stringify({ accessMode: 'dac' }));
if (!fs.existsSync(GROUPS_FILE)) {
    const defaultGroups = [
        { name: 'Адміністратори', members: ['Azarov'] },
        { name: 'Користувачі', members: ['User1'] }
    ];
    fs.writeFileSync(GROUPS_FILE, JSON.stringify(defaultGroups, null, 2));
}

// --- HELPERS ---
function readJSON(filePath) {
    try { return JSON.parse(fs.readFileSync(filePath, 'utf8')); } catch (e) { return null; }
}
function writeJSON(filePath, data) {
    fs.writeFileSync(filePath, JSON.stringify(data, null, 2));
}

function getAccessMode() {
    const config = readJSON(CONFIG_FILE);
    return config ? config.accessMode : 'mac';
}

// Перевірка обмежень DAC (час)
function checkDACRestrictions(perms) {
    // Перевірка обмеження по часу
    if (perms.timeFrom && perms.timeTo) {
        const now = new Date();
        const hours = now.getHours();
        const minutes = now.getMinutes();
        const currentTime = hours * 60 + minutes;

        const [fH, fM] = perms.timeFrom.split(':').map(Number);
        const [tH, tM] = perms.timeTo.split(':').map(Number);
        const fromTime = fH * 60 + fM;
        const toTime = tH * 60 + tM;

        if (currentTime < fromTime || currentTime > toTime) {
            return { allowed: false, reason: `Доступ дозволено тільки з ${perms.timeFrom} до ${perms.timeTo}` };
        }
    }

    return { allowed: true };
}

// Перевірка доступу DAC (з підтримкою груп)
function checkDACAccess(username, resource, action) {
    const acl = readJSON(ACL_FILE) || {};
    const groups = readJSON(GROUPS_FILE) || [];

    // Знайти всі групи, до яких належить користувач
    const userGroups = groups.filter(g => g.members && g.members.includes(username));

    if (userGroups.length === 0) {
        return { allowed: false, reason: 'Користувач не належить до жодної групи' };
    }

    // Перевіряємо кожну групу — якщо хоча б одна дає доступ, пускаємо (union policy)
    for (const group of userGroups) {
        const groupACL = acl[group.name];
        if (!groupACL || !groupACL[resource]) continue;
        const perms = groupACL[resource];
        if (!perms[action]) continue;
        // Перевірка часових обмежень
        const restriction = checkDACRestrictions(perms);
        if (restriction.allowed) {
            return { allowed: true, group: group.name };
        }
    }

    return { allowed: false, reason: `Доступ до "${resource}" (дія: ${action}) заборонено для всіх груп користувача` };
}


// --- API: РЕЖИМ ДОСТУПУ ---

app.get('/api/access-mode', (req, res) => {
    res.json({ mode: getAccessMode() });
});

app.put('/api/access-mode', (req, res) => {
    const { mode } = req.body;
    if (!['mac', 'dac'].includes(mode)) return res.status(400).send('Invalid mode');
    writeJSON(CONFIG_FILE, { accessMode: mode });
    res.json({ mode });
});


// --- API: ACL (ДИСКРЕЦІЙНИЙ ДОСТУП) ---

app.get('/api/acl', (req, res) => {
    const acl = readJSON(ACL_FILE) || {};
    res.json(acl);
});

app.post('/api/acl', (req, res) => {
    const { user, resource, permissions } = req.body;
    const acl = readJSON(ACL_FILE) || {};

    if (!acl[user]) acl[user] = {};
    acl[user][resource] = permissions;
    writeJSON(ACL_FILE, acl);
    res.send('OK');
});

// Повне оновлення ACL
app.put('/api/acl', (req, res) => {
    writeJSON(ACL_FILE, req.body);
    res.send('OK');
});

// Перевірка доступу
app.post('/api/acl/check', (req, res) => {
    const { user, resource, action } = req.body;
    const result = checkDACAccess(user, resource, action);
    res.json(result);
});

// Масова перевірка — для всіх груп і ресурсів
app.get('/api/acl/verify-all', (req, res) => {
    const acl = readJSON(ACL_FILE) || {};
    const groups = readJSON(GROUPS_FILE) || [];
    const metadata = readJSON(METADATA_FILE) || [];

    const results = [];

    groups.forEach(g => {
        const groupACL = acl[g.name] || {};
        const groupResults = { group: g.name, members: g.members, resources: [] };

        metadata.forEach(m => {
            if (m.type === 'folder') return;
            const perms = groupACL[m.name] || {};
            const actions = ['view', 'edit', 'save', 'execute'];
            const resourceResult = { name: m.name, type: m.type, permissions: {} };

            actions.forEach(action => {
                if (perms[action]) {
                    const restriction = checkDACRestrictions(perms);
                    resourceResult.permissions[action] = {
                        granted: restriction.allowed,
                        reason: restriction.allowed ? 'Дозволено' : restriction.reason
                    };
                } else {
                    resourceResult.permissions[action] = {
                        granted: false,
                        reason: perms[action] === false ? 'Заборонено в ACL' : 'Не визначено в ACL'
                    };
                }
            });
            groupResults.resources.push(resourceResult);
        });
        results.push(groupResults);
    });

    res.json(results);
});


// --- API: ГРУПИ (DAC) ---

app.get('/api/groups', (req, res) => {
    res.json(readJSON(GROUPS_FILE) || []);
});

app.post('/api/groups', (req, res) => {
    const { name } = req.body;
    if (!name) return res.status(400).send('Name required');
    const groups = readJSON(GROUPS_FILE) || [];
    if (groups.find(g => g.name === name)) return res.status(409).send('Group already exists');
    const acl = readJSON(ACL_FILE) || {};
    const metadata = readJSON(METADATA_FILE) || [];
    // Create empty ACL for the new group
    acl[name] = {};
    metadata.forEach(m => {
        if (m.type !== 'folder') {
            acl[name][m.name] = { view: false, edit: false, save: false, execute: false, timeFrom: null, timeTo: null };
        }
    });
    writeJSON(ACL_FILE, acl);
    groups.push({ name, members: [] });
    writeJSON(GROUPS_FILE, groups);
    res.json({ name, members: [] });
});

app.put('/api/groups', (req, res) => {
    writeJSON(GROUPS_FILE, req.body);
    res.send('OK');
});

app.delete('/api/groups/:name', (req, res) => {
    const groupName = decodeURIComponent(req.params.name);
    let groups = readJSON(GROUPS_FILE) || [];
    groups = groups.filter(g => g.name !== groupName);
    writeJSON(GROUPS_FILE, groups);
    // Remove from ACL
    const acl = readJSON(ACL_FILE) || {};
    delete acl[groupName];
    writeJSON(ACL_FILE, acl);
    res.send('Deleted');
});


// --- API: РОБОТА З ФАЙЛАМИ ---

app.get('/api/files', (req, res) => {
    const subPath = req.query.path || '';
    const safeSubPath = subPath.replace(/^(\.\.[\\/])+/, '');
    const targetDir = path.join(FILES_DIR, safeSubPath);

    if (!targetDir.startsWith(FILES_DIR)) return res.status(403).send('Access denied');
    if (!fs.existsSync(targetDir)) return res.json([]);

    try {
        const files = fs.readdirSync(targetDir);
        let metadata = [];
        try { metadata = JSON.parse(fs.readFileSync(METADATA_FILE, 'utf8')); } catch (e) {}

        const result = files
            .filter(f => f !== 'metadata.json')
            .map(filename => {
                const fullPath = path.join(targetDir, filename);
                const relPath = path.relative(FILES_DIR, fullPath).replace(/\\/g, '/');

                let stats;
                try { stats = fs.statSync(fullPath); } catch (e) { return null; }

                let meta = metadata.find(m => m.name === relPath);
                if (!meta) {
                    let type = 'txt';
                    if (stats.isDirectory()) type = 'folder';
                    else {
                        const ext = path.extname(filename).substring(1).toLowerCase();
                        if (['png', 'jpg', 'jpeg', 'gif'].includes(ext)) type = 'img';
                        else if (['exe', 'bat'].includes(ext)) type = 'exe';
                    }
                    meta = { name: relPath, level: 0, type: type };
                }

                return {
                    name: filename,
                    relPath: relPath,
                    level: meta.level,
                    type: meta.type,
                    isDir: stats.isDirectory()
                };
            }).filter(Boolean);

        res.json(result);
    } catch (e) { res.status(500).send('Error'); }
});

app.get('/api/file-content', (req, res) => {
    const filePath = path.join(FILES_DIR, req.query.path);
    if (!filePath.startsWith(FILES_DIR)) return res.status(403).send('Access denied');
    try {
        const ext = path.extname(filePath).toLowerCase();
        if (['.png', '.jpg', '.jpeg', '.gif'].includes(ext)) {
            const img = fs.readFileSync(filePath);
            res.json({ type: 'image', content: `data:image/${ext.substring(1)};base64,${img.toString('base64')}` });
        } else {
            const content = fs.readFileSync(filePath, 'utf-8');
            res.json({ type: 'text', content: content });
        }
    } catch (e) { res.status(500).send('Error'); }
});

app.put('/api/file-content', (req, res) => {
    const { path: relPath, content } = req.body;
    const filePath = path.join(FILES_DIR, relPath);
    if (!filePath.startsWith(FILES_DIR)) return res.status(403).send('Access denied');

    try {
        fs.writeFileSync(filePath, content, 'utf8');
        res.send('Saved');
    } catch (e) { res.status(500).send('Error saving file'); }
});

app.get('/api/download', (req, res) => {
    const relPath = req.query.path;
    if (!relPath) return res.status(400).send('No path');
    const filePath = path.join(FILES_DIR, relPath);

    if (!filePath.startsWith(FILES_DIR)) return res.status(403).send('Access denied');
    if (fs.existsSync(filePath)) {
        res.download(filePath);
    } else {
        res.status(404).send('Not found');
    }
});

app.post('/api/files', (req, res) => {
    const { name, content, type, level, currentPath } = req.body;
    const targetPath = path.join(FILES_DIR, currentPath, name);
    const relPath = path.relative(FILES_DIR, targetPath).replace(/\\/g, '/');

    try {
        if (type === 'folder') {
            if (!fs.existsSync(targetPath)) fs.mkdirSync(targetPath);
        } else {
            fs.writeFileSync(targetPath, content || '');
        }

        let metadata = JSON.parse(fs.readFileSync(METADATA_FILE, 'utf8'));
        metadata = metadata.filter(m => m.name !== relPath);
        metadata.push({ name: relPath, type, level: parseInt(level) });
        fs.writeFileSync(METADATA_FILE, JSON.stringify(metadata, null, 2));

        // Автоматично додати ресурс у ACL для всіх груп (DAC)
        if (type !== 'folder') {
            const acl = readJSON(ACL_FILE) || {};
            const groups = readJSON(GROUPS_FILE) || [];
            groups.forEach(g => {
                if (!acl[g.name]) acl[g.name] = {};
                if (!acl[g.name][relPath]) {
                    const isAdmin = g.name === 'Адміністратори';
                    acl[g.name][relPath] = {
                        view: isAdmin,
                        edit: isAdmin,
                        save: isAdmin,
                        execute: isAdmin && type === 'exe',
                        timeFrom: null, timeTo: null
                    };
                }
            });
            writeJSON(ACL_FILE, acl);
        }

        res.send('Created');
    } catch (e) { res.status(500).send(e.message); }
});

app.delete('/api/files', (req, res) => {
    const relPath = req.query.path;
    const targetPath = path.join(FILES_DIR, relPath);

    if (!targetPath.startsWith(FILES_DIR)) return res.status(403).send('Access denied');
    if (!fs.existsSync(targetPath)) return res.status(404).send('Not found');

    try { fs.chmodSync(targetPath, 0o666); } catch(err){}

    try {
        const stats = fs.statSync(targetPath);
        if (stats.isDirectory()) {
            fs.rmSync(targetPath, { recursive: true, force: true });
        } else {
            fs.unlinkSync(targetPath);
        }

        const metaPath = relPath.replace(/\\/g, '/');
        let metadata = JSON.parse(fs.readFileSync(METADATA_FILE, 'utf8'));
        metadata = metadata.filter(m => m.name !== metaPath && !m.name.startsWith(metaPath + '/'));
        fs.writeFileSync(METADATA_FILE, JSON.stringify(metadata, null, 2));

        // Видалити ресурс з ACL (груповий)
        const acl = readJSON(ACL_FILE) || {};
        Object.keys(acl).forEach(key => {
            delete acl[key][metaPath];
        });
        writeJSON(ACL_FILE, acl);

        res.send('Deleted');
    } catch (err) { res.status(500).send(err.message); }
});

app.put('/api/files/meta', (req, res) => {
    const { name, level } = req.body;
    let metadata = JSON.parse(fs.readFileSync(METADATA_FILE, 'utf8'));
    const item = metadata.find(m => m.name === name);
    if(item) {
        item.level = parseInt(level);
        fs.writeFileSync(METADATA_FILE, JSON.stringify(metadata, null, 2));
        res.send('Updated');
    } else res.status(404).send('Not found');
});


// --- API: КОРИСТУВАЧІ ---
app.get('/api/users', (req, res) => {
    const users = JSON.parse(fs.readFileSync(USERS_FILE, 'utf8'));
    res.json(users);
});

app.post('/api/users', (req, res) => {
    fs.writeFileSync(USERS_FILE, JSON.stringify(req.body, null, 2));
    res.send('OK');
});

// Додавання нового юзера в ACL (DAC)
app.post('/api/users/add-to-acl', (req, res) => {
    const { username } = req.body;
    const acl = readJSON(ACL_FILE) || {};
    const metadata = readJSON(METADATA_FILE) || [];

    if (!acl[username]) {
        acl[username] = {};
        metadata.forEach(m => {
            if (m.type !== 'folder') {
                acl[username][m.name] = {
                    view: false, edit: false, save: false, execute: false,
                    timeFrom: null, timeTo: null
                };
            }
        });
        writeJSON(ACL_FILE, acl);
    }
    res.send('OK');
});

app.listen(PORT, () => console.log(`Server running at http://localhost:${PORT}`));