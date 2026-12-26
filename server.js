/**
 * =========================================================================
 * PROJET : ENTRE NOUS - Serveur Principal (server.js)
 * Technologies : Node.js, Express, Express-Session, Socket.IO, EJS
 * =========================================================================
 * Ce fichier respecte strictement le contrat défini dans le guide technique :
 * - Routes REST (/api/auth/*, /api/users/*, /api/messages/*)
 * - Événements Socket.IO (message:envoyer, message:nouveau, presence, notification)
 * - Partage de session sécurisé entre Express et Socket.IO
 */

const express = require('express');
const http = require('http');
const path = require('path');
const fs = require('fs');
const session = require('express-session');
const { Server } = require('socket.io');
const bcrypt = require('bcrypt');
const multer = require('multer');
const db = require('./config/db');

const app = express();
const server = http.createServer(app);
const io = new Server(server);

const PORT = process.env.PORT || 3000;

// =========================================================================
// 1. CONFIGURATION DE BASE & MIDDLEWARES
// =========================================================================

// Permet de lire le JSON envoyé dans les requêtes (POST, PUT)
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Configuration du moteur de template EJS et des fichiers statiques
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.static(path.join(__dirname, 'public')));

// Dossier pour stocker les photos et documents envoyés
const uploadDir = path.join(__dirname, 'public', 'uploads');
fs.mkdirSync(uploadDir, { recursive: true });

// Configuration de Multer (limite : 10 Mo)
const storage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, uploadDir),
    filename: (req, file, cb) => {
        const unique = Date.now() + '-' + Math.round(Math.random() * 1e9);
        const safeName = file.originalname.replace(/[^a-zA-Z0-9._-]/g, '_');
        cb(null, `${unique}-${safeName}`);
    }
});
const upload = multer({
    storage,
    limits: { fileSize: 10 * 1024 * 1024 } // 10 Mo max
});

// Configuration des sessions (à stocker dans Redis/DB en production)
const sessionMiddleware = session({
    secret: process.env.SESSION_SECRET || 'entre-nous-secret-super-securise',
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true, // Sécurité : empêche le JS client de lire le cookie
        maxAge: 1000 * 60 * 60 * 24 // 24 heures
    }
});

// On attache la session à Express
app.use(sessionMiddleware);

// On PARTAGE la même session avec Socket.IO (Exigence de sécurité n°2)
io.engine.use(sessionMiddleware);

// =========================================================================
// 2. GESTION DE LA PRÉSENCE EN TEMPS RÉEL
// =========================================================================
// Stockage en mémoire des utilisateurs actuellement connectés en Socket.IO
// Clé : userId (entier), Valeur : nombre de connexions actives (onglets ouverts)
const activeConnections = new Map();

function isUserOnline(userId) {
    return (activeConnections.get(Number(userId)) || 0) > 0;
}

// =========================================================================
// 3. MIDDLEWARES DE SÉCURITÉ (middlewares/auth.js)
// =========================================================================

// Vérifie que l'utilisateur est connecté et que son compte est toujours actif
async function requireAuth(req, res, next) {
    try {
        if (!req.session.userId) {
            return res.status(401).json({ message: 'Non authentifié. Veuillez vous connecter.' });
        }
        const [rows] = await db.execute(
            'SELECT id, nom, ident, role, actif FROM utilisateurs WHERE id = ?',
            [Number(req.session.userId)]
        );
        const user = rows[0];
        if (!user || !user.actif) {
            req.session.destroy();
            return res.status(403).json({ message: 'Compte introuvable ou désactivé.' });
        }
        req.currentUser = {
            ...user,
            id: Number(user.id),
            actif: Boolean(user.actif)
        };
        next();
    } catch (err) {
        console.error('Erreur requireAuth :', err);
        res.status(500).json({ message: 'Erreur serveur lors de la vérification de session.' });
    }
}

// Vérifie que l'utilisateur est administrateur
function requireAdmin(req, res, next) {
    if (req.currentUser.role !== 'admin') {
        return res.status(403).json({ message: 'Accès réservé aux administrateurs.' });
    }
    next();
}

// Fonction utilitaire pour formater la clé de conversation privée
function formatPrivateKey(idA, idB) {
    return [Number(idA), Number(idB)].sort((a, b) => a - b).join('-');
}

// =========================================================================
// 4. ROUTES VUE PRINCIPALE
// =========================================================================

app.get('/', (req, res) => {
    res.render('index'); // Affiche views/index.ejs
});

// =========================================================================
// 5. ROUTES API : AUTHENTIFICATION (routes/auth.js)
// =========================================================================

app.post('/api/auth/login', async (req, res) => {
    try {
        const { ident, mdp } = req.body;

        if (!ident || !mdp) {
            return res.status(400).json({ message: 'Identifiant et mot de passe requis.' });
        }

        const [rows] = await db.execute(
            'SELECT id, nom, ident, mot_de_passe, role, actif FROM utilisateurs WHERE ident = ?',
            [ident.trim()]
        );
        const user = rows[0];

        if (!user) {
            return res.status(401).json({ message: 'Identifiants incorrects.' });
        }

        const match = await bcrypt.compare(mdp, user.mot_de_passe);
        if (!match) {
            return res.status(401).json({ message: 'Identifiants incorrects.' });
        }

        if (!user.actif) {
            return res.status(403).json({ message: 'Votre compte a été désactivé par un administrateur.' });
        }

        // Création de la session serveur
        req.session.userId = Number(user.id);

        // Réponse SANS le mot de passe
        res.json({
            user: {
                id: Number(user.id),
                nom: user.nom,
                ident: user.ident,
                role: user.role,
                actif: Boolean(user.actif),
                enLigne: true
            }
        });
    } catch (err) {
        console.error('Erreur POST /api/auth/login :', err);
        res.status(500).json({ message: 'Erreur serveur lors de la connexion.' });
    }
});

app.post('/api/auth/logout', requireAuth, (req, res) => {
    const userId = req.currentUser.id;
    req.session.destroy(err => {
        if (err) {
            return res.status(500).json({ message: 'Erreur lors de la déconnexion.' });
        }
        res.clearCookie('connect.sid');
        res.json({ message: 'Déconnexion réussie.' });
    });
});

// =========================================================================
// 6. ROUTES API : UTILISATEURS (routes/users.js)
// =========================================================================

// GET /api/users : Accessible à tout utilisateur connecté
app.get('/api/users', requireAuth, async (req, res) => {
    try {
        const isAdmin = req.currentUser.role === 'admin';
        const [rows] = await db.execute(
            'SELECT id, nom, ident, role, actif FROM utilisateurs ORDER BY nom ASC'
        );

        const users = rows.map(u => {
            const id = Number(u.id);
            const actif = Boolean(u.actif);
            // Règle du PDF : un utilisateur normal ne reçoit que id, nom, actif et enLigne
            if (!isAdmin) {
                return {
                    id,
                    nom: u.nom,
                    actif,
                    enLigne: isUserOnline(id)
                };
            }
            // L'admin reçoit tout sauf le mot de passe
            return {
                id,
                nom: u.nom,
                ident: u.ident,
                role: u.role,
                actif,
                enLigne: isUserOnline(id)
            };
        });

        res.json({ users });
    } catch (err) {
        console.error('Erreur GET /api/users :', err);
        res.status(500).json({ message: 'Erreur serveur lors du chargement des utilisateurs.' });
    }
});

// POST /api/users : Création (Admin uniquement)
app.post('/api/users', requireAuth, requireAdmin, async (req, res) => {
    try {
        const { nom, ident, mdp, role } = req.body;

        if (!nom || !ident || !mdp) {
            return res.status(400).json({ message: 'Champs nom, ident et mdp obligatoires.' });
        }

        const cleanNom = nom.trim();
        const cleanIdent = ident.trim();
        const cleanRole = role === 'admin' ? 'admin' : 'user';

        // Vérifier l'unicité de l'identifiant
        const [existing] = await db.execute(
            'SELECT id FROM utilisateurs WHERE ident = ?',
            [cleanIdent]
        );
        if (existing.length > 0) {
            return res.status(409).json({ message: 'Cet identifiant existe déjà.' });
        }

        // Hachage sécurisé du mot de passe avec bcrypt
        const hash = await bcrypt.hash(mdp, 10);

        const [result] = await db.execute(
            'INSERT INTO utilisateurs (nom, ident, mot_de_passe, role, actif) VALUES (?, ?, ?, ?, TRUE)',
            [cleanNom, cleanIdent, hash, cleanRole]
        );

        const newUser = {
            id: Number(result.insertId),
            nom: cleanNom,
            ident: cleanIdent,
            role: cleanRole,
            actif: true,
            enLigne: false
        };

        // Notification temps réel
        io.emit('notification', {
            type: 'notif',
            texte: `Nouveau membre ajouté : ${newUser.nom}`
        });

        res.status(201).json({ user: newUser });
    } catch (err) {
        console.error('Erreur POST /api/users :', err);
        res.status(500).json({ message: 'Erreur serveur lors de la création.' });
    }
});

// PUT /api/users/:id : Modification (Admin uniquement)
app.put('/api/users/:id', requireAuth, requireAdmin, async (req, res) => {
    try {
        const targetId = Number(req.params.id);
        const [rows] = await db.execute(
            'SELECT id, nom, ident, role, actif FROM utilisateurs WHERE id = ?',
            [targetId]
        );
        if (rows.length === 0) {
            return res.status(404).json({ message: 'Utilisateur introuvable.' });
        }

        const current = rows[0];
        const { nom, ident, mdp, role, actif } = req.body;

        const newNom = nom ? nom.trim() : current.nom;
        const newIdent = ident ? ident.trim() : current.ident;
        const newRole = role ? (role === 'admin' ? 'admin' : 'user') : current.role;
        const newActif = typeof actif === 'boolean' ? actif : Boolean(current.actif);
        const actifDb = newActif ? 1 : 0;

        if (mdp) {
            const hash = await bcrypt.hash(mdp, 10);
            await db.execute(
                'UPDATE utilisateurs SET nom = ?, ident = ?, mot_de_passe = ?, role = ?, actif = ? WHERE id = ?',
                [newNom, newIdent, hash, newRole, actifDb, targetId]
            );
        } else {
            await db.execute(
                'UPDATE utilisateurs SET nom = ?, ident = ?, role = ?, actif = ? WHERE id = ?',
                [newNom, newIdent, newRole, actifDb, targetId]
            );
        }

        // Si le compte est désactivé, on déconnecte immédiatement ses sockets
        if (!newActif) {
            io.in(`user:${targetId}`).disconnectSockets(true);
        }

        res.json({
            user: {
                id: targetId,
                nom: newNom,
                ident: newIdent,
                role: newRole,
                actif: newActif,
                enLigne: isUserOnline(targetId)
            }
        });
    } catch (err) {
        console.error('Erreur PUT /api/users/:id :', err);
        res.status(500).json({ message: 'Erreur serveur lors de la modification.' });
    }
});

// DELETE /api/users/:id : Suppression (Admin uniquement)
app.delete('/api/users/:id', requireAuth, requireAdmin, async (req, res) => {
    try {
        const targetId = Number(req.params.id);
        if (targetId === req.currentUser.id) {
            return res.status(400).json({ message: 'Vous ne pouvez pas supprimer votre propre compte.' });
        }

        const [result] = await db.execute(
            'DELETE FROM utilisateurs WHERE id = ?',
            [targetId]
        );
        if (result.affectedRows === 0) {
            return res.status(404).json({ message: 'Utilisateur introuvable.' });
        }

        io.in(`user:${targetId}`).disconnectSockets(true);
        res.json({ message: 'Utilisateur supprimé avec succès.' });
    } catch (err) {
        console.error('Erreur DELETE /api/users/:id :', err);
        res.status(500).json({ message: 'Erreur serveur lors de la suppression.' });
    }
});

// =========================================================================
// 7. ROUTES API : MESSAGES (routes/messages.js)
// =========================================================================

app.get('/api/messages/:conversation', requireAuth, async (req, res) => {
    try {
        const conv = req.params.conversation;
        const userId = req.currentUser.id;

        // Vérification des droits si c'est une conversation privée
        if (conv !== 'general') {
            const parts = conv.split('-').map(Number);
            if (parts.length !== 2 || !parts.includes(userId)) {
                return res.status(403).json({ message: 'Accès refusé à cette conversation privée.' });
            }
        }

        const [rows] = await db.execute(
            'SELECT de, texte, date, fichier_url, fichier_nom FROM messages WHERE conversation = ? ORDER BY date ASC',
            [conv]
        );

        const messages = rows.map(m => ({
            de: Number(m.de),
            texte: m.texte,
            date: new Date(m.date).toISOString(),
            fichierUrl: m.fichier_url || null,
            fichierNom: m.fichier_nom || null
        }));

        res.json({ messages });
    } catch (err) {
        console.error('Erreur GET /api/messages :', err);
        res.status(500).json({ message: 'Erreur serveur lors du chargement des messages.' });
    }
});

// POST /api/upload : Envoi d'une photo ou d'un document dans une conversation
app.post('/api/upload', requireAuth, upload.single('fichier'), async (req, res) => {
    try {
        if (!req.file) {
            return res.status(400).json({ message: 'Aucun fichier sélectionné.' });
        }

        const userId = req.currentUser.id;
        const convKey = req.body.conversation || 'general';
        const texte = (req.body.texte || '').trim();
        const now = new Date();

        // Vérification des droits si c'est une conversation privée
        let parts = [];
        if (convKey !== 'general') {
            parts = convKey.split('-').map(Number);
            if (parts.length !== 2 || !parts.includes(userId)) {
                fs.unlink(req.file.path, () => {});
                return res.status(403).json({ message: 'Accès refusé à cette conversation privée.' });
            }
        }

        const fichierUrl = `/uploads/${req.file.filename}`;
        const fichierNom = req.file.originalname;

        await db.execute(
            'INSERT INTO messages (conversation, de, texte, date, fichier_url, fichier_nom) VALUES (?, ?, ?, ?, ?, ?)',
            [convKey, userId, texte, now.toISOString(), fichierUrl, fichierNom]
        );

        const msgObject = {
            conversation: convKey,
            de: userId,
            texte,
            date: now.toISOString(),
            fichierUrl,
            fichierNom
        };

        if (convKey === 'general') {
            io.emit('message:nouveau', msgObject);
        } else {
            io.to(`user:${parts[0]}`).to(`user:${parts[1]}`).emit('message:nouveau', msgObject);
        }

        res.status(201).json({ message: msgObject });
    } catch (err) {
        console.error('Erreur POST /api/upload :', err);
        res.status(500).json({ message: 'Erreur lors de l’envoi du fichier.' });
    }
});

// =========================================================================
// 8. TEMPS RÉEL : SOCKET.IO (sockets/chat.js)
// =========================================================================

io.on('connection', async (socket) => {
    try {
        const session = socket.request.session;
        if (!session || !session.userId) {
            return socket.disconnect(true);
        }

        const userId = Number(session.userId);
        const [rows] = await db.execute(
            'SELECT id, actif FROM utilisateurs WHERE id = ?',
            [userId]
        );
        const user = rows[0];
        if (!user || !user.actif) {
            return socket.disconnect(true);
        }

        // L'utilisateur rejoint sa "room" personnelle pour recevoir ses messages privés
        socket.join(`user:${userId}`);

        // Gestion de la présence en ligne
        const currentCount = activeConnections.get(userId) || 0;
        activeConnections.set(userId, currentCount + 1);
        if (currentCount === 0) {
            io.emit('presence', { id: userId, enLigne: true });
        }

        // Réception d'un nouveau message
        socket.on('message:envoyer', async (data) => {
            try {
                const { conversation, texte } = data || {};
                if (!texte || typeof texte !== 'string' || texte.trim().length === 0) {
                    return;
                }
                if (texte.length > 2000) {
                    return; // Protection contre les messages trop longs
                }

                const cleanText = texte.trim();
                const convKey = conversation || 'general';
                const now = new Date();

                // Vérifier les droits si c'est un message privé
                let parts = [];
                if (convKey !== 'general') {
                    parts = convKey.split('-').map(Number);
                    if (parts.length !== 2 || !parts.includes(userId)) {
                        return;
                    }
                }

                // Sauvegarde en base SQLite avant diffusion
                await db.execute(
                    'INSERT INTO messages (conversation, de, texte, date) VALUES (?, ?, ?, ?)',
                    [convKey, userId, cleanText, now.toISOString()]
                );

                const msgObject = {
                    conversation: convKey,
                    de: userId, // TOUJOURS lu depuis la session serveur !
                    texte: cleanText,
                    date: now.toISOString()
                };

                if (convKey === 'general') {
                    io.emit('message:nouveau', msgObject);
                } else {
                    io.to(`user:${parts[0]}`).to(`user:${parts[1]}`).emit('message:nouveau', msgObject);
                }
            } catch (err) {
                console.error('Erreur message:envoyer :', err);
            }
        });

        // Gestion de la déconnexion
        socket.on('disconnect', () => {
            const count = (activeConnections.get(userId) || 1) - 1;
            if (count <= 0) {
                activeConnections.delete(userId);
                io.emit('presence', { id: userId, enLigne: false });
            } else {
                activeConnections.set(userId, count);
            }
        });
    } catch (err) {
        console.error('Erreur connexion Socket.IO :', err);
        socket.disconnect(true);
    }
});

// =========================================================================
// 9. DÉMARRAGE DU SERVEUR
// =========================================================================

server.listen(PORT, () => {
    console.log(`Serveur Entre Nous démarré sur http://localhost:${PORT}`);
});