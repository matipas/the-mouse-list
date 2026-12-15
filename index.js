
const { onRequest } = require('firebase-functions/v2/https');
const { defineSecret } = require('firebase-functions/params');
const admin = require('firebase-admin');

admin.initializeApp();
const db = admin.firestore();
const ADMIN_PASSWORD = defineSecret('ADMIN_PASSWORD');

exports.adminApi = onRequest(
  { cors: true, secrets: [ADMIN_PASSWORD], region: 'europe-west1' },
  async (req, res) => {
    if (req.method !== 'POST') {
      return res.status(405).json({ error: 'Method not allowed' });
    }

    try {
      const authHeader = req.get('authorization') || '';
      const match = authHeader.match(/^Bearer (.+)$/);

      if (!match) {
        return res.status(401).json({ error: 'Please log in first.' });
      }

      const decoded = await admin.auth().verifyIdToken(match[1]);
      const profileSnap = await db.collection('profiles').doc(decoded.uid).get();

      if (!profileSnap.exists || profileSnap.data().username !== 'natipas') {
        return res.status(403).json({
          error: 'Only the natipas account can use the admin panel.'
        });
      }

      const supplied = req.get('x-admin-password') || '';

      if (!supplied || supplied !== ADMIN_PASSWORD.value()) {
        return res.status(403).json({ error: 'Incorrect moderator password.' });
      }

      const body = req.body || {};
      const { action, id, status, uid, banned, deleted } = body;

      if (action === 'verify') {
        return res.json({ ok: true });
      }

      if (action === 'list') {
        const snap = await db.collection('submissions')
          .orderBy('createdAt', 'desc')
          .get();

        return res.json({
          submissions: snap.docs.map(doc => ({
            id: doc.id,
            ...doc.data()
          }))
        });
      }

      if (action === 'review') {
        if (typeof id !== 'string' ||
            !['accepted', 'rejected'].includes(status)) {
          return res.status(400).json({ error: 'Invalid review request.' });
        }

        const ref = db.collection('submissions').doc(id);
        const doc = await ref.get();

        if (!doc.exists) {
          return res.status(404).json({ error: 'Submission not found.' });
        }

        await ref.update({
          status,
          reviewedAt: admin.firestore.FieldValue.serverTimestamp()
        });

        return res.json({ ok: true });
      }

      if (action === 'listPlayers') {
        const [profiles, submissions] = await Promise.all([
          db.collection('profiles').get(),
          db.collection('submissions').get()
        ]);

        const totals = {};

        submissions.docs.forEach(d => {
          const x = d.data();
          const key = x.user_id;

          if (!key) return;

          totals[key] ||= { totalCount: 0, acceptedCount: 0 };
          totals[key].totalCount++;

          if (x.status === 'accepted') {
            totals[key].acceptedCount++;
          }
        });

        const players = profiles.docs.map(d => {
          const p = d.data();

          return {
            uid: d.id,
            username: p.username || 'Unknown',
            country: p.country || '',
            banned: !!p.banned,
            createdAt: p.createdAt?.toDate?.()?.toISOString?.() || null,
            ...(totals[d.id] || {
              totalCount: 0,
              acceptedCount: 0
            })
          };
        });

        return res.json({ players });
      }

      if (action === 'setBan') {
        if (typeof uid !== 'string' || typeof banned !== 'boolean') {
          return res.status(400).json({ error: 'Invalid player update.' });
        }

        if (uid === decoded.uid && banned) {
          return res.status(400).json({
            error: 'You cannot ban the owner account.'
          });
        }

        const ref = db.collection('profiles').doc(uid);
        const snap = await ref.get();

        if (!snap.exists) {
          return res.status(404).json({ error: 'Player not found.' });
        }

        await ref.update({ banned });

        return res.json({ ok: true });
      }

      if (action === 'listLevels') {
        const snap = await db.collection('submissions')
          .where('status', '==', 'accepted')
          .orderBy('createdAt', 'desc')
          .get();

        return res.json({
          levels: snap.docs.map(d => ({
            id: d.id,
            ...d.data(),
            deleted: !!d.data().deleted
          }))
        });
      }

      if (action === 'setLevelDeleted') {
        if (typeof id !== 'string' || typeof deleted !== 'boolean') {
          return res.status(400).json({ error: 'Invalid level update.' });
        }

        const ref = db.collection('submissions').doc(id);
        const snap = await ref.get();

        if (!snap.exists || snap.data().status !== 'accepted') {
          return res.status(404).json({
            error: 'Accepted level not found.'
          });
        }

        await ref.update({ deleted });

        return res.json({ ok: true });
      }

      return res.status(400).json({ error: 'Unknown admin action.' });

    } catch (error) {
      console.error(error);
      return res.status(500).json({
        error: 'Moderator request failed.'
      });
    }
  }
);
