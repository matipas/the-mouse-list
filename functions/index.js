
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
      const profileRef = db.collection('profiles').doc(decoded.uid);
      const profileSnap = await profileRef.get();

      if (
        !profileSnap.exists ||
        String(profileSnap.data().username || '').toLowerCase() !== 'natipas'
      ) {
        return res.status(403).json({
          error: 'Only the natipas owner account can use this panel.'
        });
      }

      const supplied = req.get('x-admin-password') || '';
      if (!supplied || supplied !== ADMIN_PASSWORD.value()) {
        return res.status(403).json({
          error: 'Incorrect moderator password.'
        });
      }

      const { action, id, status, uid, banned } = req.body || {};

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
        if (
          typeof id !== 'string' ||
          !['accepted', 'rejected'].includes(status)
        ) {
          return res.status(400).json({
            error: 'Invalid review request.'
          });
        }

        const ref = db.collection('submissions').doc(id);
        const doc = await ref.get();

        if (!doc.exists) {
          return res.status(404).json({
            error: 'Submission not found.'
          });
        }

        await ref.update({
          status,
          reviewedAt: admin.firestore.FieldValue.serverTimestamp(),
          reviewedBy: decoded.uid
        });

        return res.json({ ok: true });
      }

      if (action === 'deleteLevel' || action === 'restoreLevel') {
        if (typeof id !== 'string') {
          return res.status(400).json({ error: 'Invalid level ID.' });
        }

        const ref = db.collection('submissions').doc(id);
        const doc = await ref.get();

        if (!doc.exists) {
          return res.status(404).json({ error: 'Level not found.' });
        }

        const expected = action === 'deleteLevel' ? 'accepted' : 'deleted';
        const next = action === 'deleteLevel' ? 'deleted' : 'accepted';

        if ((doc.data().status || 'pending') !== expected) {
          return res.status(409).json({
            error: 'This level is not in the expected section anymore. Refresh and try again.'
          });
        }

        await ref.update({
          status: next,
          moderatedAt: admin.firestore.FieldValue.serverTimestamp(),
          moderatedBy: decoded.uid
        });

        return res.json({ ok: true });
      }

      if (action === 'players') {
        const [profilesSnap, submissionsSnap] = await Promise.all([
          db.collection('profiles').get(),
          db.collection('submissions').get()
        ]);

        const totals = {};

        for (const d of submissionsSnap.docs) {
          const x = d.data();
          const key = x.user_id || '';
          if (!key) continue;

          totals[key] ||= { totalCount: 0, acceptedCount: 0 };
          totals[key].totalCount++;

          if (x.status === 'accepted') {
            totals[key].acceptedCount++;
          }
        }

        const players = profilesSnap.docs.map(d => {
          const p = d.data();

          return {
            uid: d.id,
            username: String(p.username || 'Unknown'),
            country: String(p.country || ''),
            banned: p.banned === true,
            ...(totals[d.id] || {
              totalCount: 0,
              acceptedCount: 0
            })
          };
        }).sort((a, b) => a.username.localeCompare(b.username));

        return res.json({ players });
      }

      if (action === 'setBan') {
        if (typeof uid !== 'string' || typeof banned !== 'boolean') {
          return res.status(400).json({
            error: 'Invalid player moderation request.'
          });
        }

        if (uid === decoded.uid && banned) {
          return res.status(400).json({
            error: 'You cannot ban the owner account.'
          });
        }

        const ref = db.collection('profiles').doc(uid);
        const doc = await ref.get();

        if (!doc.exists) {
          return res.status(404).json({ error: 'Player not found.' });
        }

        if (String(doc.data().username || '').toLowerCase() === 'natipas') {
          return res.status(400).json({
            error: 'The owner account cannot be banned.'
          });
        }

        await ref.update({
          banned,
          moderatedAt: admin.firestore.FieldValue.serverTimestamp(),
          moderatedBy: decoded.uid
        });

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
w
