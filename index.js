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

      await admin.auth().verifyIdToken(match[1]);

      const supplied = req.get('x-admin-password') || '';

      if (!supplied || supplied !== ADMIN_PASSWORD.value()) {
        return res.status(403).json({ error: 'Incorrect moderator password.' });
      }

      const { action, id, status } = req.body || {};

      if (action === 'verify') {
        return res.json({ ok: true });
      }

      if (action === 'list') {
        const snap = await db.collection('submissions')
          .orderBy('createdAt', 'desc')
          .get();

        const submissions = snap.docs.map(doc => ({
          id: doc.id,
          ...doc.data()
        }));

        return res.json({ submissions });
      }

      if (action === 'review') {
        if (typeof id !== 'string' ||
            !['accepted', 'rejected'].includes(status)) {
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
          reviewedAt: admin.firestore.FieldValue.serverTimestamp()
        });

        return res.json({ ok: true });
      }

      return res.status(400).json({
        error: 'Unknown admin action.'
      });

    } catch (error) {
      console.error(error);
      return res.status(500).json({
        error: 'Moderator request failed.'
      });
    }
  }
);
