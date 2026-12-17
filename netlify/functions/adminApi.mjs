import { initializeApp, cert, getApps } from "firebase-admin/app";
import { getAuth } from "firebase-admin/auth";
import { getFirestore, FieldValue } from "firebase-admin/firestore";

let app;

function getFirebase() {
  if (!app) {
    const serviceAccount = JSON.parse(
      process.env.FIREBASE_SERVICE_ACCOUNT_JSON
    );

    app = getApps().length
      ? getApps()[0]
      : initializeApp({ credential: cert(serviceAccount) });
  }

  return {
    auth: getAuth(app),
    db: getFirestore(app)
  };
}

export const handler = async (event) => {
  const headers = {
    "Content-Type": "application/json",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, x-admin-password",
    "Access-Control-Allow-Methods": "POST, OPTIONS"
  };

  const reply = (statusCode, data) => ({
    statusCode,
    headers,
    body: JSON.stringify(data)
  });

  if (event.httpMethod === "OPTIONS") {
    return { statusCode: 204, headers, body: "" };
  }

  if (event.httpMethod !== "POST") {
    return reply(405, { error: "Method not allowed." });
  }

  try {
    if (
      !process.env.ADMIN_PASSWORD ||
      !process.env.FIREBASE_SERVICE_ACCOUNT_JSON
    ) {
      return reply(500, {
        error: "Netlify environment variables are missing."
      });
    }

    const { auth, db } = getFirebase();

    const authHeader =
      event.headers.authorization ||
      event.headers.Authorization ||
      "";

    const match = authHeader.match(/^Bearer (.+)$/);

    if (!match) {
      return reply(401, { error: "Please log in first." });
    }

    const decoded = await auth.verifyIdToken(match[1]);

    const profileRef = db.collection("profiles").doc(decoded.uid);
    const profile = await profileRef.get();

    if (
      !profile.exists ||
      String(profile.data().username || "").toLowerCase() !== "natipas"
    ) {
      return reply(403, {
        error: "Only the natipas owner account can use this panel."
      });
    }

    const suppliedPassword =
      event.headers["x-admin-password"] ||
      event.headers["X-Admin-Password"];

    if (suppliedPassword !== process.env.ADMIN_PASSWORD) {
      return reply(403, { error: "Incorrect moderator password." });
    }

    const body = JSON.parse(event.body || "{}");
    const { action, id, status, uid, banned } = body;

    if (action === "verify") {
      return reply(200, { ok: true });
    }

    if (action === "list") {
      const snap = await db.collection("submissions")
        .orderBy("createdAt", "desc")
        .get();

      return reply(200, {
        submissions: snap.docs.map(doc => ({
          id: doc.id,
          ...doc.data()
        }))
      });
    }

    if (action === "review") {
      if (
        typeof id !== "string" ||
        !["accepted", "rejected"].includes(status)
      ) {
        return reply(400, { error: "Invalid review request." });
      }

      const ref = db.collection("submissions").doc(id);
      const doc = await ref.get();

      if (!doc.exists) {
        return reply(404, { error: "Submission not found." });
      }

      await ref.update({
        status,
        reviewedAt: FieldValue.serverTimestamp(),
        reviewedBy: decoded.uid
      });

      return reply(200, { ok: true });
    }

    if (action === "listPlayers" || action === "players") {
      const snap = await db.collection("profiles").get();

      const players = snap.docs.map(doc => ({
        uid: doc.id,
        username: doc.data().username || "Unknown player",
        country: doc.data().country || "",
        banned: doc.data().banned === true
      }));

      players.sort((a, b) => a.username.localeCompare(b.username));

      return reply(200, { players });
    }

    if (action === "setBan") {
      if (typeof uid !== "string" || typeof banned !== "boolean") {
        return reply(400, {
          error: "Invalid player moderation request."
        });
      }

      const ref = db.collection("profiles").doc(uid);
      const player = await ref.get();

      if (!player.exists) {
        return reply(404, { error: "Player not found." });
      }

      if (
        String(player.data().username || "").toLowerCase() === "natipas"
      ) {
        return reply(400, { error: "The owner cannot be banned." });
      }

      await ref.update({
        banned,
        banUpdatedAt: FieldValue.serverTimestamp()
      });

      return reply(200, { ok: true });
    }

    if (action === "deleteLevel" || action === "restoreLevel") {
      if (typeof id !== "string") {
        return reply(400, { error: "Invalid level ID." });
      }

      const ref = db.collection("submissions").doc(id);
      const doc = await ref.get();

      if (!doc.exists) {
        return reply(404, { error: "Level not found." });
      }

      const deleting = action === "deleteLevel";
      const expected = deleting ? "accepted" : "deleted";
      const next = deleting ? "deleted" : "accepted";

      if ((doc.data().status || "pending") !== expected) {
        return reply(409, {
          error: "Level status has changed. Refresh and try again."
        });
      }

      await ref.update({
        status: next,
        moderatedAt: FieldValue.serverTimestamp(),
        moderatedBy: decoded.uid
      });

      return reply(200, { ok: true });
    }

    return reply(400, { error: "Unknown admin action." });

  } catch (error) {
    console.error("Admin API error:", error);

    return reply(500, {
      error: "Admin request failed. Check your Netlify function logs."
    });
  }
};
