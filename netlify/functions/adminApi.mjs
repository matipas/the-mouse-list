
import { getStore } from "@netlify/blobs";
import {
  createHmac,
  timingSafeEqual,
  randomUUID
} from "node:crypto";

const store = getStore("mouse-list-data");

const ADMIN_USERNAME = "natipas";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json"
};

function response(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: corsHeaders
  });
}

function createToken() {
  const secret = process.env.ADMIN_SESSION_SECRET;

  if (!secret) {
    throw new Error("ADMIN_SESSION_SECRET is missing");
  }

  const payload = Buffer.from(JSON.stringify({
    username: ADMIN_USERNAME,
    expires: Date.now() + 24 * 60 * 60 * 1000
  })).toString("base64url");

  const signature = createHmac("sha256", secret)
    .update(payload)
    .digest("base64url");

  return `${payload}.${signature}`;
}

function verifyToken(token) {
  try {
    const secret = process.env.ADMIN_SESSION_SECRET;

    if (!secret || !token) return false;

    const parts = token.split(".");
    if (parts.length !== 2) return false;

    const [payload, signature] = parts;

    const expected = createHmac("sha256", secret)
      .update(payload)
      .digest();

    const received = Buffer.from(signature, "base64url");

    if (
      received.length !== expected.length ||
      !timingSafeEqual(received, expected)
    ) {
      return false;
    }

    const data = JSON.parse(
      Buffer.from(payload, "base64url").toString()
    );

    return (
      data.username === ADMIN_USERNAME &&
      data.expires > Date.now()
    );
  } catch {
    return false;
  }
}

async function getSubmissions() {
  const result = await store.list({
    prefix: "submissions/"
  });

  const submissions = [];

  for (const blob of result.blobs) {
    const item = await store.get(blob.key, {
      type: "json"
    });

    if (item) submissions.push(item);
  }

  return submissions;
}

async function getLevels() {
  const result = await store.list({
    prefix: "levels/"
  });

  const levels = [];

  for (const blob of result.blobs) {
    const item = await store.get(blob.key, {
      type: "json"
    });

    if (item) levels.push(item);
  }

  return levels;
}

export default async (request) => {
  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: corsHeaders
    });
  }

  if (request.method !== "POST") {
    return response({
      success: false,
      error: "Method not allowed"
    }, 405);
  }

  try {
    const body = await request.json();
    const { action } = body;

    // ADMIN LOGIN
    if (action === "login") {
      const password = body.password;

      if (
        !process.env.ADMIN_PASSWORD ||
        password !== process.env.ADMIN_PASSWORD
      ) {
        return response({
          success: false,
          error: "Incorrect password"
        }, 401);
      }

      return response({
        success: true,
        username: ADMIN_USERNAME,
        token: createToken()
      });
    }

    // PUBLIC SUBMISSION
    if (action === "submit") {
      const submission = body.submission;

      if (
        !submission ||
        !submission.levelId ||
        !String(submission.levelId).trim()
      ) {
        return response({
          success: false,
          error: "A level ID is required"
        }, 400);
      }

      const id = randomUUID();

      const newSubmission = {
        ...submission,
        id,
        status: "pending",
        submittedAt: new Date().toISOString()
      };

      await store.setJSON(
        `submissions/${id}`,
        newSubmission
      );

      return response({
        success: true,
        message: "Submission received!",
        submission: newSubmission
      });
    }

    // VERIFY ADMIN SESSION
    const authorization = request.headers.get("Authorization");
    const token = authorization?.startsWith("Bearer ")
      ? authorization.slice(7)
      : null;

    if (!verifyToken(token)) {
      return response({
        success: false,
        error: "Unauthorized"
      }, 401);
    }

    // GET ALL SUBMISSIONS
    if (action === "listSubmissions") {
      const submissions = await getSubmissions();

      return response({
        success: true,
        submissions
      });
    }

    // ACCEPT OR REJECT SUBMISSION
    if (action === "review") {
      const { id } = body;
      const decision = body.status || body.decision;

      if (!id || !["accepted", "rejected"].includes(decision)) {
        return response({
          success: false,
          error: "Invalid submission ID or decision"
        }, 400);
      }

      const key = `submissions/${id}`;

      const submission = await store.get(key, {
        type: "json"
      });

      if (!submission) {
        return response({
          success: false,
          error: "Submission not found"
        }, 404);
      }

      const updatedSubmission = {
        ...submission,
        status: decision,
        reviewedAt: new Date().toISOString()
      };

      await store.setJSON(key, updatedSubmission);

      if (decision === "accepted") {
        await store.setJSON(
          `levels/${id}`,
          updatedSubmission
        );
      } else {
        await store.delete(`levels/${id}`);
      }

      return response({
        success: true,
        message: `Submission ${decision}`,
        submission: updatedSubmission
      });
    }

    // PUBLIC ACCEPTED LEVELS
    if (action === "listLevels") {
      const levels = await getLevels();

      return response({
        success: true,
        levels
      });
    }

    return response({
      success: false,
      error: "Unknown action"
    }, 400);

  } catch (error) {
    console.error("Admin API error:", error);

    return response({
      success: false,
      error: "Internal server error"
    }, 500);
  }
};
