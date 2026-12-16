
import { getStore } from "@netlify/blobs";
import {
  createHmac,
  timingSafeEqual,
  randomUUID
} from "node:crypto";

const store = getStore("mouse-list-data");

const SECRET = process.env.ADMIN_SESSION_SECRET;
const PASSWORD = process.env.ADMIN_PASSWORD;

function response(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json"
    }
  });
}

function createToken() {
  const payload = Buffer.from(
    JSON.stringify({
      admin: "natipas",
      expires: Date.now() + 86400000
    })
  ).toString("base64url");

  const signature = createHmac("sha256", SECRET)
    .update(payload)
    .digest("base64url");

  return `${payload}.${signature}`;
}

function verifyToken(req) {
  if (!SECRET) return false;

  const token = (req.headers.get("authorization") || "")
    .replace("Bearer ", "");

  const parts = token.split(".");
  if (parts.length !== 2) return false;

  const expected = createHmac("sha256", SECRET)
    .update(parts[0])
    .digest();

  let actual;

  try {
    actual = Buffer.from(parts[1], "base64url");
  } catch {
    return false;
  }

  if (
    actual.length !== expected.length ||
    !timingSafeEqual(actual, expected)
  ) return false;

  try {
    const data = JSON.parse(
      Buffer.from(parts[0], "base64url").toString()
    );

    return data.admin === "natipas" &&
      data.expires > Date.now();
  } catch {
    return false;
  }
}

export default async (req) => {
  if (req.method !== "POST") {
    return response({ error: "Method not allowed" }, 405);
  }

  if (!PASSWORD || !SECRET) {
    return response({
      error: "Backend environment variables are missing."
    }, 500);
  }

  try {
    const body = await req.json();
    const action = body.action;

    // ADMIN LOGIN
    if (action === "login") {
      const supplied = Buffer.from(
        String(body.password || "")
      );
      const correct = Buffer.from(PASSWORD);

      if (
        supplied.length !== correct.length ||
        !timingSafeEqual(supplied, correct)
      ) {
        return response({
          success: false,
          error: "Incorrect password"
        }, 401);
      }

      return response({
        success: true,
        token: createToken(),
        username: "natipas"
      });
    }

    // PUBLIC SUBMISSION
    if (action === "submit") {
      const submission = body.submission;

      if (
        !submission ||
        typeof submission !== "object" ||
        Array.isArray(submission) ||
        !submission.levelId
      ) {
        return response({
          error: "A valid level ID is required."
        }, 400);
      }

      const id = randomUUID();

      const saved = {
        ...submission,
        id,
        status: "pending",
        submittedAt: new Date().toISOString()
      };

      await store.setJSON(
        `submissions/${id}`,
        saved
      );

      return response({
        success: true,
        message: "Submission received!",
        id
      });
    }

    // ALL OTHER ACTIONS REQUIRE ADMIN LOGIN
    if (!verifyToken(req)) {
      return response({
        error: "Unauthorized"
      }, 401);
    }

    // GET SUBMISSIONS
    if (action === "listSubmissions") {
      const { blobs } = await store.list({
        prefix: "submissions/"
      });

      const submissions = await Promise.all(
        blobs.map(item =>
          store.get(item.key, { type: "json" })
        )
      );

      return response({
        success: true,
        submissions: submissions.filter(Boolean)
      });
    }

    // ACCEPT OR REJECT SUBMISSION
    if (action === "review") {
      const { id, decision } = body;

      if (
        typeof id !== "string" ||
        !["accepted", "rejected"].includes(decision)
      ) {
        return response({
          error: "Invalid review request"
        }, 400);
      }

      const key = `submissions/${id}`;
      const submission = await store.get(
        key,
        { type: "json" }
      );

      if (!submission) {
        return response({
          error: "Submission not found"
        }, 404);
      }

      submission.status = decision;
      submission.reviewedAt = new Date().toISOString();

      await store.setJSON(key, submission);

      const levelKey = `levels/${id}`;

      if (decision === "accepted") {
        await store.setJSON(levelKey, submission);
      } else {
        await store.delete(levelKey);
      }

      return response({
        success: true,
        message: `Submission ${decision}`
      });
    }

    // PUBLIC ACCEPTED LEVELS
    if (action === "listLevels") {
      const { blobs } = await store.list({
        prefix: "levels/"
      });

      const levels = await Promise.all(
        blobs.map(item =>
          store.get(item.key, { type: "json" })
        )
      );

      return response({
        success: true,
        levels: levels.filter(Boolean)
      });
    }

    return response({
      error: "Unknown action"
    }, 400);

  } catch (error) {
    console.error("Admin API error:", error);

    return response({
      error: "Internal server error"
    }, 500);
  }
};
