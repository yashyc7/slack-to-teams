const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const express = require("express");
const axios = require("axios");

loadEnvFile();

const app = express();
const port = Number(process.env.PORT) || 3000;
const teamsWebhook = process.env.TEAMS_WEBHOOK_URL;
const slackSigningSecret = process.env.SLACK_SIGNING_SECRET;
const maxSlackRequestAgeSeconds = 60 * 5;

if (!teamsWebhook || !slackSigningSecret) {
    throw new Error("Missing TEAMS_WEBHOOK_URL or SLACK_SIGNING_SECRET environment variable.");
}

function loadEnvFile() {
    const envPath = path.join(__dirname, ".env");

    if (!fs.existsSync(envPath)) {
        return;
    }

    const lines = fs.readFileSync(envPath, "utf8").split(/\r?\n/);

    for (const line of lines) {
        const trimmedLine = line.trim();
        if (!trimmedLine || trimmedLine.startsWith("#")) {
            continue;
        }

        const separatorIndex = trimmedLine.indexOf("=");
        if (separatorIndex === -1) {
            continue;
        }

        const key = trimmedLine.slice(0, separatorIndex).trim();
        const value = trimmedLine.slice(separatorIndex + 1).trim();

        if (key && process.env[key] === undefined) {
            process.env[key] = value;
        }
    }
}

app.use(
    express.json({
        verify: (req, res, buf) => {
            req.rawBody = buf.toString("utf8");
        }
    })
);

function isValidSlackSignature(req) {
    const timestamp = req.headers["x-slack-request-timestamp"];
    const slackSignature = req.headers["x-slack-signature"];

    if (!timestamp || !slackSignature || !req.rawBody) {
        return false;
    }

    const ageInSeconds = Math.floor(Date.now() / 1000) - Number(timestamp);
    if (!Number.isFinite(ageInSeconds) || Math.abs(ageInSeconds) > maxSlackRequestAgeSeconds) {
        return false;
    }

    const baseString = `v0:${timestamp}:${req.rawBody}`;
    const expectedSignature = `v0=${crypto
        .createHmac("sha256", slackSigningSecret)
        .update(baseString)
        .digest("hex")}`;

    const provided = Buffer.from(slackSignature, "utf8");
    const expected = Buffer.from(expectedSignature, "utf8");

    if (provided.length !== expected.length) {
        return false;
    }

    return crypto.timingSafeEqual(provided, expected);
}

app.get("/", (req, res) => {
    res.status(200).send("OK");
});

app.post("/slack/events", async (req, res) => {
    if (!isValidSlackSignature(req)) {
        return res.status(401).send("Unauthorized");
    }

    if (req.body.type === "url_verification") {
        return res.json({ challenge: req.body.challenge });
    }

    const event = req.body.event;

    if (event && event.text && !event.bot_id) {
        try {
            await axios.post(teamsWebhook, {
                text: `Slack: ${event.text}`
            });
        } catch (err) {
            console.error("Failed to post to Teams:", err.message);
            return res.sendStatus(502);
        }
    }

    return res.sendStatus(200);
});

app.listen(port, () => {
    console.log(`Running on port ${port}`);
});
