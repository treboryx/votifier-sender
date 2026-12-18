import express from "express";
import cors from "cors";
import { read_request, send_vote, Outcome, VoteResult } from "./votifier";
const app = express();

app.use(express.json());
app.use(cors());

// 400 when the key can't work with the server, 500 for anything else that failed, as before.
const STATUS: Record<Outcome, number> = { ok: 200, bad_key: 400, refused: 500, timeout: 500, error: 500 };

app.post("/", async (req, res) => {
  res.set({
    "Access-Control-Allow-Credentials": true,
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET,OPTIONS,PATCH,DELETE,POST,PUT",
    "Access-Control-Allow-Headers":
      "X-CSRF-Token, X-Requested-With, Accept, Accept-Version, Content-Length, Content-MD5, Content-Type, Date, X-Api-Version",
  });
  res.header("Access-Control-Allow-Origin", "*");
  const vote = read_request(req.body, Date.now());
  if (!vote)
    return res.status(400).json({
      success: false,
      outcome: "error",
      reason: "invalid_request",
      message: "Send settings with a host and a port between 1 and 65535.",
    });
  // Express 4 leaves a rejected handler hanging until the function times out, so answer every failure here.
  const result = await send_vote(vote).catch(
    (error: Error): VoteResult => ({
      outcome: "error",
      reason: "relay_error",
      message: `The relay couldn't send the vote: ${error.message}`,
      protocol: null,
      greeting: null,
      acknowledged: false,
    }),
  );
  return res.status(STATUS[result.outcome]).json({ success: result.outcome === "ok", ...result });
});

app.get("/", (req, res) => {
  return res.redirect("https://crafty.gg");
});

app.listen(2000, () => {
  console.log("Votifier-sender service started");
});

module.exports = app;
