"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const express_1 = __importDefault(require("express"));
const cors_1 = __importDefault(require("cors"));
const votifier_1 = require("./votifier");
const app = express_1.default();
app.use(express_1.default.json());
app.use(cors_1.default());
// 400 when the key can't work with the server, 500 for anything else that failed, as before.
const STATUS = { ok: 200, bad_key: 400, refused: 500, timeout: 500, error: 500 };
app.post("/", async (req, res) => {
    res.set({
        "Access-Control-Allow-Credentials": true,
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET,OPTIONS,PATCH,DELETE,POST,PUT",
        "Access-Control-Allow-Headers": "X-CSRF-Token, X-Requested-With, Accept, Accept-Version, Content-Length, Content-MD5, Content-Type, Date, X-Api-Version",
    });
    res.header("Access-Control-Allow-Origin", "*");
    const vote = votifier_1.read_request(req.body, Date.now());
    if (!vote)
        return res.status(400).json({
            success: false,
            outcome: "error",
            reason: "invalid_request",
            message: "Send settings with a host and a port between 1 and 65535.",
        });
    // Express 4 leaves a rejected handler hanging until the function times out, so answer every failure here.
    const result = await votifier_1.send_vote(vote).catch((error) => ({
        outcome: "error",
        reason: "relay_error",
        message: `The relay couldn't send the vote: ${error.message}`,
        protocol: null,
        greeting: null,
        acknowledged: false,
    }));
    return res.status(STATUS[result.outcome]).json({ success: result.outcome === "ok", ...result });
});
app.get("/", (req, res) => {
    return res.redirect("https://crafty.gg");
});
app.listen(2000, () => {
    console.log("Votifier-sender service started");
});
module.exports = app;
//# sourceMappingURL=index.js.map