/**
 * server.js
 * Main Gateway Hub and Rate Limiter Dashboard.
 * 1. Hosts SRE Dashboard and Control APIs on Port 8090.
 * 2. Hosts HTTP Reverse Proxy Gateway on Port 8095.
 * 3. Streams real-time rate limiter queues, token refilling, and traffic outcomes via WebSockets.
 */

const express = require("express");
const http = require("http");
const { Server } = require("socket.io");
const cors = require("cors");
const path = require("path");
const dotenv = require("dotenv");

// Core Rate Limiting & Security Algorithms
const TokenBucket = require("./lib/TokenBucket");
const LeakyBucket = require("./lib/LeakyBucket");
const SlidingWindow = require("./lib/SlidingWindow");
const SecurityGuard = require("./lib/SecurityGuard");

dotenv.config();

const PORT = process.env.PORT || 8090;
const GATEWAY_PORT = process.env.GATEWAY_PORT || 8095;
const UPSTREAM_URL = process.env.UPSTREAM_URL || `http://127.0.0.1:${PORT}/api/mock-upstream`;

// --- Initialize Core Engines ---
const tokenBucket = new TokenBucket(10, 2); // default capacity = 10, refill = 2 tokens/sec
const leakyBucket = new LeakyBucket(5, 1);    // default capacity = 5, leak rate = 1 req/sec
const slidingWindow = new SlidingWindow(10, 10); // default limit = 10 requests, window = 10 seconds
const securityGuard = new SecurityGuard();

let activeAlgorithm = "token-bucket"; // "token-bucket" | "leaky-bucket" | "sliding-window"
const historyLogs = [];

// --- 1. Dashboard & Management UI Server (Port 8090) ---
const app = express();
const dashboardServer = http.createServer(app);
const io = new Server(dashboardServer, {
  cors: { origin: "*", methods: ["GET", "POST"] }
});

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

// Set up Leaky Bucket leak event hook to notify UI
leakyBucket.setOnLeak((ip, queueLength) => {
  io.emit("leaky-bucket-leak", {
    ip,
    queueLength,
    capacity: leakyBucket.capacity
  });
});

// Telemetry Stats aggregator
function getTelemetrySummary() {
  const last30 = historyLogs.slice(-30);
  const total = historyLogs.length;
  const passed = historyLogs.filter(h => h.allowed).length;
  const blocked = historyLogs.filter(h => !h.allowed).length;
  
  const count429 = historyLogs.filter(h => h.statusCode === 429).length;
  const count401 = historyLogs.filter(h => h.statusCode === 401).length;
  const count403 = historyLogs.filter(h => h.statusCode === 403).length;

  const avgLatency = total ? Math.round(historyLogs.reduce((acc, h) => acc + h.latency, 0) / total) : 0;

  return {
    totals: {
      total,
      passed,
      blocked,
      rateLimited: count429,
      unauthorized: count401,
      forbidden: count403,
      avgLatency
    },
    recent: last30
  };
}

function getCurrentBucketState(ip) {
  if (activeAlgorithm === "token-bucket") {
    return {
      type: "token-bucket",
      tokens: tokenBucket.getTokens(ip),
      capacity: tokenBucket.capacity,
      refillRate: tokenBucket.refillRate
    };
  } else if (activeAlgorithm === "leaky-bucket") {
    return {
      type: "leaky-bucket",
      queueLength: leakyBucket.getQueueLength(ip),
      capacity: leakyBucket.capacity,
      leakRate: leakyBucket.leakRate
    };
  } else if (activeAlgorithm === "sliding-window") {
    return {
      type: "sliding-window",
      count: slidingWindow.getLogCount(ip),
      limit: slidingWindow.limit,
      windowSize: slidingWindow.windowSize
    };
  }
}

// Log builder helper
const finalizeRequestLog = (clientIp, method, urlPath, statusCode, startTime, allowed, reason, meta = {}) => {
  const latency = Date.now() - startTime;
  const logRecord = {
    id: `req_${Date.now()}_${Math.random().toString(36).substr(2, 5)}`,
    timestamp: new Date().toISOString(),
    clientIp,
    method,
    url: urlPath,
    statusCode,
    latency,
    allowed,
    reason, // 'SUCCESS' | 'RATE_LIMITED' | 'IP_BLACKLISTED' | 'MISSING_API_KEY' | 'INVALID_API_KEY'
    algorithm: activeAlgorithm,
    ...meta
  };

  historyLogs.push(logRecord);
  if (historyLogs.length > 500) {
    historyLogs.shift();
  }

  // Stream metrics to clients
  io.emit("request-processed", {
    record: logRecord,
    summary: getTelemetrySummary(),
    bucketState: getCurrentBucketState(clientIp)
  });
};

// --- Mock Upstream Backend ---
app.get(["/api/mock-upstream", "/api/data/fetch"], (req, res) => {
  const delay = req.query.delay ? parseInt(req.query.delay) : 30; // mock response delay
  setTimeout(() => {
    res.json({
      status: "success",
      message: "API Gateway proxy routed successfully to Mock Node!",
      timestamp: new Date().toISOString(),
      serverNode: "mock-backend-srv-01",
      health: "green"
    });
  }, delay);
});

// --- Settings and Controllers REST Endpoints ---
app.get("/api/settings", (req, res) => {
  res.json({
    activeAlgorithm,
    tokenBucket: {
      capacity: tokenBucket.capacity,
      refillRate: tokenBucket.refillRate
    },
    leakyBucket: {
      capacity: leakyBucket.capacity,
      leakRate: leakyBucket.leakRate
    },
    slidingWindow: {
      limit: slidingWindow.limit,
      windowSize: slidingWindow.windowSize
    },
    security: {
      apiKeyRequired: securityGuard.apiKeyRequired,
      apiKeys: securityGuard.getApiKeys(),
      blacklistedIps: securityGuard.getBlacklistedIps()
    },
    summary: getTelemetrySummary()
  });
});

app.post("/api/settings", (req, res) => {
  const { algorithm, tokenBucket: tb, leakyBucket: lb, slidingWindow: sw } = req.body;

  if (algorithm && ["token-bucket", "leaky-bucket", "sliding-window"].includes(algorithm)) {
    activeAlgorithm = algorithm;
  }

  if (tb) {
    tokenBucket.updateSettings(tb.capacity, tb.refillRate);
  }
  if (lb) {
    leakyBucket.updateSettings(lb.capacity, lb.leakRate);
  }
  if (sw) {
    slidingWindow.updateSettings(sw.limit, sw.windowSize);
  }

  io.emit("settings-changed", {
    activeAlgorithm,
    tokenBucket: { capacity: tokenBucket.capacity, refillRate: tokenBucket.refillRate },
    leakyBucket: { capacity: leakyBucket.capacity, leakRate: leakyBucket.leakRate },
    slidingWindow: { limit: slidingWindow.limit, windowSize: slidingWindow.windowSize }
  });

  res.json({ success: true, message: "Settings updated successfully" });
});

app.post("/api/security/blacklist", (req, res) => {
  const { ip } = req.body;
  if (!ip) return res.status(400).json({ error: "IP address required" });
  securityGuard.blacklistIp(ip);
  io.emit("security-update", {
    apiKeyRequired: securityGuard.apiKeyRequired,
    apiKeys: securityGuard.getApiKeys(),
    blacklistedIps: securityGuard.getBlacklistedIps()
  });
  res.json({ success: true, message: `IP ${ip} blacklisted` });
});

app.delete("/api/security/blacklist/:ip", (req, res) => {
  const { ip } = req.params;
  securityGuard.whitelistIp(ip);
  io.emit("security-update", {
    apiKeyRequired: securityGuard.apiKeyRequired,
    apiKeys: securityGuard.getApiKeys(),
    blacklistedIps: securityGuard.getBlacklistedIps()
  });
  res.json({ success: true, message: `IP ${ip} unblocked` });
});

app.post("/api/security/keys", (req, res) => {
  const { key } = req.body;
  if (!key) return res.status(400).json({ error: "Key string required" });
  securityGuard.addApiKey(key);
  io.emit("security-update", {
    apiKeyRequired: securityGuard.apiKeyRequired,
    apiKeys: securityGuard.getApiKeys(),
    blacklistedIps: securityGuard.getBlacklistedIps()
  });
  res.json({ success: true, message: `API Key registered` });
});

app.delete("/api/security/keys/:key", (req, res) => {
  const { key } = req.params;
  securityGuard.removeApiKey(key);
  io.emit("security-update", {
    apiKeyRequired: securityGuard.apiKeyRequired,
    apiKeys: securityGuard.getApiKeys(),
    blacklistedIps: securityGuard.getBlacklistedIps()
  });
  res.json({ success: true, message: `API Key unregistered` });
});

app.post("/api/security/toggle-auth", (req, res) => {
  const { enabled } = req.body;
  securityGuard.setApiKeyRequired(enabled);
  io.emit("security-update", {
    apiKeyRequired: securityGuard.apiKeyRequired,
    apiKeys: securityGuard.getApiKeys(),
    blacklistedIps: securityGuard.getBlacklistedIps()
  });
  res.json({ success: true, enabled: securityGuard.apiKeyRequired });
});

app.post("/api/control/clear-logs", (req, res) => {
  historyLogs.length = 0;
  io.emit("logs-cleared");
  res.json({ success: true });
});

// Proxy generator endpoint to solve Render loop issues
app.post("/api/control/trigger-request", (req, res) => {
  const { ip, apiKey, delay } = req.body;

  const headers = {};
  if (ip) headers["x-forwarded-for"] = ip;
  if (apiKey) headers["x-api-key"] = apiKey;

  const options = {
    hostname: "127.0.0.1",
    port: GATEWAY_PORT,
    path: `/api/mock-upstream?delay=${delay || 30}`,
    method: "GET",
    headers
  };

  const proxyReq = http.request(options, (proxyRes) => {
    let body = "";
    proxyRes.on("data", (chunk) => (body += chunk));
    proxyRes.on("end", () => {
      let parsedBody = null;
      try {
        parsedBody = body ? JSON.parse(body) : null;
      } catch (e) {
        parsedBody = { error: "Non-JSON response", raw: body };
      }
      res.json({
        success: proxyRes.statusCode < 400,
        statusCode: proxyRes.statusCode,
        body: parsedBody
      });
    });
  });

  proxyReq.on("error", (err) => {
    res.status(502).json({ success: false, error: err.message });
  });

  proxyReq.end();
});

// --- 2. HTTP Reverse Proxy Gateway (Port 8095) ---
const proxyGateway = http.createServer((req, res) => {
  const startTime = Date.now();
  const clientIp = req.headers["x-forwarded-for"] || req.socket.remoteAddress;
  const apiKey = req.headers["x-api-key"] || new URL(req.url, `http://${req.headers.host}`).searchParams.get("apiKey");

  // A. Security Check
  const securityCheck = securityGuard.checkRequest(clientIp, apiKey);
  if (!securityCheck.allowed) {
    const code = securityCheck.status; // 401 or 403
    const reason = securityCheck.reason; // 'IP_BLACKLISTED', 'MISSING_API_KEY', 'INVALID_API_KEY'

    res.writeHead(code, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        status: "blocked",
        error: code === 401 ? "Unauthorized" : "Forbidden",
        message: `Gateway shield blocked request: ${reason}`
      })
    );

    finalizeRequestLog(clientIp, req.method, req.url, code, startTime, false, reason);
    return;
  }

  // B. Handle proxy forward callback
  const doForward = (bucketStateInfo = {}) => {
    const parsedUpstream = new URL(UPSTREAM_URL);
    const proxyHeaders = { ...req.headers };
    proxyHeaders["x-forwarded-for"] = clientIp;
    if (apiKey) proxyHeaders["x-api-key"] = apiKey;
    proxyHeaders["x-proxy-agent"] = "RateLimiter-Shield-Gateway";

    const proxyOptions = {
      hostname: parsedUpstream.hostname,
      port: parsedUpstream.port || 80,
      path: req.url,
      method: req.method,
      headers: proxyHeaders,
      timeout: 3000
    };

    const targetReq = http.request(proxyOptions, (targetRes) => {
      res.writeHead(targetRes.statusCode, targetRes.headers);
      targetRes.pipe(res);

      res.on("finish", () => {
        finalizeRequestLog(
          clientIp,
          req.method,
          req.url,
          targetRes.statusCode,
          startTime,
          true,
          "SUCCESS",
          bucketStateInfo
        );
      });
    });

    targetReq.on("error", (err) => {
      res.writeHead(502, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          status: "error",
          error: "Bad Gateway",
          message: `Failed to proxy upstream: ${err.message}`
        })
      );
      finalizeRequestLog(
        clientIp,
        req.method,
        req.url,
        502,
        startTime,
        false,
        `UPSTREAM_CONN_FAILED: ${err.code}`,
        bucketStateInfo
      );
    });

    targetReq.on("timeout", () => {
      targetReq.destroy();
    });

    req.pipe(targetReq);
  };

  // C. Apply Rate Limiting Algorithms
  if (activeAlgorithm === "token-bucket") {
    const outcome = tokenBucket.consume(clientIp);
    if (outcome.allowed) {
      doForward({ tokensRemaining: outcome.tokensRemaining, capacity: outcome.capacity });
    } else {
      res.writeHead(429, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          status: "rate-limited",
          error: "Too Many Requests",
          message: "Rate limit exceeded (Token Bucket depleted). Please slow down."
        })
      );
      finalizeRequestLog(clientIp, req.method, req.url, 429, startTime, false, "RATE_LIMITED", {
        tokensRemaining: outcome.tokensRemaining,
        capacity: outcome.capacity
      });
    }
  } else if (activeAlgorithm === "sliding-window") {
    const outcome = slidingWindow.consume(clientIp);
    if (outcome.allowed) {
      doForward({ windowCount: outcome.count, limit: outcome.limit });
    } else {
      res.writeHead(429, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          status: "rate-limited",
          error: "Too Many Requests",
          message: `Rate limit exceeded. Maximum of ${outcome.limit} requests per ${outcome.windowSize}s sliding window.`
        })
      );
      finalizeRequestLog(clientIp, req.method, req.url, 429, startTime, false, "RATE_LIMITED", {
        windowCount: outcome.count,
        limit: outcome.limit
      });
    }
  } else if (activeAlgorithm === "leaky-bucket") {
    // Notify UI that a request has been received and is trying to enter the Leaky Bucket
    io.emit("request-queued-attempt", {
      ip: clientIp,
      queueLength: leakyBucket.getQueueLength(clientIp),
      capacity: leakyBucket.capacity
    });

    const outcome = leakyBucket.enqueue(clientIp, () => {
      // Callback is executed on leak tick!
      doForward({ queueLength: leakyBucket.getQueueLength(clientIp), capacity: leakyBucket.capacity });
    });

    if (outcome.allowed) {
      // Emitted so UI can draw request entering queue successfully
      io.emit("request-queued", {
        ip: clientIp,
        queueLength: outcome.queueLength,
        capacity: outcome.capacity
      });
    } else {
      res.writeHead(429, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          status: "rate-limited",
          error: "Too Many Requests",
          message: "Rate limit exceeded. Leaky Bucket queue is completely full."
        })
      );
      finalizeRequestLog(clientIp, req.method, req.url, 429, startTime, false, "RATE_LIMITED", {
        queueLength: outcome.queueLength,
        capacity: outcome.capacity
      });
    }
  }
});

// --- Boot Services ---
dashboardServer.listen(PORT, () => {
  console.log(`\n🖥️  RateLimiter Dashboard Console active at http://localhost:${PORT}`);
});

proxyGateway.listen(GATEWAY_PORT, () => {
  console.log(`⚡ API Gateway Proxy Shield active on port ${GATEWAY_PORT}`);
  console.log(`👉 Inbound traffic endpoint: http://localhost:${GATEWAY_PORT}/\n`);
});

// Graceful Shutdown Cleanup
const cleanTimers = () => {
  // Clear any persistent intervals in leakyBucket
  for (const ip of leakyBucket.queues.keys()) {
    leakyBucket.clear(ip);
  }
};

process.on("SIGTERM", () => {
  cleanTimers();
  process.exit(0);
});
process.on("SIGINT", () => {
  cleanTimers();
  process.exit(0);
});
