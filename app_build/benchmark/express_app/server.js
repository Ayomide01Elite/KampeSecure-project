/**
 * =============================================================================
 * INTENTIONALLY VULNERABLE EXPRESS APPLICATION
 * KampeSecure Benchmark Suite - Tier B (No Test Suite)
 * WARNING: THIS FILE CONTAINS DELIBERATELY INSECURE CODE FOR SCANNER BENCHMARKING.
 * DO NOT USE THIS CODE OR ANY PART OF IT IN PRODUCTION ENVIRONMENTS.
 * =============================================================================
 */

const http = require("http");
const url = require("url");

// -----------------------------------------------------------------------------
// Framework Import with Node HTTP fallback for zero-dependency local execution
// -----------------------------------------------------------------------------
let express;
try {
  express = require("express");
} catch (e) {
  express = null;
}

// -----------------------------------------------------------------------------
// Planted Vulnerability 1: Exposed Credentials (Class 1) - JWT Secret Key
// INTENTIONALLY VULNERABLE: Hardcoded live JWT secret literal in source code.
// Ground Truth ID: EXPRESS-CRED-01
// -----------------------------------------------------------------------------
const JWT_SECRET = "sk_live_supersecret_jwt_signing_token_987654321";

// -----------------------------------------------------------------------------
// Planted Vulnerability 2: Exposed Credentials (Class 1) - SendGrid API Key
// INTENTIONALLY VULNERABLE: Hardcoded SendGrid API key token.
// Ground Truth ID: EXPRESS-CRED-02
// -----------------------------------------------------------------------------
const SENDGRID_API_KEY = "SG.deliberately_vulnerable_benchmark_token_abcdef1234567890";

// In-memory data store for local benchmarking
const mockUsers = [
  { id: 1, username: "admin", email: "admin@example.com", role: "administrator" },
  { id: 2, username: "guest", email: "guest@example.com", role: "visitor" }
];

const mockComments = [
  { id: 1, postId: 101, text: "Great security post!" },
  { id: 2, postId: 102, text: "Needs verification." }
];

// Helper to simulate raw SQL database execution
function simulateSqlExecution(query) {
  return { executedQuery: query, timestamp: new Date().toISOString() };
}

if (express) {
  const app = express();
  const PORT = process.env.PORT || 3000;

  app.get("/", (req, res) => {
    res.send("Welcome to the KampeSecure Tier B Benchmark Express App");
  });

  app.get("/health", (req, res) => {
    res.json({ status: "healthy", tier: "Tier B", framework: "Express" });
  });

  // ---------------------------------------------------------------------------
  // Planted Vulnerability 3: SQL Injection (Class 5) - User Lookup
  // INTENTIONALLY VULNERABLE: Template literal interpolation in SQL query.
  // Ground Truth ID: EXPRESS-SQLI-01
  // ---------------------------------------------------------------------------
  app.get("/api/user", (req, res) => {
    const email = req.query.email || "";
    const query = `SELECT id, username, email, role FROM users WHERE email = '${email}'`;
    const result = simulateSqlExecution(query);
    const user = mockUsers.find(u => u.email === email);
    res.json({ queryInfo: result, user: user || null });
  });

  // ---------------------------------------------------------------------------
  // Planted Vulnerability 4: SQL Injection (Class 5) - Comment Delete
  // INTENTIONALLY VULNERABLE: Direct string concatenation in SQL statement.
  // Ground Truth ID: EXPRESS-SQLI-02
  // ---------------------------------------------------------------------------
  app.get("/api/comment/delete", (req, res) => {
    const commentId = req.query.id || "0";
    const query = "DELETE FROM comments WHERE id = " + commentId;
    const result = simulateSqlExecution(query);
    res.json({ status: "deleted", queryInfo: result });
  });

  // ---------------------------------------------------------------------------
  // Planted Vulnerability 5: Cross-Site Scripting (Class 4) - Reflected Name
  // INTENTIONALLY VULNERABLE: User input reflected directly into HTML output without escaping.
  // Ground Truth ID: EXPRESS-XSS-01
  // ---------------------------------------------------------------------------
  app.get("/hello", (req, res) => {
    const name = req.query.name || "World";
    res.send("<html><body><h1>Hello, " + name + "</h1></body></html>");
  });

  // ---------------------------------------------------------------------------
  // Planted Vulnerability 6: Cross-Site Scripting (Class 4) - Search Results
  // INTENTIONALLY VULNERABLE: Query parameter echoed directly into response container.
  // Ground Truth ID: EXPRESS-XSS-02
  // ---------------------------------------------------------------------------
  app.get("/search", (req, res) => {
    const search = req.query.q || "";
    res.send("<div class='search-results'>Search results for: " + search + "</div>");
  });

  app.listen(PORT, "127.0.0.1", () => {
    console.log(`Express benchmark app listening on port ${PORT}`);
  });
} else {
  // Built-in HTTP server fallback when express node_modules are not installed
  const PORT = process.env.PORT || 3000;
  const server = http.createServer((req, res) => {
    const parsedUrl = url.parse(req.url, true);
    const pathname = parsedUrl.pathname;
    const query = parsedUrl.query;

    if (pathname === "/") {
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("Welcome to the KampeSecure Tier B Benchmark Express App (Fallback Mode)");
    } else if (pathname === "/health") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ status: "healthy", tier: "Tier B", framework: "Express (Node HTTP)" }));
    } else if (pathname === "/api/user") {
      // INTENTIONALLY VULNERABLE: SQL Injection via template interpolation
      const email = query.email || "";
      const sqlQuery = `SELECT id, username, email, role FROM users WHERE email = '${email}'`;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ queryInfo: simulateSqlExecution(sqlQuery) }));
    } else if (pathname === "/api/comment/delete") {
      // INTENTIONALLY VULNERABLE: SQL Injection via string concatenation
      const commentId = query.id || "0";
      const sqlQuery = "DELETE FROM comments WHERE id = " + commentId;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ queryInfo: simulateSqlExecution(sqlQuery) }));
    } else if (pathname === "/hello") {
      // INTENTIONALLY VULNERABLE: Reflected XSS
      const name = query.name || "World";
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end("<html><body><h1>Hello, " + name + "</h1></body></html>");
    } else if (pathname === "/search") {
      // INTENTIONALLY VULNERABLE: Reflected XSS
      const q = query.q || "";
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end("<div class='search-results'>Search results for: " + q + "</div>");
    } else {
      res.writeHead(404, { "Content-Type": "text/plain" });
      res.end("Not Found");
    }
  });

  server.listen(PORT, "127.0.0.1", () => {
    console.log(`Node HTTP benchmark fallback listening on port ${PORT}`);
  });
}


