// Shared fixture for the search API's tests: a database of its own, and only a local one.
const { Pool } = require("pg");

const url = new URL(process.env.TEST_DATABASE_URL);
if (!["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)) {
  throw new Error("TEST_DATABASE_URL must name a local server");
}
const pool = new Pool({ connectionString: url.href });

async function emptySearchTerms() {
  await pool.query("TRUNCATE TABLE search_terms");
  return pool;
}

module.exports = { emptySearchTerms };
