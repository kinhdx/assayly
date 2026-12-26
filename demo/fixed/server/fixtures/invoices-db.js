// Shared fixture for the invoice API's tests: a database of its own, and only a local one.
const { Pool } = require("pg");

const url = new URL(process.env.TEST_DATABASE_URL);
if (!["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)) {
  throw new Error("TEST_DATABASE_URL must name a local server");
}
const pool = new Pool({ connectionString: url.href });

async function emptyInvoices() {
  await pool.query("TRUNCATE TABLE invoices, invoice_lines");
  return pool;
}

module.exports = { emptyInvoices };
