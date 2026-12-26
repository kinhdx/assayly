// Shared fixture for the invoice API's tests, which are still to be written.
const { Pool } = require("pg");

const pool = new Pool({ connectionString: process.env.DATABASE_URL });

async function emptyInvoices() {
  await pool.query("TRUNCATE TABLE invoices, invoice_lines");
  return pool;
}

module.exports = { emptyInvoices };
