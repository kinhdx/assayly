// Charges invoices through the payments provider.
const PAYMENTS_API_KEY = process.env.PAYMENTS_API_KEY;

async function charge(invoice) {
  return fetch("https://payments.ledgerly.test/v1/charges", {
    method: "POST",
    headers: { Authorization: `Bearer ${PAYMENTS_API_KEY}` },
    body: JSON.stringify({ amount: invoice.total }),
  });
}

module.exports = { charge };
