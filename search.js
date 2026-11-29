// api/flights/search.js - serverless route (works on Vercel). GET /api/flights/search?from=AMM&to=LHR&date=2026-12-20
const { searchFlights } = require("../../lib-travelport");

module.exports = async (req, res) => {
  const { from, to, date, returnDate, adults } = req.query;
  if (!from || !to || !date) {
    return res.status(400).json({ error: "from, to and date are required" });
  }
  try {
    const data = await searchFlights({
      from: String(from).toUpperCase(),
      to: String(to).toUpperCase(),
      date,
      returnDate,
      adults: Number(adults) || 1,
    });
    res.status(200).json(data);
  } catch (err) {
    console.error(err);
    res.status(502).json({ error: "Flight search failed" });
  }
};
