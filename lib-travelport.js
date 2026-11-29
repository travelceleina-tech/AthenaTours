// lib/travelport.js - Travelport+ auth + flight search (server-side only)
const AUTH_BASE = process.env.TRAVELPORT_BASE_URL;            // base URL from your Travelport onboarding
const AIR_BASE =
  process.env.TRAVELPORT_AIR_BASE || "https://api.pp.travelport.net/11/air"; // sandbox; production: https://api.travelport.net/11/air

let cached = { token: null, expiresAt: 0 };

async function getToken() {
  if (cached.token && Date.now() < cached.expiresAt) return cached.token;

  const res = await fetch(`${AUTH_BASE}/oauth/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "password", // confirm in your onboarding docs
      username: process.env.TRAVELPORT_USERNAME,
      password: process.env.TRAVELPORT_PASSWORD,
      client_id: process.env.TRAVELPORT_CLIENT_ID,
      client_secret: process.env.TRAVELPORT_CLIENT_SECRET,
    }),
  });
  if (!res.ok) throw new Error(`Token request failed: ${res.status} ${await res.text()}`);

  const data = await res.json();
  const ttl = (data.expires_in ?? 600) * 1000;
  cached = { token: data.access_token, expiresAt: Date.now() + ttl - 30_000 };
  return cached.token;
}

async function searchFlights({ from, to, date, returnDate, adults = 1 }) {
  const token = await getToken();

  const legs = [
    { "@type": "SearchCriteriaFlight", departureDate: date, From: { value: from }, To: { value: to } },
  ];
  if (returnDate) {
    legs.push({
      "@type": "SearchCriteriaFlight",
      departureDate: returnDate,
      From: { value: to },
      To: { value: from },
    });
  }

  const body = {
    CatalogProductOfferingsQueryRequest: {
      CatalogProductOfferingsRequest: {
        "@type": "CatalogProductOfferingsRequestAir",
        offersPerPage: 20,
        PassengerCriteria: [{ "@type": "PassengerCriteria", number: adults, passengerTypeCode: "ADT" }],
        SearchCriteriaFlight: legs,
      },
    },
  };

  const res = await fetch(`${AIR_BASE}/catalog/search/catalogproductofferings`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
      XAUTH_TRAVELPORT_ACCESSGROUP: process.env.TRAVELPORT_ACCESS_GROUP,
    },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`Search failed: ${res.status} ${await res.text()}`);
  return res.json(); // raw Travelport response; map it to simple results next
}

module.exports = { getToken, searchFlights };
