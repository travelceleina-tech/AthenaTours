# Celena Tours with live Amadeus flights and customer accounts

## Run it on your computer
1. Install Node.js 22.5 or newer (the LTS version from https://nodejs.org is fine).
2. In this folder: copy `.env.example` to `.env` and put your Amadeus key in it.
   Never put the key in `public/index.html` or share the `.env` file.
3. `npm install`, then `npm start`, then open http://localhost:3000.

## Customer accounts (new)
Customers can sign up with full name, date of birth, email, phone and a password.
Each gets a unique customer number such as CT-12345678, a profile page, and a booking
history with dates and flight details. Name and date of birth are read-only (they must
match the passport); the customer can change email (password needed) and phone, and can
delete their own account.

- Data lives in `data/celena.db` (SQLite) next to `server.js`. Passwords are stored as
  salted scrypt hashes. Sessions use a signed, HttpOnly cookie.
- `data/session.secret` is created on first run. Keep the `data` folder private and back it up.
  Do not put it in a public repository (`.gitignore` already skips it).
- If the page is opened without this server, it falls back to a browser-only demo mode.

## Manager area (add, change and remove customers)
Open `/admin` (for example http://localhost:3000/admin). It is off until you set two values in `.env`
(or in your host's settings). Remove the `#` in front of the lines and fill them in:

    ADMIN_EMAIL=your-own-email
    ADMIN_PASSWORD=a-long-password-of-12-or-more-characters

- Log in with that email and password. Changing either value in `.env` replaces the old manager login.
- **Customers:** search by name, email or customer number; add a customer; change name, date of birth,
  email or phone; set a new password (the customer is logged out everywhere); delete a customer
  together with their bookings.
- **Bookings:** every booking with its total and your 3% service fee.
- **Activity:** a log of every manager login and change (it records what changed, never passwords).
- The manager login is separate from customer logins, lasts 8 hours, and allows 5 wrong tries
  per 15 minutes. Always use HTTPS online. Do not share the manager password.
- Customers can still delete their own account from their profile. Deleted data cannot be restored,
  so back up the `data` folder regularly.

## Putting it online
Use a host that runs Node.js 22.5+ **and keeps a persistent disk** for the `data` folder.
Many hosts erase the disk on every deploy, which would delete all customer accounts, so
choose a plan with a persistent disk and set DATA_DIR to it.
1. Upload this folder (without `.env` and `data`). Build: `npm install`. Start: `npm run start:host`.
2. Environment variables: AMADEUS_API_KEY, DATA_DIR (the persistent disk path),
   TRUST_PROXY=1 (when the host sits in front of the server), SESSION_SECRET (a long random text),
   ADMIN_EMAIL and ADMIN_PASSWORD (for the manager area).
3. Point your domain at the service and use HTTPS only.

## Still demo / to do before real customers
- Payments are demo only: no money is taken and no ticket is issued. Booking prices come
  from the browser, so a real checkout must re-price on the server and charge through a payment gateway.
- Hotels and cars are sample data.
- The profile holds personal data (date of birth, phone). Publish a privacy policy and check
  the personal data rules that apply to you in Kosovo and to EU customers.
- There is no password reset or email verification yet; both need an email service.
