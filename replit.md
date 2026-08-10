# Tamilanda Bind Manager

## Overview
A web application for managing Free Fire account email bindings for the Tamilanda Gaming community. Provides services like checking email bindings, canceling recovery emails, adding recovery emails, and rebinding/unbinding accounts.

## Tech Stack
- **Backend**: Node.js + Express.js
- **Database**: PostgreSQL (Replit-managed) via Drizzle ORM + postgres.js
- **Frontend**: Pre-built React SPA (served as static files from `public/`)
- **Authentication**: Custom session-based auth with SHA-256 password hashing

## Project Structure
- `server.js` — Main backend entry point (API routes + static file serving)
- `setup-db.js` — Database initialization and admin user seeding
- `public/` — Built frontend assets (React SPA)
- `src/` — Frontend source code

## Running the App
- **Start**: `node server.js` (serves on port 5000)
- **DB Setup**: `node setup-db.js` (run once on fresh setup)

## Admin Account
- Username: `tamilanda`
- Password: `TamilandaX@178`

## Environment Variables
- `DATABASE_URL` — PostgreSQL connection string (set automatically by Replit)
- `PORT` — Server port (defaults to 5000)

## Frontend
- Pure HTML/CSS/JS single-page app in `public/index.html` (no build system needed)
- Only Bind Services — Home and Diamond Topup pages have been removed
- Navigation: Bind Services | Token Tool | History | Recharge | Admin (admin only)

## Services & Pricing
- Check Bind Info: ₹500
- Cancel Mail Bind: ₹1500
- Bind New Email: ₹1000
- Bind Change (Security Code): ₹3000
- Bind Change (OTP / Forgot Code): ₹3000
- Unbind (Security Code): ₹1500
- Unbind (OTP / Forgot Code): ₹3000
- Check Platform Links: ₹500
- Revoke Token: ₹500
