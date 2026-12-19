# Local Examination Management System

A local-first Flask application for managing courses, examinations, rubrics, examiner slots, student bookings, evaluations, and published results.

## Run locally

1. Use Python 3.10 or newer.
2. In this folder, create and activate a virtual environment if desired.
3. Install dependencies with `python -m pip install -r requirements.txt`.
4. Start the app with `python app.py` and open <http://127.0.0.1:5000>.

The application creates `instance/examinations.sqlite3` and all tables automatically on first start. No database editor or manual setup is needed. A pre-existing demo Admin is created if no Admin exists:

- Email: `admin@exam.local`
- Password: `Admin@123`

Change the demo password after signing in. To reset the local demo database, stop the app and remove `instance/examinations.sqlite3`; the app will recreate it on next start.

Examiner and Student registrations are available from the login page. Examiners need Admin approval before they can access their dashboard. Use separate browser profiles or sign out to demonstrate multiple roles.

## Project structure

- `app.py` — routes, role checks, database schema/initialization, validation, and local server.
- `templates/` — server-rendered pages.
- `static/style.css` — responsive styling.
- `instance/` — generated local SQLite database (not source-controlled).

All date windows are enforced by the server. Bookings use SQLite transactions to prevent overbooking and duplicate examination bookings. Results remain private until an Admin publishes them.
