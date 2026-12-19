# Examination Management System — Project Report

*Keep the final report within five pages. Replace every bracketed field with accurate details before submission.*

## Student and project details

- **Student name:** [Enter name]
- **Roll / registration number:** [Enter ID]
- **Course / term:** [Enter course and term]
- **Project title:** Local Examination Management System
- **Submission date:** [Enter date]

## Problem statement and approach

The application supports the examination workflow across an Admin, faculty examiners, and students. It manages courses and examinations, controls slot-creation and booking periods, retains booking history, and records rubric-based results.

The implementation uses a server-rendered Flask application and a SQLite database created by the application at startup. Role checks protect each workflow. Examiners register and wait for Admin approval. Admins manage courses, examination schedules, rubrics, assignments and access windows. Approved examiners create and maintain slots, see students booked into their slots, and submit rubric scores and remarks. Students search examinations, book or cancel eligible slots, view their history, and read results after publication. A database transaction protects the seat-capacity check and booking write.

**Student-specific explanation of design decisions:** [Add what you personally changed, learned, or would improve.]

## Frameworks, libraries, and local setup

- Python 3.10+
- Flask (server-rendered routes and sessions)
- SQLite through Python's standard `sqlite3` module; schema and initial Admin account are created programmatically
- Werkzeug password hashing, included with Flask
- HTML and custom responsive CSS; no external service is required for the demo

Start the local demo with `python -m pip install -r requirements.txt` followed by `python app.py`. The app is served at `http://127.0.0.1:5000`. The local demo Admin is `admin@exam.local` / `Admin@123`.

## Database design

Insert the ER diagram from [`ER_DIAGRAM.md`](ER_DIAGRAM.md) here or include it as a figure. The main entities are Users, Courses, Exams, Rubrics, Slots, Bookings, Evaluations, and Scores. Examiner and student roles share the Users table; foreign keys connect each course, examination, slot, booking, and score to its parent record.

## Application routes

The project uses HTML form routes rather than a separate JSON API. Main workflows include:

- `/` and `/register/<role>` — sign in and student/examiner registration
- `/dashboard` and `/student/profile` — role dashboard and student profile
- `/admin/courses`, `/admin/exams`, `/admin/examiners`, `/admin/slots`, `/admin/bookings`, `/admin/students`, `/admin/rubrics` — Admin management screens and their form actions
- `/examiner/slots` and `/examiner/evaluate/<booking_id>` — slot management and evaluation
- `/student/exams/<exam_id>`, `/student/slots/<slot_id>/book`, `/student/bookings/<booking_id>/cancel`, `/student/results/<booking_id>` — student examination, booking, and result workflows

## AI / LLM declaration

Use the disclosure in [`AI_DECLARATION.md`](AI_DECLARATION.md), edited so it accurately describes your own use and contribution. Be ready to explain and modify the submitted code during the viva.

## Presentation video

- **Drive link (access set to anyone with the link):** [Add your uploaded video link]

*Do not submit this template with bracketed fields still present.*
