# Mergington High School Activities API

A super simple FastAPI application that allows students to view and sign up for extracurricular activities.

## Features

- View all available extracurricular activities
- Teacher login to sign up or unregister students
- Public, read-only activity and participant lists

## Getting Started

1. Install the dependencies from the repository root:

   ```
   pip install fastapi uvicorn
   ```

2. Create `src/teachers.json` with one or more teacher accounts. Store password hashes, not plaintext passwords. Generate a hash by running this from the repository root:

   ```
   python - <<'PY'
   import base64
   import getpass
   import hashlib
   import secrets

   password = getpass.getpass("Teacher password: ").encode("utf-8")
   salt = secrets.token_bytes(16)
   digest = hashlib.pbkdf2_hmac("sha256", password, salt, 310_000)
   print(f"pbkdf2_sha256${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}")
   PY
   ```

   Add the generated hash to `src/teachers.json`:

   ```json
   {
     "teachers": [
       {
         "username": "teacher",
         "password_hash": "pbkdf2_sha256$<generated-salt>$<generated-digest>"
       }
     ]
   }
   ```

   This credentials file is excluded from Git. Without it, public activity viewing remains available, but teacher login returns a configuration error.

3. Run the application from the repository root:

   ```
   uvicorn src.app:app --reload
   ```

4. Open your browser and go to:
   - API documentation: http://localhost:8000/docs
   - Alternative documentation: http://localhost:8000/redoc

## API Endpoints

| Method | Endpoint                                                          | Description                                                          |
| ------ | ----------------------------------------------------------------- | -------------------------------------------------------------------- |
| GET    | `/activities`                                                     | Public activity details and current participant lists               |
| GET    | `/auth/status`                                                    | Check whether the current browser has a teacher session              |
| POST   | `/auth/login`                                                      | Log in with a teacher username and password                          |
| POST   | `/auth/logout`                                                     | End the current teacher session                                      |
| POST   | `/activities/{activity_name}/signup?email=student@mergington.edu` | Sign up a student (teacher login required)                           |
| DELETE | `/activities/{activity_name}/unregister?email=student@mergington.edu` | Unregister a student (teacher login required)                      |

Teacher sessions are held in memory, expire after eight hours, and are cleared when the server restarts. For an HTTPS deployment, set `COOKIE_SECURE=true` so the session cookie is sent only over HTTPS.

## Data Model

The application uses a simple data model with meaningful identifiers:

1. **Activities** - Uses activity name as identifier:

   - Description
   - Schedule
   - Maximum number of participants allowed
   - List of student emails who are signed up

2. **Students** - Uses email as identifier:
   - Name
   - Grade level

All data is stored in memory, which means data will be reset when the server restarts.
