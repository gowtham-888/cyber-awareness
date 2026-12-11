"""Create or update Firebase students from an external CSV."""
import csv
import sys
from pathlib import Path

import firebase_admin
from firebase_admin import auth, credentials


if len(sys.argv) != 3:
    raise SystemExit(
        "Usage: python backend/provision_students.py "
        '"D:\\students.csv" "D:\\community porject\\firebase-key.json"'
    )

csv_path = Path(sys.argv[1])
key_path = Path(sys.argv[2])

if not csv_path.is_file():
    raise SystemExit("Student CSV was not found.")
if not key_path.is_file():
    raise SystemExit("Firebase service-account key was not found.")

firebase_app = firebase_admin.initialize_app(credentials.Certificate(str(key_path)))
created = 0
updated = 0
failed = []

with csv_path.open("r", encoding="utf-8-sig", newline="") as stream:
    reader = csv.DictReader(stream)
    required = {"name", "usn", "password"}
    if not reader.fieldnames or not required.issubset(set(reader.fieldnames)):
        raise SystemExit("CSV must contain name, usn and password columns.")

    for row in reader:
        name = (row["name"] or "").strip()
        usn = (row["usn"] or "").strip().upper()
        password = row["password"] or ""

        if not name or not usn or not password:
            failed.append(usn or "(missing USN)")
            continue

        email = f"{usn}@cybersafe-ncet.firebaseapp.com"
        try:
            try:
                user = auth.get_user_by_email(email, app=firebase_app)
                auth.update_user(
                    user.uid,
                    email=email,
                    password=password,
                    display_name=name,
                    app=firebase_app,
                )
                updated += 1
            except auth.UserNotFoundError:
                auth.create_user(
                    email=email,
                    password=password,
                    display_name=name,
                    app=firebase_app,
                )
                created += 1
        except Exception:
            failed.append(usn)

print(f"Created: {created}")
print(f"Updated: {updated}")
print(f"Failed: {len(failed)}")
