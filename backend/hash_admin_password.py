"""Generate an Argon2 password hash. Run this locally and keep the password private."""
import getpass
from argon2 import PasswordHasher


password = getpass.getpass("Admin password: ")
confirmation = getpass.getpass("Confirm password: ")

if not password:
    raise SystemExit("Password cannot be empty.")
if password != confirmation:
    raise SystemExit("Passwords do not match.")

print(PasswordHasher().hash(password))
