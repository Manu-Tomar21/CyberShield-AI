import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATABASE = BASE_DIR / "cybershield.db"

username = input("Enter your registered username: ").strip()

conn = sqlite3.connect(DATABASE)
cursor = conn.cursor()

cursor.execute(
    """
    SELECT id, username, role
    FROM users
    WHERE username = ? COLLATE NOCASE
    """,
    (username,)
)

user = cursor.fetchone()

if user:
    if user[2] == "admin":
        print(f"{user[1]} is already an Admin.")
    else:
        confirm = input(
            f"Promote {user[1]} to Admin? (yes/no): "
        ).strip().lower()

        if confirm == "yes":
            cursor.execute(
                "UPDATE users SET role = 'admin' WHERE id = ?",
                (user[0],)
            )
            conn.commit()
            print("Admin role assigned successfully!")
        else:
            print("Operation cancelled.")
else:
    print("User not found. Register this account first.")

conn.close()