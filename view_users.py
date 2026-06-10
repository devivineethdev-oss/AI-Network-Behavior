from app.services.database_service import fetch_users, init_db


init_db()

print("Registered Users:")
for user in fetch_users():
    print(f"ID: {user['id']}, Username: {user['username']}, Email: {user['email']}, Role: {user['role']}")
