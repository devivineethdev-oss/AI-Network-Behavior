from app.services.database_service import init_db, seed_defaults


init_db()
seed_defaults()

print("MongoDB initialization completed successfully.")
