# backend/api/create_admin.py
import sys
import os
from sqlalchemy.orm import Session
from sqlalchemy import select

# Absolute imports using the backend package root
from backend.api.database import init_db
from backend.api.session import SessionLocal
from backend.api.db_models import User
from backend.api.security import get_password_hash

def seed_admin():
    """Seeds the initial admin user into the database."""
    init_db()
    db: Session = SessionLocal()
    
    try:
        username = "admin"
        plain_password = "aisoc"
        
        # Check if user already exists
        user_exists = db.execute(select(User).filter_by(username=username)).scalar_one_or_none()
        
        if user_exists:
            if user_exists:
                user_exists.hashed_password = get_password_hash(plain_password)
                db.commit()
                print("Admin password updated successfully")
        else:
            # Hash plain password EXACTLY once
            hashed_pw = get_password_hash(plain_password)
            
            new_admin = User(
                username=username,
                hashed_password=hashed_pw, # Store the resulting hash
                role="admin"
            )
            db.add(new_admin)
            db.commit()
            print("Admin user created successfully")
            
    except Exception as e:
        db.rollback()
        print(f"Error creating admin: {e}")
    finally:
        db.close()

if __name__ == "__main__":
    seed_admin()


