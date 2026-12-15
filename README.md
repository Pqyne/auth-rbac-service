# Auth & RBAC Service

A production-ready authentication and Role-Based Access Control (RBAC) microservice built with FastAPI, SQLAlchemy, and JWT.

## Features
- User registration and login with PBKDF2-SHA256 password hashing
- JWT Access Tokens and Refresh Token rotation/verification
- Role-Based Access Control (`user`, `moderator`, `admin`)
- Automatic first-user promotion to `admin`
- Interactive OpenAPI / Swagger documentation at `/docs`

## Tech Stack
- Python 3.12+
- FastAPI & Uvicorn
- SQLAlchemy (SQLite)
- PyJWT

## Quick Start
Run `run.bat` on Windows, or execute:
```bash
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8001 --reload
```

## API Endpoints
- `GET /health` - Service health check
- `POST /auth/register` - Register a new user
- `POST /auth/login` - Authenticate and receive access + refresh tokens
- `POST /auth/refresh` - Issue a new access token using a refresh token
- `GET /users/me` - Get current authenticated user profile
- `GET /admin/users` - List all users (`admin` or `moderator`)
- `PATCH /admin/users/{user_id}/role` - Update user role (`admin` only)
