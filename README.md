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
- PyJWT & Pytest

## Configuration
Copy `.env.example` to `.env` and set your secret:
```bash
cp .env.example .env
```

## Quick Start

### Docker
```bash
docker compose up --build
```

### Local (Windows / Linux)
Run `run.bat` on Windows, or execute:
```bash
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8001 --reload
```

## Running Tests
```bash
pytest -v
```

## API Examples (cURL)

Register:
```bash
curl -X POST http://127.0.0.1:8001/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@example.com","full_name":"Admin User","password":"password123"}'
```

Login:
```bash
curl -X POST http://127.0.0.1:8001/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@example.com","password":"password123"}'
```

Get Profile:
```bash
curl http://127.0.0.1:8001/users/me \
  -H "Authorization: Bearer <ACCESS_TOKEN>"
```
