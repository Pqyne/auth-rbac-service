from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_health():
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"


def test_register_login_and_me():
    email = "user_test_1@example.com"
    res = client.post("/auth/register", json={
        "email": email,
        "full_name": "Test User",
        "password": "strongpassword",
    })
    assert res.status_code in (201, 400)

    login_res = client.post("/auth/login", json={
        "email": email,
        "password": "strongpassword",
    })
    assert login_res.status_code == 200
    tokens = login_res.json()
    assert "access_token" in tokens
    assert "refresh_token" in tokens

    me_res = client.get("/users/me", headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert me_res.status_code == 200
    assert me_res.json()["email"] == email
