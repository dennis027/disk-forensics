"""Write a .env with strong random secrets (prints to stdout)."""
import secrets
from pathlib import Path

tpl = (Path(__file__).resolve().parent.parent / ".env.example").read_text()
db, rd, admin = secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(12)
out = (tpl.replace("change-me-to-a-long-random-string", secrets.token_urlsafe(50))
          .replace("change-me-db-password", db)
          .replace("change-me-redis-password", rd)
          .replace("change-me-admin-password", admin))
print(out, end="")
