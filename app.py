"""Vercel ASGI entrypoint. Never use ephemeral SQLite for production state."""
import os
from server import create_app

dsn = os.environ.get('DATABASE_URL') or os.environ.get('POSTGRES_URL')
if not dsn:
    raise RuntimeError('Configure the Neon/Postgres DATABASE_URL environment variable.')
app = create_app(dsn=dsn, secure=True)
