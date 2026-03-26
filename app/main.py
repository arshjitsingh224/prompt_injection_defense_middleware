from contextlib import asynccontextmanager
from fastapi import FastAPI
from app.api.routes import router
from app.db.mongo import connect_db, close_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    await connect_db()
    yield
    await close_db()


app = FastAPI(
    title="Prompt Injection Defense Middleware",
    description="Scans agentic tool results for indirect prompt injection attacks.",
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(router)
