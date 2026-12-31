import logging
from contextlib import asynccontextmanager
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.database import pool
from app.logging_config import setup_logging
from app.routers import (
    assets,
    audit_logs,
    auth,
    cves,
    findings,
    patch_plans,
    quality_checks,
    rag,
)

logger = logging.getLogger(__name__)

@asynccontextmanager
async def lifespan(app: FastAPI):
    pool.open(wait=True)
    yield
    pool.close()


app = FastAPI(
    title="PatchPriority API",
    lifespan=lifespan,
)

setup_logging()

@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "detail": exc.detail,
            "request_id": getattr(request.state, "request_id", None),
        },
        headers=exc.headers,
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    request: Request,
    exc: RequestValidationError,
):
    return JSONResponse(
        status_code=422,
        content={
            "detail": "Validation error",
            "errors": exc.errors(),
            "request_id": getattr(request.state, "request_id", None),
        },
    )


@app.exception_handler(Exception)
async def general_exception_handler(request: Request, exc: Exception):
    logger.exception(
    "Unhandled exception",
    extra={"request_id": getattr(request.state, "request_id", None)},
)

    return JSONResponse(
        status_code=500,
        content={
            "detail": "Internal server error",
            "request_id": getattr(request.state, "request_id", None),
        },
    )

class RequestIDMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        request_id = request.headers.get("X-Request-ID") or str(uuid4())

        request.state.request_id = request_id

        logger = logging.LoggerAdapter(
            logging.getLogger(__name__),
            {"request_id": request_id},
        )

        logger.info("Request started")

        response = await call_next(request)

        response.headers["X-Request-ID"] = request_id

        logger.info("Request completed")

        return response


app.add_middleware(RequestIDMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["X-Request-ID"],
)


app.include_router(cves.router, prefix="/api")
app.include_router(assets.router, prefix="/api")
app.include_router(findings.router, prefix="/api")
app.include_router(patch_plans.router, prefix="/api")
app.include_router(audit_logs.router, prefix="/api")
app.include_router(auth.router, prefix="/api")
app.include_router(rag.router, prefix="/api")
app.include_router(quality_checks.router, prefix="/api")

@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/health/db")
def database_health():
    with pool.connection() as conn:
        conn.execute("SELECT 1")

    return {"database": "connected"}