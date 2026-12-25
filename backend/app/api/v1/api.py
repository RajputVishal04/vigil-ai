from fastapi import APIRouter

from app.api.v1.endpoints import qr, scam

api_router = APIRouter()
api_router.include_router(qr.router, prefix="/qr", tags=["qr"])
api_router.include_router(scam.router, prefix="/scam", tags=["scam"])
