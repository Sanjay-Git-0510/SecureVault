from __future__ import annotations

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.schemas.common import ERROR_RESPONSES
from app.schemas.performance import BenchmarkListResponse, BenchmarkRequest, BenchmarkRun, PerformanceResponse
from app.schemas.stats import StatsResponse
from app.services import benchmark_service, stats_service

router = APIRouter()


@router.get("/stats", response_model=StatsResponse, tags=["Dashboard"], summary="Dashboard statistics")
def get_stats(db: Session = Depends(get_db)) -> StatsResponse:
    return stats_service.compute_stats(db)


@router.get(
    "/performance", response_model=PerformanceResponse, tags=["Performance"],
    summary="Timing data from real user operations",
)
def get_performance(db: Session = Depends(get_db)) -> PerformanceResponse:
    return stats_service.performance_overview(db)


@router.get(
    "/performance/benchmarks", response_model=BenchmarkListResponse, tags=["Performance"],
    summary="Stored benchmark runs (most recent first)",
)
def list_benchmarks(limit: int = Query(default=5, ge=1, le=50), db: Session = Depends(get_db)) -> BenchmarkListResponse:
    return BenchmarkListResponse(runs=benchmark_service.list_benchmark_runs(db, limit))


@router.post(
    "/performance/benchmarks",
    response_model=BenchmarkRun,
    status_code=status.HTTP_201_CREATED,
    responses=ERROR_RESPONSES,
    tags=["Performance"],
    summary="Run a new benchmark experiment (default 1, 5, 10, 20 MB × 3 iterations)",
)
def run_benchmark(body: BenchmarkRequest | None = None, db: Session = Depends(get_db)) -> BenchmarkRun:
    body = body or BenchmarkRequest()
    return benchmark_service.run_benchmark(db, body.sizes_mb, body.iterations)
