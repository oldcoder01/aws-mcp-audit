from __future__ import annotations

from typing import Any, Dict, Optional
import datetime
import boto3
from botocore.exceptions import ClientError


def _dates(days: int) -> Dict[str, str]:
    end = datetime.date.today()
    start = end - datetime.timedelta(days=days)
    return {"Start": start.isoformat(), "End": end.isoformat()}


def cost_explorer_summary(session: boto3.Session, days: int = 30, granularity: str = "DAILY") -> Dict[str, Any]:
    ce = session.client("ce", region_name="us-east-1")  # Cost Explorer is us-east-1 for API
    rng = _dates(days)
    try:
        resp = ce.get_cost_and_usage(
            TimePeriod=rng,
            Granularity=granularity,
            Metrics=["UnblendedCost"],
        )
        return {"time_period": rng, "granularity": granularity, "results": resp.get("ResultsByTime", [])}
    except ClientError as e:
        return {"time_period": rng, "granularity": granularity, "error": str(e), "results": []}


def cost_explorer_by_dimension(session: boto3.Session, days: int, dimension: str, top_n: int = 10) -> Dict[str, Any]:
    ce = session.client("ce", region_name="us-east-1")
    rng = _dates(days)
    try:
        resp = ce.get_cost_and_usage(
            TimePeriod=rng,
            Granularity="MONTHLY" if days >= 28 else "DAILY",
            Metrics=["UnblendedCost"],
            GroupBy=[{"Type": "DIMENSION", "Key": dimension}],
        )
        groups = []
        for t in resp.get("ResultsByTime", []):
            for g in t.get("Groups", []):
                groups.append(
                    {
                        "keys": g.get("Keys", []),
                        "amount": (g.get("Metrics", {}).get("UnblendedCost", {}) or {}).get("Amount"),
                        "unit": (g.get("Metrics", {}).get("UnblendedCost", {}) or {}).get("Unit"),
                    }
                )
        # naive top_n by amount
        def amt(x):
            try:
                return float(x.get("amount") or 0.0)
            except Exception:
                return 0.0
        groups.sort(key=amt, reverse=True)
        return {"time_period": rng, "dimension": dimension, "top": groups[:top_n]}
    except ClientError as e:
        return {"time_period": rng, "dimension": dimension, "error": str(e), "top": []}
