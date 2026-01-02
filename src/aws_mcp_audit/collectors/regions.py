from __future__ import annotations

from typing import List
import boto3


def list_enabled_regions(session: boto3.Session) -> List[str]:
    """Return regions visible to the caller (DescribeRegions)."""
    ec2 = session.client("ec2", region_name=session.region_name or "us-east-1")
    resp = ec2.describe_regions(AllRegions=False)
    regions = [r["RegionName"] for r in resp.get("Regions", [])]
    regions.sort()
    return regions
