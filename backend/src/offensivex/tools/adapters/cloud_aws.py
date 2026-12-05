"""Read-only AWS configuration checks (ADR-028, docs/security/cloud-security.md).

Every AWS call goes through `ReadOnlyAws.call`, which refuses anything not in
`ALLOWED_OPERATIONS` before a client is even built. Each check first confirms
that the credentials belong to the authorized account, and stops otherwise.

Credentials come from the standard AWS chain (environment, profile, role).
Nothing here reads, stores, logs or returns them.

A check that cannot be performed is never reported as passing: a refused or
failed call raises, or lands in `not_checked`.

Integration status: MOCKED. Only exercised against `moto`.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any

from offensivex.services.scope import normalize_regions
from offensivex.tools.network_guard import NetworkPolicyError
from offensivex.tools.registry import (
    AdapterMeta,
    ExecutionPlan,
    IntegrationStatus,
    Intrusiveness,
    ParsedResult,
)

ALLOWED_OPERATIONS: dict[str, frozenset[str]] = {
    "sts": frozenset({"get_caller_identity"}),
    "s3": frozenset({"list_buckets", "get_bucket_location", "get_public_access_block"}),
    "s3control": frozenset({"get_public_access_block"}),
    "ec2": frozenset({"describe_security_groups"}),
    "iam": frozenset({"get_account_summary"}),
}
_GLOBAL_REGION = "us-east-1"  # endpoint used for account-wide calls
_ADMIN_PORTS = (22, 3389)
_WORLD = frozenset({"0.0.0.0/0", "::/0"})
_BLOCK_FLAGS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)
_MAX_PAGES = 100


def _error_code(exc: Exception) -> str | None:
    """The AWS error code of a ClientError; None for anything else."""
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        code = response.get("Error", {}).get("Code")
        return str(code) if code else None
    return None


def _reason(exc: Exception) -> str:
    """What may be stored about a failure: never its message, which can carry
    credential-helper output or a URL with a password in it."""
    code = _error_code(exc)
    return f"{type(exc).__name__}: {code}" if code else type(exc).__name__


def _new_session() -> Any:
    try:
        import boto3
        import botocore.session
        from botocore.config import Config
        from botocore.loaders import Loader
    except ImportError as exc:
        raise ImportError(
            "Cloud checks need the optional extra: pip install -e 'backend[cloud]'."
        ) from exc
    core = botocore.session.get_session()
    # A default of the session, not of one client, so that the clients botocore
    # makes to fetch credentials (an assumed role) get it too. Endpoints from the
    # environment or the config file are ignored: a fake STS would pass the
    # account check and receive signed requests.
    core.set_default_client_config(
        Config(
            ignore_configured_endpoint_urls=True,
            connect_timeout=5,
            read_timeout=20,
            retries={"max_attempts": 3},
        )
    )
    # Only the data shipped with the SDKs (boto3 adds its own folder): an endpoint
    # ruleset in AWS_DATA_PATH or ~/.aws/models would redirect signed requests.
    core.register_component(
        "data_loader",
        Loader(extra_search_paths=[Loader.BUILTIN_DATA_PATH], include_default_search_paths=False),
    )
    return boto3.session.Session(botocore_session=core)


class ReadOnlyAws:
    """The one choke point for AWS calls."""

    def __init__(self) -> None:
        # One session, so every call uses the credentials the identity check used.
        self._session: Any = None
        self._clients: dict[tuple[str, str], Any] = {}

    def _client(self, service: str, region: str) -> Any:
        key = (service, region)
        if key not in self._clients:
            if self._session is None:
                self._session = _new_session()
            self._clients[key] = self._session.client(service, region_name=region)
        return self._clients[key]

    def call(self, service: str, operation: str, region: str, **kwargs: Any) -> Any:
        if operation not in ALLOWED_OPERATIONS.get(service, frozenset()):
            raise PermissionError(f"{service}:{operation} is not an allowed read operation.")
        return getattr(self._client(service, region), operation)(**kwargs)

    def pages(
        self, service: str, operation: str, region: str, key: str, token: tuple[str, str]
    ) -> list[Any]:
        """All items of a paginated listing. A listing that cannot be finished
        raises: a partial one must never read as "nothing found"."""
        request_key, response_key = token
        items: list[Any] = []
        kwargs: dict[str, Any] = {}
        for _ in range(_MAX_PAGES):
            response = self.call(service, operation, region, **kwargs)
            items.extend(response.get(key, []))
            if not response.get(response_key):
                return items
            kwargs = {request_key: response[response_key]}
        raise RuntimeError(f"{service}:{operation} did not finish within {_MAX_PAGES} pages.")


def _finding(resource: str, check: str, title: str, severity: str, detail: str) -> dict[str, str]:
    return {
        "resource": resource,
        "check": check,
        "title": title,
        "severity": severity,
        "detail": detail,
    }


def _public_access_block(
    aws: ReadOnlyAws, service: str, region: str, **kwargs: Any
) -> dict[str, bool]:
    """The configured block, or {} if none is configured."""
    try:
        response = aws.call(service, "get_public_access_block", region, **kwargs)
    except Exception as exc:
        if _error_code(exc) == "NoSuchPublicAccessBlockConfiguration":
            return {}
        raise
    block: dict[str, bool] = response["PublicAccessBlockConfiguration"]
    return block


Results = dict[str, list[Any]]


def _check_s3(aws: ReadOnlyAws, account: str, regions: list[str], out: Results) -> None:
    # An account-level block overrides every bucket, so it is read first.
    account_block = _public_access_block(aws, "s3control", _GLOBAL_REGION, AccountId=account)
    buckets = aws.pages(
        "s3",
        "list_buckets",
        _GLOBAL_REGION,
        "Buckets",
        ("ContinuationToken", "ContinuationToken"),
    )
    for bucket in buckets:
        name = bucket["Name"]
        resource = f"arn:aws:s3:::{name}"
        try:
            location = aws.call("s3", "get_bucket_location", _GLOBAL_REGION, Bucket=name)
            region = location.get("LocationConstraint") or "us-east-1"
            region = "eu-west-1" if region == "EU" else region
            if region not in regions:
                out["out_of_scope"].append(resource)
                continue
            block = _public_access_block(aws, "s3", region, Bucket=name)
        except Exception as exc:  # noqa: BLE001 - recorded as not checked, never as a pass
            out["not_checked"].append({"resource": resource, "reason": _reason(exc)})
            continue
        out["checked"].append(resource)
        off = [f for f in _BLOCK_FLAGS if not (account_block.get(f) or block.get(f))]
        if off:
            out["findings"].append(
                _finding(
                    resource,
                    "s3_public_access_block",
                    "S3 public access block is not fully enabled",
                    "medium",
                    f"Off for {resource} at both bucket and account level: {', '.join(off)}.",
                )
            )


def _world_sources(group: dict[str, Any], port: int) -> list[str]:
    sources: set[str] = set()
    for rule in group.get("IpPermissions", []):
        protocol = rule.get("IpProtocol")
        covers = protocol == "-1" or (
            protocol in ("tcp", "6") and rule.get("FromPort", 0) <= port <= rule.get("ToPort", 0)
        )
        if not covers:
            continue
        sources.update(r.get("CidrIp", "") for r in rule.get("IpRanges", []))
        sources.update(r.get("CidrIpv6", "") for r in rule.get("Ipv6Ranges", []))
    return sorted(sources & _WORLD)


def _check_security_groups(
    aws: ReadOnlyAws, account: str, regions: list[str], out: Results
) -> None:
    for region in regions:
        try:
            groups = aws.pages(
                "ec2",
                "describe_security_groups",
                region,
                "SecurityGroups",
                ("NextToken", "NextToken"),
            )
        except Exception as exc:  # noqa: BLE001 - recorded as not checked, never as a pass
            out["not_checked"].append({"resource": f"ec2:{region}", "reason": _reason(exc)})
            continue
        for group in groups:
            resource = f"ec2:{region}:{group['GroupId']}"
            if group.get("OwnerId") not in (None, account):
                out["out_of_scope"].append(resource)
                continue
            out["checked"].append(resource)
            for port in _ADMIN_PORTS:
                sources = _world_sources(group, port)
                if sources:
                    out["findings"].append(
                        _finding(
                            resource,
                            f"sg_admin_port_{port}",
                            f"Security group allows port {port} from anywhere",
                            "high",
                            f"{resource} has an inbound rule for port {port} from "
                            f"{', '.join(sources)}. Whether anything is reachable was not tested.",
                        )
                    )


def _check_root(aws: ReadOnlyAws, account: str, regions: list[str], out: Results) -> None:
    summary = aws.call("iam", "get_account_summary", _GLOBAL_REGION).get("SummaryMap") or {}
    resource = f"iam:{account}:root"
    missing = [k for k in ("AccountMFAEnabled", "AccountAccessKeysPresent") if k not in summary]
    if missing:
        reason = f"the account summary has no {' or '.join(missing)}"
        out["not_checked"].append({"resource": resource, "reason": reason})
    else:
        out["checked"].append(resource)
    if summary.get("AccountMFAEnabled") == 0:
        out["findings"].append(
            _finding(
                resource,
                "root_mfa",
                "AWS root user has no MFA",
                "high",
                "iam:GetAccountSummary reports AccountMFAEnabled = 0.",
            )
        )
    if summary.get("AccountAccessKeysPresent", 0) > 0:
        out["findings"].append(
            _finding(
                resource,
                "root_access_keys",
                "AWS root user has access keys",
                "high",
                "iam:GetAccountSummary reports AccountAccessKeysPresent > 0.",
            )
        )


Check = Callable[[ReadOnlyAws, str, list[str], Results], None]
# capability -> (check, calls per-region APIs)
_CHECKS: dict[str, tuple[Check, bool]] = {
    "cloud_s3_check": (_check_s3, True),
    "cloud_sg_check": (_check_security_groups, True),
    "cloud_iam_check": (_check_root, False),
}
CLOUD_CAPABILITIES = tuple(_CHECKS)


class AwsCheckAdapter:
    def __init__(self, capability: str) -> None:
        self._check, self._regional = _CHECKS[capability]
        self.meta = AdapterMeta(
            name=f"aws_{capability.removeprefix('cloud_')}",
            capability=capability,
            intrusiveness=Intrusiveness.PASSIVE,
            requires_validation_mode=False,
            status=IntegrationStatus.MOCKED,
        )

    def plan(self, request: dict[str, Any]) -> ExecutionPlan:
        account = str(request["account_id"])
        if not re.fullmatch(r"\d{12}", account):
            raise ValueError("account_id must be 12 digits.")
        regions = normalize_regions(str(request["regions"])).split(",")
        # What the Scope Guard checks: the account itself, and every region
        # whose APIs this check calls.
        destinations = [f"aws:{account}:global"]
        if self._regional:
            destinations += [f"aws:{account}:{region}" for region in regions]
        return ExecutionPlan(
            capability=self.meta.capability,
            destinations=destinations,
            request={"account_id": account, "regions": ",".join(regions)},
        )

    def run(self, plan: ExecutionPlan) -> bytes:
        account = plan.request["account_id"]
        aws = ReadOnlyAws()
        # Identity first (ADR-028 rule 3): wrong or unknown account, no more calls.
        try:
            actual = aws.call("sts", "get_caller_identity", _GLOBAL_REGION)["Account"]
        except ImportError:
            raise  # a missing SDK, with how to install it; not a refusal of the account
        except Exception as exc:
            raise NetworkPolicyError(
                f"Could not confirm which AWS account the credentials belong to: {_reason(exc)}."
            ) from None
        if actual != account:
            raise NetworkPolicyError(
                f"The AWS credentials belong to a different account than the authorized "
                f"{account}; nothing was checked."
            )
        out: Results = {"findings": [], "checked": [], "not_checked": [], "out_of_scope": []}
        try:
            self._check(aws, account, plan.request["regions"].split(","), out)
        except Exception as exc:
            raise RuntimeError(f"not checked: {_reason(exc)}") from None
        return json.dumps(out).encode()

    def parse(self, raw_artifact: bytes) -> ParsedResult:
        # The registry fills in `capability`'s tool_execution_id after this.
        return ParsedResult(capability=self.meta.capability, data=json.loads(raw_artifact))
