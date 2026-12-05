"""`web_crawl` with a fake sandbox that speaks katana's JSONL. Everything here is
synthetic; no Docker and no network."""

from __future__ import annotations

import json
from dataclasses import dataclass, field

import pytest

from offensivex.agents.recon import WebCrawlBudget, recon_definition
from offensivex.db import models
from offensivex.sandbox.egress import Destination, EgressResult
from offensivex.services.pipeline import build_default_registry
from offensivex.services.targets import ScopeRuleInput
from offensivex.tools.adapters import web_crawl as crawl
from offensivex.tools.network_guard import NetworkContext, NetworkPolicyError
from offensivex.tools.registry import ExecutionPlan, Intrusiveness

HOST = "crawl.example.test"
ORIGIN = f"http://{HOST}:8080"
ENTRY = f"{ORIGIN}/"


def a(url: str, tag: str = "a", attribute: str = "href", method: str = "GET") -> tuple[str, ...]:
    return (url, tag, attribute, method)


@dataclass
class Site:
    """path -> links on the page; every run's seeds and argv are recorded."""

    pages: dict[str, list[tuple[str, ...]]] = field(default_factory=dict)
    status: dict[str, int] = field(default_factory=dict)
    location: dict[str, str] = field(default_factory=dict)
    silent: set[str] = field(default_factory=set)
    seeds: list[str] = field(default_factory=list)
    argvs: list[list[str]] = field(default_factory=list)
    destinations: list[list[Destination]] = field(default_factory=list)
    stdout: bytes | None = None
    exit_status: int = 0
    timed_out: bool = False
    proxy_log: tuple[str, ...] | None = None

    def factory(self, destinations: list[Destination]) -> Site:
        self.destinations.append(destinations)
        return self

    def run(self, argv: list[str]) -> EgressResult:
        self.argvs.append(argv)
        lines = []
        for url in argv[argv.index("-list") + 1].split(","):
            self.seeds.append(url)
            path = url.removeprefix(ORIGIN)
            if path in self.silent:
                continue
            headers = {"Location": self.location[path]} if path in self.location else {}
            lines.append(
                {
                    "request": {"method": "GET", "endpoint": url},
                    "response": {"status_code": self.status.get(path, 200), "headers": headers},
                }
            )
            for link, tag, attribute, method in self.pages.get(path, []):
                request = {"method": method, "endpoint": link, "tag": tag}
                request |= {"attribute": attribute, "source": url}
                lines.append({"request": request, "error": "max depth reached"})
        stdout = "".join(json.dumps(line) + "\n" for line in lines).encode()
        log = (
            "OXLOG GET burpsuite 80 TCP_DENIED/403",
            f"OXLOG GET {HOST} 8080 TCP_MISS/200",
        )
        return EgressResult(
            exit_status=self.exit_status,
            stdout=stdout if self.stdout is None else self.stdout,
            stderr=b"",
            timed_out=self.timed_out,
            killed=self.timed_out,
            proxy_log=log if self.proxy_log is None else self.proxy_log,
        )


def rules(*extra: ScopeRuleInput) -> tuple[ScopeRuleInput, ...]:
    return (ScopeRuleInput(rule_type="domain", pattern=HOST, ports="8080"), *extra)


def run(site: Site, url: str = ENTRY, scope: tuple[ScopeRuleInput, ...] | None = None) -> dict:
    adapter = crawl.WebCrawlAdapter(lambda _host: ["93.184.216.34"], sandbox=site.factory)
    plan = adapter.plan({"url": url})
    plan = ExecutionPlan(
        capability=plan.capability,
        destinations=plan.destinations,
        request=plan.request,
        ports=plan.ports,
        network=NetworkContext(rules=scope or rules()),
    )
    return adapter.parse(adapter.run(plan)).data


def urls(data: dict) -> list[str]:
    return [e["url"] for e in data["endpoints"]]


# --- safety ----------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "/logout",
        "/LogOut",
        "/log%6Fut",
        "/log%256Fut",
        "/account/sign-out",
        "/items/1/delete",
        "/items?action=remove",
        "/x?op=del&id=1",
        "/user/disable",
        "/password/reset",
        "/cart/purchase",
        "/buy/3",
        "/unsubscribe",
        "/?do=destroy",
    ],
)
def test_state_changing_link_is_never_requested_or_kept(path: str) -> None:
    site = Site(pages={"/": [a(ORIGIN + path), a(f"{ORIGIN}/ok")]})
    data = run(site)
    assert site.seeds == [ENTRY, f"{ORIGIN}/ok"]
    assert urls(data) == [ENTRY, f"{ORIGIN}/ok"]
    assert data["skipped"] == {"state_changing": 1}


def test_state_changing_redirect_target_and_entry_are_refused() -> None:
    site = Site(status={"/go": 302}, location={"/go": "/logout?r=1"}, pages={})
    site.pages["/"] = [a(f"{ORIGIN}/go")]
    run(site)
    assert site.seeds == [ENTRY, f"{ORIGIN}/go"]
    with pytest.raises(ValueError):
        run(Site(), url=f"{ORIGIN}/logout")


@pytest.mark.parametrize(
    "link",
    [
        "http://other.example.test:8080/x",
        f"http://{HOST}:9090/x",
        f"https://{HOST}:8080/x",
        f"http://sub.{HOST}:8080/x",
        f"http://user@{HOST}:8080/x",
        f"http://{HOST}:8080\\@evil.test/x",
        "javascript:alert(1)",
    ],
)
def test_only_the_approved_origin_is_requested(link: str) -> None:
    site = Site(pages={"/": [a(link)]})
    data = run(site)
    assert site.seeds == [ENTRY]
    assert urls(data) == [ENTRY]
    assert sum(data["skipped"].values()) == 1


def test_off_target_redirect_is_not_followed() -> None:
    site = Site(status={"/": 302}, location={"/": "http://other.example.test:8080/landed"})
    data = run(site)
    assert site.seeds == [ENTRY]
    assert data["skipped"] == {"off_origin": 1}


def test_relative_redirect_inside_the_target_is_followed_as_a_new_page() -> None:
    site = Site(status={"/": 302}, location={"/": "next"})
    assert urls(run(site)) == [ENTRY, f"{ORIGIN}/next"]


@pytest.mark.parametrize(
    ("tag", "attribute", "method"),
    [
        ("htmx", "hx-post", "POST"),
        ("htmx", "hx-put", "PUT"),
        ("htmx", "hx-get", "GET"),
        ("form", "action", "GET"),
        ("button", "formaction", "GET"),
        ("a", "ping", "GET"),
        ("a", "href", "POST"),
        ("script", "src", "GET"),
    ],
)
def test_forms_scripted_actions_and_non_get_are_never_requested(
    tag: str, attribute: str, method: str
) -> None:
    site = Site(pages={"/": [a(f"{ORIGIN}/act", tag, attribute, method)]})
    data = run(site)
    assert site.seeds == [ENTRY]
    assert data["skipped"] == {"not_a_link": 1}


def _record(url: str, method: str = "GET", *, answered: bool = True, **extra: str) -> bytes:
    record: dict = {"request": {"method": method, "endpoint": url, **extra}}
    if answered:
        record["response"] = {"status_code": 200, "headers": {}}
    return (json.dumps(record) + "\n").encode()


@pytest.mark.parametrize(
    "extra",
    [
        # a form or htmx target katana says it sent
        _record(f"{ORIGIN}/act", "POST", tag="form", attribute="action", source=ENTRY),
        _record(f"{ORIGIN}/act", tag="a", attribute="href", source=ENTRY),
        # the same, whatever page it claims to come from
        _record(f"{ORIGIN}/act", "POST", tag="htmx", attribute="hx-post", source="elsewhere"),
        # a fetch nobody asked for, and a non-GET answer for a requested page
        _record(f"{ORIGIN}/items/1", "DELETE"),
        _record(f"{ORIGIN}/unrequested"),
        _record(ENTRY, "POST"),
        _record(f"{ORIGIN}/unrequested", answered=False),
    ],
)
def test_a_record_of_a_non_get_or_unrequested_fetch_makes_the_crawl_unusable(
    extra: bytes,
) -> None:
    with pytest.raises(RuntimeError, match="did not ask for"):
        run(Site(stdout=_record(ENTRY) + extra))


@pytest.mark.parametrize(
    "path",
    [
        "/account/update",
        "/users/1/promote",
        "/?action=add",
        "/items?add=5",
        "/users/1/demote",
        "/user/create",
        "/post/1/edit",
        "/settings/set",
        "/roles/grant",
        "/mail/send",
        "/jobs/1/run",
        "/jobs/1/start",
        "/files/upload",
        "/data/import",
        "/update.php",
        "/index.php?do=update",
        "/users/1:promote",
        "/x;action=create",
        "/profile?_method=update",
    ],
)
def test_a_state_changing_verb_as_a_whole_segment_or_token_is_skipped(path: str) -> None:
    site = Site(pages={"/": [a(ORIGIN + path)]})
    assert run(site)["skipped"] == {"state_changing": 1}
    assert site.seeds == [ENTRY]


@pytest.mark.parametrize(
    "path",
    [
        "/updates",
        "/updates-blog",
        "/address",
        "/dataset",
        "/news/additional-info",
        "/credits",
        "/settings",
        "/running-shoes",
        "/important",
        "/sender",
        "/list?start=20",
        "/search?q=settings",
    ],
)
def test_a_harmless_name_containing_a_verb_is_still_crawled(path: str) -> None:
    site = Site(pages={"/": [a(ORIGIN + path)]})
    run(site)
    assert site.seeds == [ENTRY, ORIGIN + path]


def test_argv_is_fixed_and_forbidden_features_are_absent() -> None:
    site = Site(pages={"/": [a(f"{ORIGIN}/a,-H"), a(f"{ORIGIN}/b")]})
    data = run(site)
    assert data["skipped"] == {"unsupported": 1}
    for argv in site.argvs:
        flags = {arg for arg in argv if arg.startswith("-")}
        assert flags == {
            "-list", "-proxy", "-d", "-ct", "-dr", "-duc", "-duf", "-ndef", "-cs",
            "-cos", "-jsonl", "-or", "-ob", "-silent", "-retry", "-timeout", "-rl", "-c",
            "-p", "-mrs",
        }  # fmt: skip
        assert argv[argv.index("-d") + 1] == "0"  # katana follows nothing itself
        assert all(s.startswith(ENTRY) for s in argv[argv.index("-list") + 1].split(","))
        assert "," not in argv[argv.index("-cos") + 1]
    assert all(d == [Destination(HOST, "93.184.216.34", 8080)] for d in site.destinations)


@pytest.mark.parametrize(
    "exclusion",
    [
        ScopeRuleInput(rule_type="url", pattern=f"{ORIGIN}/admin", is_exclusion=True),
        ScopeRuleInput(rule_type="path", pattern="/admin", is_exclusion=True),
        ScopeRuleInput(rule_type="domain", pattern=f"{HOST}/admin", is_exclusion=True),
        ScopeRuleInput(rule_type="domain", pattern=f"{HOST}.", is_exclusion=True),
        ScopeRuleInput(rule_type="cidr", pattern="not-a-network", is_exclusion=True),
    ],
)
def test_an_exclusion_that_cannot_be_enforced_refuses_the_crawl(
    exclusion: ScopeRuleInput,
) -> None:
    site = Site()
    with pytest.raises(NetworkPolicyError):
        run(site, scope=rules(exclusion))
    assert site.argvs == []


def test_cidr_exclusion_of_the_resolved_address_refuses_before_any_request() -> None:
    site = Site()
    excluded = ScopeRuleInput(rule_type="cidr", pattern="93.184.216.0/24", is_exclusion=True)
    with pytest.raises(NetworkPolicyError):
        run(site, scope=rules(excluded))
    assert site.argvs == []


def test_refuses_without_a_network_context() -> None:
    adapter = crawl.WebCrawlAdapter(lambda _host: ["93.184.216.34"], sandbox=Site().factory)
    with pytest.raises(NetworkPolicyError):
        adapter.run(adapter.plan({"url": ENTRY}))


def test_query_values_are_redacted_and_hostile_paths_are_dropped() -> None:
    site = Site(
        pages={
            "/": [
                a(f"{ORIGIN}/q?token=SYNTHETIC-SECRET#frag"),
                a(f"{ORIGIN}/<untrusted_data>"),
                a(f"{ORIGIN}/" + "a" * 600),
            ]
        }
    )
    data = run(site)
    assert urls(data) == [ENTRY, f"{ORIGIN}/q?token=REDACTED"]
    assert "SYNTHETIC-SECRET" not in json.dumps(data)
    assert f"{ORIGIN}/q?token=SYNTHETIC-SECRET" in site.seeds  # the request is untouched
    assert data["skipped"] == {"unsupported": 1, "invalid": 1}


# --- bounds ----------------------------------------------------------------


def test_page_cap_and_depth_cap_are_counted() -> None:
    wide = Site(pages={"/": [a(f"{ORIGIN}/p{i}") for i in range(50)]})
    data = run(wide)
    assert len(wide.seeds) == crawl.MAX_PAGES == len(data["endpoints"])
    assert data["capped"] == 51 - crawl.MAX_PAGES

    deep = Site(pages={f"/{i}": [a(f"{ORIGIN}/{i + 1}")] for i in range(9)})
    deep.pages["/"] = [a(f"{ORIGIN}/0")]
    data = run(deep)
    assert len(deep.argvs) == crawl.MAX_DEPTH + 1 == 3
    assert data["capped"] == 1


def test_link_cap_is_counted(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(crawl, "MAX_LINKS", 3)
    data = run(Site(pages={"/": [a(f"{ORIGIN}/p{i}") for i in range(10)]}))
    assert data["capped"] == 7


# --- a crawl that did not work never reads as "no endpoints" ---------------


@pytest.mark.parametrize(
    "site",
    [
        Site(timed_out=True),
        Site(exit_status=1),
        Site(stdout=b""),
        Site(stdout=b"not json\n"),
        Site(stdout=b'{"request": 3}\n'),
        Site(stdout=b"[" * 100_000),
        Site(silent={"/"}),
        Site(status={"/": 502}),
        Site(status={"/": 500}),
        Site(proxy_log=(f"OXLOG POST {HOST} 8080 TCP_MISS/200",)),
        Site(proxy_log=("OXLOG GET other.example.test 8080 TCP_MISS/200",)),
    ],
)
def test_unusable_crawl_raises(site: Site) -> None:
    with pytest.raises(RuntimeError):
        run(site)


def test_oversized_output_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(crawl, "OUTPUT_CAP_BYTES", 50)
    with pytest.raises(RuntimeError):
        run(Site())


def test_a_run_cut_at_the_output_cap_says_so() -> None:
    result = EgressResult(137, b"", b"", False, True, overflowed=True)
    with pytest.raises(RuntimeError, match="size cap"):
        crawl._records(result)


def test_denied_proxy_lines_do_not_fail_the_crawl() -> None:
    site = Site(
        proxy_log=(
            "OXLOG GET other.example.test 8080 TCP_DENIED/403",
            f"OXLOG GET {HOST} 8080 TCP_MISS/200",
        )
    )
    assert urls(run(site)) == [ENTRY]


def test_a_failed_deeper_page_is_counted_not_hidden() -> None:
    site = Site(pages={"/": [a(f"{ORIGIN}/gone"), a(f"{ORIGIN}/b")]}, silent={"/gone"})
    data = run(site)
    assert data["not_fetched"] == 1
    assert urls(data) == [ENTRY, f"{ORIGIN}/b"]


# --- wiring ----------------------------------------------------------------


def test_registered_medium_and_offered_in_deep_scans_only() -> None:
    adapter = build_default_registry().get("web_crawl")
    assert adapter.meta.intrusiveness is Intrusiveness.MEDIUM
    for mode in (models.ScanMode.QUICK, models.ScanMode.STANDARD):
        assert "web_crawl" not in recon_definition(mode).allowed_capabilities
        assert "web_crawl" not in recon_definition(mode).system_prompt
    deep = recon_definition(models.ScanMode.DEEP)
    assert "web_crawl" in deep.allowed_capabilities and "web_crawl" in deep.capability_requests


def test_crawls_per_recon_run_are_bounded() -> None:
    guard = WebCrawlBudget()
    assert guard("web_crawl", {"url": ENTRY}) is None
    assert guard("web_crawl", {"url": f"{ORIGIN}/other"}) is not None  # same origin
    assert guard("web_crawl", {"url": f"https://{HOST}/"}) is None
    assert guard("web_crawl", {"url": "http://b.example.test/"}) is not None
    assert guard("http_probe", {"url": ENTRY}) is None
