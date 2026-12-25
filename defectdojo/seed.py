"""Seed a DefectDojo (2.40 or 3.x) with deterministic mock data and demo users (dev/CI only).

Layout (what the sync expects):
  Product Type = product suite -> Product = `<suite>:<repo>` -> Engagement = source system
  -> Test (type) -> Finding
Every Product is one repo and has one Engagement, `gitlab` or `azure` (fixed per repo),
which the sync turns into the `source` column. Data seeded by an earlier version (Product =
product, Engagement = `gitlab:<repo>`) is not converted: the seed stops when it finds it.

Idempotent: every object is looked up by name before it is created, and a Test
that already has findings gets no new ones. Run it as often as you like.

DefectDojo 2.40 has roles (global role Reader for dd_sync, a Writer membership on each
manager's Product Types). 3.x has none: there `GET roles/` answers 404, dd_sync becomes
staff (it then sees every Product) and the managers are added to `authorized_users` of
their Product Types, next to the members already there.

Env: DD_API_URL, DD_ADMIN_USER, DD_ADMIN_PASSWORD, DD_SYNC_USER, DD_SYNC_PASSWORD,
     DD_DEMO_USER_PASSWORD. Never prints passwords or tokens.

  python seed.py [--prefix STR] [--findings N] [--print-mapping]
"""
from __future__ import annotations

import argparse
import os
import random
import sys
import zlib
from datetime import date, timedelta

import requests

TIMEOUT = 120

# division -> product suites (mirrors clickhouse/initdb/02_seed.sql)
DIVISIONS = {
    "payments": ["gateway", "billing", "fraud"],
    "retail": ["storefront", "loyalty"],
    "enterprise": ["erp", "hr-portal"],
    "platform": ["ci-cd", "observability", "identity"],
    "data": ["warehouse", "ml-platform"],
}
UNMAPPED = ["legacy-tools"]  # deliberately in no division: exercises the unmapped path
SUITES = [s for suites in DIVISIONS.values() for s in suites] + UNMAPPED

NOUNS = ["api", "web", "worker", "core", "admin", "mobile", "sdk", "jobs", "portal", "service"]
TEST_TYPES = ["Trivy Scan", "Semgrep JSON Report", "Gitleaks Scan", "Checkov Scan",
              "Dependency Check Scan"]
SEVERITIES = [("Critical", "S0", 5), ("High", "S1", 20), ("Medium", "S2", 35),
              ("Low", "S3", 30), ("Info", "S4", 10)]
# status bucket -> cumulative probability: ~70/10/8/5/7 %
BUCKETS = [("open", 0.70), ("mitigated", 0.80), ("false_p", 0.88),
           ("risk_accepted", 0.93), ("duplicate", 1.00)]
FLAGS = {
    "open": dict(active=True, verified=True),
    "mitigated": dict(active=False, verified=True, is_mitigated=True),
    "false_p": dict(active=False, verified=False, false_p=True),
    "risk_accepted": dict(active=False, verified=True, risk_accepted=True),
    "duplicate": dict(active=False, verified=False, duplicate=True),
}
USERS = [  # username, env var holding the password, global role, {suite: role}
    ("dd_sync", "DD_SYNC_PASSWORD", "Reader", {}),
    ("payments_manager", "DD_DEMO_USER_PASSWORD", None,
     {"gateway": "Writer", "billing": "Writer", "fraud": "Writer"}),
    ("retail_manager", "DD_DEMO_USER_PASSWORD", None,
     {"storefront": "Writer", "loyalty": "Writer"}),
]
BASE_DATE = date(2026, 12, 1)  # fixed, so every run generates the same data

PACKAGES = ["openssl", "zlib", "libxml2", "glibc", "curl", "log4j-core", "jackson-databind",
            "lodash", "minimist", "requests", "urllib3", "spring-web", "netty-codec"]
SEMGREP = [("python.lang.security.audit.eval-detected", 95, "src/app/handlers.py"),
           ("javascript.express.security.audit.xss.direct-response-write", 79, "web/routes.js"),
           ("java.lang.security.audit.sqli.jdbc-sqli", 89, "src/main/java/Repo.java"),
           ("go.lang.security.audit.crypto.use_of_weak_crypto", 327, "internal/auth/hash.go")]
GITLEAKS = [("aws-access-token", "config/settings.yaml"), ("github-pat", ".ci/deploy.sh"),
            ("generic-api-key", "src/config.py"), ("private-key", "deploy/id_rsa")]
CHECKOV = [("CKV_AWS_20", "S3 bucket has a public read ACL", "infra/s3.tf"),
           ("CKV_K8S_20", "Containers should not run with allowPrivilegeEscalation",
            "k8s/deployment.yaml"),
           ("CKV_DOCKER_3", "No non-root user in the Dockerfile", "Dockerfile"),
           ("CKV_AWS_23", "Security group rule has no description", "infra/sg.tf")]


class Api:
    def __init__(self, base: str):
        self.base = base.rstrip("/") + "/api/v2/"
        self.s = requests.Session()

    def login(self, username: str, password: str) -> None:
        r = self.s.post(self.base + "api-token-auth/",
                        json={"username": username, "password": password}, timeout=TIMEOUT)
        if r.status_code != 200:
            sys.exit("login as %s failed: HTTP %d" % (username, r.status_code))
        self.s.headers["Authorization"] = "Token " + r.json()["token"]

    def get(self, path: str, **params) -> dict:
        r = self.s.get(self.base + path, params=params, timeout=TIMEOUT)
        self._check(r, "GET", path)
        return r.json()

    def list(self, path: str, **params) -> list:
        out, offset = [], 0
        while True:
            body = self.get(path, limit=500, offset=offset, **params)
            out.extend(body["results"])
            if not body.get("next") or not body["results"]:
                return out
            offset += len(body["results"])

    def post(self, path: str, data: dict) -> dict:
        r = self.s.post(self.base + path, json=data, timeout=TIMEOUT)
        self._check(r, "POST", path)
        return r.json()

    def patch(self, path: str, data: dict) -> dict:
        r = self.s.patch(self.base + path, json=data, timeout=TIMEOUT)
        self._check(r, "PATCH", path)
        return r.json()

    def roles(self):
        """{name: id} on 2.40; None on 3.x, which has no roles (`roles/` answers 404)."""
        r = self.s.get(self.base + "roles/", params={"limit": 500}, timeout=TIMEOUT)
        if r.status_code == 404:
            return None
        self._check(r, "GET", "roles/")
        return {x["name"]: x["id"] for x in r.json()["results"]}

    def ensure(self, path: str, lookup: dict, data: dict) -> dict:
        """First object matching `lookup` (exactly), else POST lookup+data."""
        for obj in self.list(path, **lookup):
            if all(str(obj.get(k)) == str(v) for k, v in lookup.items()):
                return obj
        return self.post(path, dict(lookup, **data))

    @staticmethod
    def _check(r: requests.Response, method: str, path: str) -> None:
        if r.status_code >= 400:
            # The body is DefectDojo's validation message, never our credentials.
            raise SystemExit("%s %s: HTTP %d %s" % (method, path, r.status_code, r.text[:500]))


SOURCES = ("gitlab", "azure")


def source_of(product: str) -> str:
    """The Product's Engagement name: fixed per repo, and no draw from the seed's rng."""
    return SOURCES[zlib.crc32(product.encode("utf-8")) % len(SOURCES)]


def plan(rng: random.Random, prefix: str):
    """The seeded structure: [(suite, [(product, risk_acceptance, engagement, [types])])].

    One Product per repo, named `<suite>:<repo>`; its Engagement is the source system."""
    out, n_groups = [], 0
    for base in SUITES:
        suite = prefix + base
        products = []
        for noun in rng.sample(NOUNS, rng.randint(2, 4)):
            ra = n_groups % 2 == 1  # alternating groups allow simple risk acceptance
            n_groups += 1
            for n in range(1, rng.randint(1, 3) + 1):
                types = sorted(rng.sample(TEST_TYPES, rng.randint(1, 3)))
                product = "%s:%s-repo%d" % (suite, noun, n)
                products.append((product, ra, source_of(product), types))
        out.append((suite, products))
    return out


def refuse_earlier_layout(api: "Api", prefix: str) -> None:
    """Stop before creating anything if this DefectDojo holds an earlier seed's Products.

    Seeding next to them would double the findings, and nothing here moves them."""
    earlier = {"%s%s-%s" % (prefix, suite, noun) for suite in SUITES for noun in NOUNS}
    found = sorted(p["name"] for p in api.list("products/") if p["name"] in earlier)
    if found:
        raise SystemExit(
            "this DefectDojo holds demo data of an earlier seed layout (Product %r and %d more). "
            "The seed now creates one Product per repo, named <suite>:<repo>, and does not "
            "convert the old data. Seed an empty DefectDojo instead, or keep this one as it is "
            "(the sync reads both layouts)." % (found[0], len(found) - 1))


def finding_body(rng: random.Random, test_type: str, n: int) -> dict:
    sev, num, _ = rng.choices(SEVERITIES, weights=[w for _, _, w in SEVERITIES])[0]
    found = BASE_DATE - timedelta(days=rng.randint(0, 180))
    body = dict(severity=sev, numerical_severity=num, date=found.isoformat())
    if test_type in ("Trivy Scan", "Dependency Check Scan"):
        pkg = rng.choice(PACKAGES)
        version = "%d.%d.%d" % (rng.randint(0, 4), rng.randint(0, 20), rng.randint(0, 9))
        cve = "CVE-%d-%d" % (rng.randint(2019, 2026), rng.randint(1000, 49999))
        body.update(title="%s: %s %s" % (cve, pkg, version), component_name=pkg,
                    component_version=version, cwe=rng.choice([20, 79, 89, 400, 502, 787]),
                    vulnerability_ids=[{"vulnerability_id": cve}],
                    file_path="package-lock.json" if test_type == "Trivy Scan" else "pom.xml")
    elif test_type == "Semgrep JSON Report":
        rule, cwe, path = rng.choice(SEMGREP)
        body.update(title=rule, cwe=cwe, file_path=path, line=rng.randint(1, 900))
    elif test_type == "Gitleaks Scan":
        rule, path = rng.choice(GITLEAKS)
        body.update(title="Hard coded secret: %s" % rule, cwe=798, file_path=path,
                    line=rng.randint(1, 200))
    else:
        check, text, path = rng.choice(CHECKOV)
        body.update(title="%s: %s" % (check, text), cwe=16, file_path=path,
                    line=rng.randint(1, 120))
    body["description"] = "Synthetic %s finding #%d (demo seed, not real)." % (test_type, n)
    return body


def seed(api: Api, prefix: str, total: int) -> str:
    rng = random.Random(2026)
    layout = plan(rng, prefix)
    refuse_earlier_layout(api, prefix)

    roles = api.roles()  # None on DefectDojo 3.x
    type_ids = {t["name"]: t["id"] for t in api.list("test_types/")}
    missing = [t for t in TEST_TYPES if t not in type_ids]
    if missing:
        raise SystemExit("test types missing in DefectDojo: %s" % ", ".join(missing))

    suite_ids, tests = {}, []  # tests: (test_id, test_type, risk_acceptance)
    n_products = n_engagements = 0
    start, end = (BASE_DATE - timedelta(days=200)).isoformat(), BASE_DATE.isoformat()
    for suite, products in layout:
        pt = api.ensure("product_types/", {"name": suite},
                        {"description": "Product suite %s (demo seed)" % suite})
        suite_ids[suite] = pt["id"]
        for product, ra, engagement, types in products:
            p = api.ensure("products/", {"name": product},
                           {"prod_type": pt["id"], "enable_simple_risk_acceptance": ra,
                            "description": "Repo %s (demo seed)" % product})
            n_products += 1
            # Duplicates are looked for inside the Engagement only, as the pipelines should
            # set it: a second source system of the same repo must not hide this one's findings.
            e = api.ensure("engagements/", {"name": engagement, "product": p["id"]},
                           {"engagement_type": "CI/CD", "status": "In Progress",
                            "target_start": start, "target_end": end,
                            "deduplication_on_engagement": True})
            n_engagements += 1
            for t in types:
                test = api.ensure("tests/", {"engagement": e["id"], "test_type": type_ids[t]},
                                  {"title": t, "target_start": start + "T00:00:00Z",
                                   "target_end": end + "T00:00:00Z"})
                tests.append((test["id"], t, p.get("enable_simple_risk_acceptance", ra)))

    # Allocate every finding to a Test first (deterministic), then post per Test.
    ra_tests = [i for i, (_, _, ra) in enumerate(tests) if ra]
    planned = {i: [] for i in range(len(tests))}
    for n in range(1, total + 1):
        r = rng.random()
        bucket = next(name for name, edge in BUCKETS if r < edge)
        i = rng.choice(ra_tests) if bucket == "risk_accepted" else rng.randrange(len(tests))
        planned[i].append((n, bucket))

    created = 0
    for i, (test_id, t, _) in enumerate(tests):
        if not planned[i] or api.get("findings/", test=test_id, limit=1)["count"] > 0:
            continue
        frng = random.Random("%d-%s-%d" % (2026, t, i))  # per-Test stream: reruns are stable
        for n, bucket in planned[i]:
            body = finding_body(frng, t, n)
            body.update(test=test_id, found_by=[type_ids[t]], **FLAGS[bucket])
            api.post("findings/", body)
            created += 1

    for username, pw_var, global_role, memberships in USERS:
        u = api.ensure("users/", {"username": username},
                       {"password": os.environ[pw_var], "first_name": username,
                        "last_name": "(demo seed)", "email": "%s@example.local" % username,
                        "is_active": True})
        if roles is None:  # 3.x: staff replaces the global role, authorized_users the membership
            if global_role and not u.get("is_staff"):
                api.patch("users/%d/" % u["id"], {"is_staff": True})
            for suite in memberships:
                pt_id = suite_ids[prefix + suite]
                members = api.get("product_types/%d/" % pt_id)["authorized_users"]
                if u["id"] not in members:  # PATCH replaces the list: keep the others
                    api.patch("product_types/%d/" % pt_id,
                              {"authorized_users": sorted(set(members) | {u["id"]})})
            continue
        if global_role:
            api.ensure("global_roles/", {"user": u["id"]}, {"role": roles[global_role]})
        for suite, role in memberships.items():
            api.ensure("product_type_members/",
                       {"user": u["id"], "product_type": suite_ids[prefix + suite]},
                       {"role": roles[role]})

    findings = sum(api.get("findings/", test=tid, limit=1)["count"] for tid, _, _ in tests)
    return ("seeded product_types=%d products=%d engagements=%d tests=%d findings=%d "
            "(created %d) users=%d" % (len(suite_ids), n_products, n_engagements, len(tests),
                                       findings, created, len(USERS)))


def mapping_sql(prefix: str) -> str:
    rows = ["('%s', '%s')" % (division, prefix + suite)
            for division, suites in DIVISIONS.items() for suite in suites]
    return ("INSERT INTO security.product_suites (division, product_suite) VALUES\n    "
            + ",\n    ".join(rows) + ";")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--prefix", default="", help="prepended to every Product Type name")
    ap.add_argument("--findings", type=int, default=2000, help="total findings (default 2000)")
    ap.add_argument("--print-mapping", action="store_true",
                    help="print the security.product_suites INSERT for the names and exit")
    args = ap.parse_args(argv)
    if args.print_mapping:
        print(mapping_sql(args.prefix))
        return 0
    api = Api(os.environ["DD_API_URL"])
    api.login(os.environ["DD_ADMIN_USER"], os.environ["DD_ADMIN_PASSWORD"])
    print(seed(api, args.prefix, args.findings))
    return 0


if __name__ == "__main__":
    sys.exit(main())
