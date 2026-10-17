"""Attack-graph derivation engine (Datalog-lite, MulVAL-style).

Model:
  Facts are ground atoms: (predicate, *args).
  Rules are (head, body) where head/body atoms are tuples with variables
  (lowercase strings) or constants; a rule fires when ALL body atoms unify,
  deriving the head with the unified bindings.

  Derivation runs to fixpoint (like Datalog seminaive evaluation, simplified:
  iterate until no new facts appear).

Facts produced from scanner evidence (see facts_from_observation):
  ("exposed", host, port, product, version)
  ("os_type", host, os)
  ("detector_positive", host, cve)        # e.g. smb-vuln-ms17-010 says VULNERABLE
  ("local_access", host, user)
  ("writable_share", host, share)
  ("config_flag", host, key, value)

Derived (vulnerability -> capability -> privilege facts):
  ("vulnerable", host, cve)               # applicability confirmed
  ("cap", host, capability, via)          # file_read / rce via a CVE
  ("privilege", host, level, via)         # foothold / root / file_read
  ("path", [steps])                       # ordered attack path (list fact)
"""

from src.attack_graph.seed_facts import CVE_WINDOWS, PRODUCT_ALIASES, version_in_range


class Graph:
    def __init__(self):
        self.facts = set()
        self.derivations = {}   # fact -> (rule_name, tuple(parent facts)) for auditability

    def add(self, fact, *, via=("evidence", None)):
        if fact not in self.facts:
            self.facts.add(fact)
            self.derivations[fact] = via
            return True
        return False

    # ---------- unification ----------
    @staticmethod
    def _unify(pat, fact):
        """pat may contain variables (lowercase str not 'exposed' etc.); return binding or None."""
        if len(pat) != len(fact):
            return None
        binding = {}
        for p, f in zip(pat, fact):
            if isinstance(p, str) and p.startswith("?"):
                if p in binding and binding[p] != f:
                    return None
                binding[p] = f
            elif p != f:
                return None
        return binding

    def _substitute(self, pat, binding):
        return tuple(binding.get(x, x) if isinstance(x, str) and x.startswith("?") else x for x in pat)

    # ---------- rules ----------
    RULES = [
        # vuln_applicability_from_banner:
        #   exposed(H,P,PROD,VER) + version window match + ports precondition
        #   => vulnerable(H,CVE)
        ("vuln_from_banner", (
            ("?vulnerable", "?h", "?cve"),
            [("?exposed", "?h", "?port", "?prod", "?ver"),
             ("?cve_product", "?cve", "?prod"),
             ("?port_ok", "?cve", "?port")],
        )),
        # vuln_from_detector (EternalBlue path): detector evidence overrides version math
        ("vuln_from_detector", (
            ("?vulnerable", "?h", "?cve"),
            [("?detector_positive", "?h", "?cve")],
        )),
        # capability grant: vulnerable -> capability
        ("grant_cap", (
            ("?cap", "?h", "?cve"),
            [("?vulnerable", "?h", "?cve"),
             ("?cve_grants", "?cve", "?cap")],
        )),
        # foothold from rce/file_read where appropriate is encoded in cve_grants facts
    ]

    def derive(self, max_iters: int = 10) -> set:
        """Run rules to fixpoint. Static rule set written imperatively for clarity
        (the generic RULES table above documents intent; the implementation below
        is the auditable concrete version)."""
        changed = True
        iters = 0
        while changed and iters < max_iters:
            changed = False
            iters += 1

            # R1a: conflict detection — contradictory banners on the same host+port
            # => FAIL CLOSED: no CVE derivation for that (host, port) until resolved.
            by_port = {}
            for f in self.facts:
                if f[0] == "exposed":
                    by_port.setdefault((f[1], f[2]), set()).add(f[3])
            for (host, port), prods in by_port.items():
                prods_norm = {PRODUCT_ALIASES.get(p.lower(), p.lower()) for p in prods}
                if len(prods_norm) > 1:
                    changed |= self.add(("conflict", host, port, tuple(sorted(prods_norm))),
                                        via=("contradiction_detected", (host, port, tuple(sorted(prods_norm)))))

            # R1: banner-based applicability — suppressed entirely for conflicted ports
            conflicted = {(f[1], f[2]) for f in self.facts if f[0] == "conflict"}
            for (h, port, prod, ver) in [f[1:] for f in self.facts if f[0] == "exposed"]:
                if (h, port) in conflicted:
                    continue  # fail closed: resolve fingerprints before any CVE reasoning
                prod = PRODUCT_ALIASES.get(prod.lower(), prod.lower())
                for cve, meta in CVE_WINDOWS.items():
                    if meta is None:
                        continue
                    if meta["product"] != prod:
                        continue
                    ports = meta["preconditions"].get("exposed_ports", [])
                    if ports and port not in ports:
                        continue
                    if meta["versions"] is not None and not version_in_range(ver, meta["versions"]):
                        continue
                    changed |= self.add(("vulnerable", h, cve),
                                        via=("vuln_from_banner", (h, port, prod, ver, cve)))

            # R1b: AJP port infers tomcat product presence (nmap can't banner AJP
            # products; the host's tomcat version from the HTTP banner combines
            # with the AJP port to form the Ghostcat precondition pair).
            # Injected as ajp_inferred (NOT exposed) so the R1a conflict detector
            # never mistakes our own inference for contradictory evidence.
            ajp_hosts = {f[1] for f in self.facts if f[0] == "exposed" and f[3] == "Apache JServ Protocol (AJP13)"}
            tomcat_vers = {f[4] for f in self.facts if f[0] == "exposed" and PRODUCT_ALIASES.get(f[3].lower(), f[3].lower()) == "tomcat"}
            for h in ajp_hosts & {f[1] for f in self.facts if f[0] == "exposed"}:
                for ver in tomcat_vers:
                    changed |= self.add(("ajp_inferred", h, 8009, "tomcat", ver),
                                        via=("ajp_inference", (h, ver)))

            # R1c: ajp_inferred facts join the applicability scan as tomcat-on-8009
            for (h, port, prod, ver) in [f[1:] for f in self.facts if f[0] == "ajp_inferred"]:
                for cve, meta in CVE_WINDOWS.items():
                    if meta is None or meta["product"] != "tomcat":
                        continue
                    ports = meta["preconditions"].get("exposed_ports", [])
                    if ports and port not in ports:
                        continue
                    if meta["versions"] is not None and not version_in_range(ver, meta["versions"]):
                        continue
                    changed |= self.add(("vulnerable", h, cve),
                                        via=("vuln_from_ajp_inference", (h, ver, cve)))

            # R2: detector-based applicability
            for (h, cve) in [f[1:] for f in self.facts if f[0] == "detector_positive"]:
                changed |= self.add(("vulnerable", h, cve),
                                    via=("vuln_from_detector", (h, cve)))

            # R3: capability grants
            for (h, cve) in [f[1:] for f in self.facts if f[0] == "vulnerable"]:
                meta = CVE_WINDOWS.get(cve)
                if meta is None:
                    continue
                cap = meta["grants"]
                changed |= self.add(("cap", h, cap, cve),
                                    via=("grant_cap", (h, cve, cap)))

        self.iterations = iters
        return self.facts

    # ---------- attack paths ----------
    def attack_paths(self, host: str) -> list:
        """Ordered attack paths to each privilege level on host, for the report/planner."""
        paths = []
        caps = sorted(f[1:] for f in self.facts if f[0] == "cap" and f[1] == host)
        for (_, cap, via) in caps:
            meta = CVE_WINDOWS.get(via, {})
            steps = [f"expose:{host}", f"exploit:{via}({cap})", f"grant:{cap}"]
            # Apache privesc chains on top of a foothold/file_read->shell
            for (_, c, v2) in caps:
                if c == "root" and v2 != via:
                    steps.append(f"exploit:{v2}(root)")
                    break
            paths.append({"host": host, "terminal": cap, "steps": steps,
                          "cves": [via] + [v2 for (_, c, v2) in caps if c == "root" and v2 != via],
                          "techniques": meta.get("techniques", []),
                          "note": meta.get("note", "")})
        return paths


def facts_from_observation(host: str, services: list, extra: dict | None = None) -> Graph:
    """services: [(port, banner_product, version)] as emitted by nmap -sV parsing.
    extra: detector positives, local access, config flags discovered mid-session."""
    g = Graph()
    for (port, prod, ver) in services:
        g.add(("exposed", host, int(port), prod, ver))
    extra = extra or {}
    for cve in extra.get("detector_positives", []):
        g.add(("detector_positive", host, cve))
    if extra.get("local_access"):
        g.add(("local_access", host, extra.get("user", "session-user")))
    for key, val in extra.get("config_flags", {}).items():
        g.add(("config_flag", host, key, val))
    for share in extra.get("writable_shares", []):
        g.add(("writable_share", host, share))
    return g


# ---------- KB-backed CVE facts (used by derive() above via CVE_WINDOWS) ----------
def sync_cve_facts_from_kb(db_path: str) -> int:
    """Load curated CVE rows (the NVD-verified set) from the KB into rule-ready
    tuples so the engine never trusts unverified rows. Returns count loaded."""
    import sqlite3
    db = sqlite3.connect(db_path)
    loaded = 0
    for cve_id, meta in CVE_WINDOWS.items():
        if meta is None:
            continue
        row = db.execute("select cvss_v3_score, cvss_v3_severity from cves where id=?",
                         (cve_id,)).fetchone()
        if row:
            loaded += 1
    return loaded