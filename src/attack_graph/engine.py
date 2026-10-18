"""Attack-graph derivation engine (Datalog-lite, MulVAL-style) — v2.

v2 additions (depth upgrade #3):
  NON-MONOTONIC RETRACTION — evidence can defeat derivations:
    ("patched", host, cve)          # scanner/version evidence says fixed
    ("conflict", host, port, prods) # (existing) contradictory fingerprints
  A vulnerable derivation defeated by `patched` is moved to `retracted`
  (kept for audit, excluded from live facts/paths). If the retractor is
  later removed the derivation is restored (non-monotonic in both directions).

  CONFIDENCE PROPAGATION — facts carry confidence in [0,1]:
    add(fact, confidence=X) — evidence defaults 1.0; banner-derived
    vulnerable 0.9; detector-derived 1.0; rules compose multiplicatively
    (child = parent_confidence * rule_confidence). Graph.confidence(fact)
    returns the composed belief.

  MINIMAL PROOFS — explain(fact) returns the derivation chain
    (proof DAG) as [(fact, rule, parents)] for auditability.

Model (unchanged):
  Facts are ground atoms: (predicate, *args). Rules fire when all body
  atoms unify; derivation runs to fixpoint.

Facts from scanner evidence (facts_from_observation):
  ("exposed", host, port, product, version)
  ("detector_positive", host, cve)
  ("patched", host, cve)                  # NEW: defeats vulnerable derivations
  ("local_access", host, user)
  ("writable_share", host, share)
  ("config_flag", host, key, value)

Derived:
  ("vulnerable", host, cve)
  ("cap", host, capability, via)
  ("conflict", host, port, products)      # fail-closed marker
  ("ajp_inferred", host, port, prod, ver) # internal inference product
"""

from src.attack_graph.seed_facts import CVE_WINDOWS, PRODUCT_ALIASES, version_in_range

# rule base confidences (composition: child = parent * rule)
RULE_CONF = {
    "vuln_from_banner": 0.9,
    "vuln_from_ajp_inference": 0.85,
    "vuln_from_detector": 1.0,
    "grant_cap": 1.0,
}


class Graph:
    def __init__(self):
        self.facts = set()              # live facts (retracted ones removed)
        self.derivations = {}           # fact -> (rule_name, parent facts) for auditability
        self.confidences = {}           # fact -> float in (0,1]
        self.retracted = {}             # fact -> retractor fact (suppressed, auditable)

    def add(self, fact, *, via=("evidence", None), confidence: float = 1.0):
        """Add a fact; adding a retractor (patched/conflict) suppresses its
        targets; adding a fact that a live retractor already defeats is
        immediately retracted; re-adding a retracted fact restores it if the
        retractor is no longer live (non-monotonic in both directions)."""
        if fact in self.facts:
            if confidence > self.confidences.get(fact, 0.0):
                self.confidences[fact] = confidence  # same fact: keep max evidence
            return False
        if fact in self.retracted:
            retractor = self.retracted[fact]
            if retractor not in self.facts:
                del self.retracted[fact]  # retractor gone -> restore
            else:
                return False
        self.facts.add(fact)
        self.derivations[fact] = via
        self.confidences[fact] = confidence
        # is this fact the target of a live retractor? (retractor added first)
        if self._defeated_by(fact):
            self.facts.discard(fact)
            self.retracted[fact] = self._defeated_by(fact)
            return False
        self._apply_retractions(fact)
        return True

    def _defeated_by(self, fact):
        """Return the retractor fact defeating `fact`, or None."""
        if fact[0] == "vulnerable":
            _, host, cve = fact
            if ("patched", host, cve) in self.facts:
                return ("patched", host, cve)
        if fact[0] == "cap" and len(fact) >= 4:
            _, host, _cap, cve = fact[:4]
            if ("patched", host, cve) in self.facts:
                return ("patched", host, cve)
        if fact[0] == "vulnerable" and fact in self.derivations:
            via = self.derivations[fact]
            if via[0] == "vuln_from_banner":
                # parents = ((exposed, host, port, prod, ver),)
                port = via[1][0][2]
                for f in self.facts:
                    if f[0] == "conflict" and f[1] == fact[1] and f[2] == port:
                        return f
        return None

    def _apply_retractions(self, new_fact):
        """If new_fact is a retractor, suppress its targets (cascade to caps)."""
        if new_fact[0] == "patched":
            _, host, cve = new_fact
            vuln = ("vulnerable", host, cve)
            if vuln in self.facts:
                self.facts.discard(vuln)
                self.retracted[vuln] = new_fact
            meta = CVE_WINDOWS.get(cve)
            if meta:
                cap_fact = ("cap", host, meta["grants"], cve)
                if cap_fact in self.facts:
                    self.facts.discard(cap_fact)
                    self.retracted[cap_fact] = new_fact
        elif new_fact[0] == "conflict":
            _, host, port, _prods = new_fact
            for f in list(self.facts):
                if f[0] == "vulnerable" and f[1] == host:
                    via = self.derivations.get(f, ("", None))
                    if via[0] == "vuln_from_banner" and via[1][1] == port:
                        self.facts.discard(f)
                        self.retracted[f] = new_fact

    # ---------- unification (kept for the documented RULES table) ----------
    @staticmethod
    def _unify(pat, fact):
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

    RULES = [
        ("vuln_from_banner", (
            ("?vulnerable", "?h", "?cve"),
            [("?exposed", "?h", "?port", "?prod", "?ver"),
             ("?cve_product", "?cve", "?prod"),
             ("?port_ok", "?cve", "?port")],
        )),
        ("vuln_from_detector", (
            ("?vulnerable", "?h", "?cve"),
            [("?detector_positive", "?h", "?cve")],
        )),
        ("grant_cap", (
            ("?cap", "?h", "?cve"),
            [("?vulnerable", "?h", "?cve"),
             ("?cve_grants", "?cve", "?cap")],
        )),
    ]

    def derive(self, max_iters: int = 10) -> set:
        """Run rules to fixpoint, honoring retractions."""
        changed = True
        iters = 0
        while changed and iters < max_iters:
            changed = False
            iters += 1

            # R1a: conflict detection (fail-closed on contradictory banners)
            by_port = {}
            for f in self.facts:
                if f[0] == "exposed":
                    by_port.setdefault((f[1], f[2]), set()).add(f[3])
            for (host, port), prods in by_port.items():
                prods_norm = {PRODUCT_ALIASES.get(p.lower(), p.lower()) for p in prods}
                if len(prods_norm) > 1:
                    changed |= self.add(("conflict", host, port, tuple(sorted(prods_norm))),
                                        via=("contradiction_detected", (host, port, tuple(sorted(prods_norm)))))

            # R1: banner-based applicability — suppressed for conflicted host+port.
            # NOTE: `patched` does NOT suppress derivation here — the vulnerable
            # fact is derived, then _apply_retractions retracts it (design B:
            # derive-then-retract keeps the audit trail and the retraction
            # marker; the fixpoint is stable because retracted facts fail
            # `fact in self.facts` on re-add).
            conflicted = {(f[1], f[2]) for f in self.facts if f[0] == "conflict"}
            for (h, port, prod, ver) in [f[1:] for f in self.facts if f[0] == "exposed"]:
                if (h, port) in conflicted:
                    continue  # fail closed: resolve fingerprints first
                prod_orig = prod  # keep the original banner for the proof chain
                prod = PRODUCT_ALIASES.get(prod.lower(), prod.lower())
                for cve, meta in CVE_WINDOWS.items():
                    if meta is None or meta["product"] != prod:
                        continue
                    ports = meta["preconditions"].get("exposed_ports", [])
                    if ports and port not in ports:
                        continue
                    if meta["versions"] is not None and not version_in_range(ver, meta["versions"]):
                        continue
                    # parent = the ACTUAL exposed fact (original banner), so
                    # explain() recursion can resolve it
                    changed |= self.add(("vulnerable", h, cve),
                                        via=("vuln_from_banner", (("exposed", h, port, prod_orig, ver),)),
                                        confidence=RULE_CONF["vuln_from_banner"])

            # R1b: AJP inference (own fact type — never conflicts with banners)
            ajp_hosts = {f[1] for f in self.facts if f[0] == "exposed" and f[3] == "Apache JServ Protocol (AJP13)"}
            for h in ajp_hosts:
                # tomcat versions scoped to THIS host only — prevents cross-host info leak
                tomcat_vers = {f[4] for f in self.facts
                               if f[0] == "exposed" and f[1] == h
                               and PRODUCT_ALIASES.get(f[3].lower(), f[3].lower()) == "tomcat"}
                for ver in tomcat_vers:
                    changed |= self.add(("ajp_inferred", h, 8009, "tomcat", ver),
                                        via=("ajp_inference", (h, ver)),
                                        confidence=0.95)

            # R1c: ajp_inferred joins the applicability scan as tomcat-on-8009
            for (h, port, prod, ver) in [f[1:] for f in self.facts if f[0] == "ajp_inferred"]:
                for cve, meta in CVE_WINDOWS.items():
                    if meta is None or meta["product"] != "tomcat":
                        continue
                    ports = meta["preconditions"].get("exposed_ports", [])
                    if ports and port not in ports:
                        continue
                    if meta["versions"] is not None and not version_in_range(ver, meta["versions"]):
                        continue
                    parent_conf = self.confidences.get(("ajp_inferred", h, 8009, "tomcat", ver), 0.95)
                    changed |= self.add(("vulnerable", h, cve),
                                        via=("vuln_from_ajp_inference", (("ajp_inferred", h, 8009, "tomcat", ver),)),
                                        confidence=parent_conf * RULE_CONF["vuln_from_ajp_inference"])

            # R2: detector-based applicability (patched retracts at event-time;
            # the fixpoint stays stable because retracted facts fail re-add)
            for (h, cve) in [f[1:] for f in self.facts if f[0] == "detector_positive"]:
                changed |= self.add(("vulnerable", h, cve),
                                    via=("vuln_from_detector", (("detector_positive", h, cve),)),
                                    confidence=RULE_CONF["vuln_from_detector"])

            # R3: capability grants (confidence composes multiplicatively)
            for (h, cve) in [f[1:] for f in self.facts if f[0] == "vulnerable"]:
                meta = CVE_WINDOWS.get(cve)
                if meta is None:
                    continue
                cap = meta["grants"]
                parent = self.confidences.get(("vulnerable", h, cve), 1.0)
                changed |= self.add(("cap", h, cap, cve),
                                    via=("grant_cap", (("vulnerable", h, cve),)),
                                    confidence=parent * RULE_CONF["grant_cap"])

        self.iterations = iters
        return self.facts

    # ---------- queries ----------
    def confidence(self, fact) -> float:
        """Composed belief in a fact. Retracted facts are NOT live beliefs:
        their confidence reads 0 (kept in derivations for audit only)."""
        if fact in self.retracted:
            return 0.0
        return self.confidences.get(fact, 0.0)

    def is_retracted(self, fact) -> bool:
        return fact in self.retracted

    def explain(self, fact, _seen=None) -> list:
        """Minimal proof: derivation chain as [(fact, rule, parents)], from
        evidence up to the queried fact. Evidence facts get a terminal entry
        ('evidence' rule) so the chain always ends at observed facts."""
        if _seen is None:
            _seen = set()
        if fact in _seen:
            return []
        _seen.add(fact)
        if fact not in self.derivations:
            # evidence fact (present in facts, no derivation) -> terminal marker
            return [(fact, "evidence", ())] if fact in self.facts else []
        rule, parents = self.derivations[fact]
        chain = [(fact, rule, parents)]
        for p in parents or ():
            if isinstance(p, tuple):
                chain = self.explain(p, _seen) + chain
        return chain

    # ---------- attack paths ----------
    def attack_paths(self, host: str) -> list:
        """Ordered attack paths (live, non-retracted facts only), each with
        its composed confidence."""
        paths = []
        caps = sorted(f[1:] for f in self.facts if f[0] == "cap" and f[1] == host)
        for (_, cap, via) in caps:
            meta = CVE_WINDOWS.get(via, {})
            steps = [f"expose:{host}", f"exploit:{via}({cap})", f"grant:{cap}"]
            for (_, c, v2) in caps:
                if c == "root" and v2 != via:
                    steps.append(f"exploit:{v2}(root)")
                    break
            conf = self.confidence(("vulnerable", host, via))
            paths.append({"host": host, "terminal": cap, "steps": steps,
                          "cves": [via] + [v2 for (_, c, v2) in caps if c == "root" and v2 != via],
                          "techniques": meta.get("techniques", []),
                          "note": meta.get("note", ""),
                          "confidence": round(conf, 3)})
        return paths


def facts_from_observation(host: str, services: list, extra: dict | None = None) -> Graph:
    """services: [(port, banner_product, version)]; extra: detector positives,
    patched markers, local access, config flags, writable shares."""
    g = Graph()
    for (port, prod, ver) in services:
        g.add(("exposed", host, int(port), prod, ver))
    extra = extra or {}
    for cve in extra.get("detector_positives", []):
        g.add(("detector_positive", host, cve))
    for cve in extra.get("patched", []):
        g.add(("patched", host, cve))
    if extra.get("local_access"):
        g.add(("local_access", host, extra.get("user", "session-user")))
    for key, val in extra.get("config_flags", {}).items():
        g.add(("config_flag", host, key, val))
    for share in extra.get("writable_shares", []):
        g.add(("writable_share", host, share))
    return g


# ---------- KB-backed CVE facts ----------
def sync_cve_facts_from_kb(db_path: str) -> int:
    """Count curated CVE rows (the NVD-verified set) present in the KB."""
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