"""Attack-graph layer: facts -> Datalog-lite rules -> derived attack paths.

Usage:
    from src.attack_graph import facts_from_observation, Graph

    g = facts_from_observation("10.10.10.5", [(80, "Apache httpd", "2.4.49")])
    g.derive()
    paths = g.attack_paths("10.10.10.5")
"""

from src.attack_graph.engine import Graph, facts_from_observation
from src.attack_graph.seed_facts import CVE_WINDOWS, version_in_range

__all__ = ["Graph", "facts_from_observation", "CVE_WINDOWS", "version_in_range"]