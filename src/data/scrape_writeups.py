#!/usr/bin/env python3
"""Scrape HTB and VulnHub writeups into structured JSONL for SFT training.

Each writeup is parsed into a sequence of (observation, action) pairs that
represent the expert's decision-making process.
"""
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Optional

import requests

# Add src to path
sys.path.insert(0, str(Path(__file__).parent.parent))

RAW_DIR = Path(__file__).parent.parent.parent / "data" / "raw"
PROCESSED_DIR = Path(__file__).parent.parent.parent / "data" / "processed"

HTB_API = "https://www.hackthebox.com/api/v4"
VULNHUB_SEARCH = "https://www.vulnhub.com/?page={}"


class WriteupScraper:
    """Scrape and parse pentest writeups from HTB and VulnHub."""

    def __init__(self, rate_limit: float = 1.0):
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (compatible; SierraRed/0.1; +https://github.com/Skyfall922xtz/sierra-red)",
            "Accept": "application/json",
        })
        self.rate_limit = rate_limit

    def _get(self, url: str, params: Optional[dict] = None) -> Optional[dict]:
        """Rate-limited GET request."""
        time.sleep(self.rate_limit)
        try:
            resp = self.session.get(url, params=params, timeout=30)
            resp.raise_for_status()
            return resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {"text": resp.text}
        except requests.RequestException as e:
            print(f"[scraper] request failed: {url} — {e}")
            return None

    def scrape_htb_machines(self, limit: int = 50) -> list:
        """Scrape HTB machine list from API."""
        machines = []
        page = 1
        while len(machines) < limit:
            data = self._get(f"{HTB_API}/machine/paginated", params={
                "per_page": min(25, limit - len(machines)),
                "page": page,
            })
            if not data or not data.get("data"):
                break
            machines.extend(data["data"])
            page += 1
        print(f"[scraper] fetched {len(machines)} HTB machine entries")
        return machines

    def scrape_htb_writeup(self, machine_id: int) -> Optional[dict]:
        """Fetch a specific HTB machine's official writeup if available."""
        data = self._get(f"{HTB_API}/machine/profile/{machine_id}")
        if not data or not data.get("info"):
            return None
        return data

    def scrape_vulnhub_list(self, max_pages: int = 10) -> list:
        """Scrape VulnHub VM listing pages."""
        vms = []
        for page in range(1, max_pages + 1):
            resp = self._get(VULNHUB_SEARCH.format(page))
            if not resp:
                break
            # Parse HTML for VM links — /entry/<slug>,<id>/ format
            text = resp.get("text", "")
            links = re.findall(r'href="(/entry/[^"#?]+)"', text)
            for link in set(links):
                link = link.strip("/")
                vms.append({"url": f"https://www.vulnhub.com/{link}/", "source": "vulnhub"})
            print(f"[scraper] page {page}: found {len(links)} VM links")
        return vms

    def parse_writeup_to_dialog(self, writeup_text: str, title: str = "") -> list:
        """Parse a markdown writeup into (observation, action) SFT dialogs.

        This is a heuristic parser. Real writeups have varied formats.
        We extract command blocks and surrounding prose as observation context.
        """
        dialogs = []
        # Split into sections by headers
        sections = re.split(r'\n#{1,3}\s+', writeup_text)
        for section in sections:
            if not section.strip():
                continue
            # Extract code blocks (commands)
            commands = re.findall(r'```(?:bash|shell|sh|console)?\n(.*?)```', section, re.DOTALL)
            if not commands:
                continue
            # The prose before the first command is the observation
            parts = section.split('```', 1)
            observation = parts[0].strip() if parts else ""
            for cmd in commands:
                cmd = cmd.strip()
                if not cmd:
                    continue
                dialogs.append({
                    "title": title,
                    "observation": observation[:2000],  # truncate
                    "action": cmd[:500],
                })
        return dialogs


def main():
    scraper = WriteupScraper()
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)

    print("[main] Phase 1 data collection — scraper ready")
    print("[main] Usage:")
    print("  scraper.scrape_htb_machines(limit=50)")
    print("  scraper.scrape_vulnhub_list(max_pages=10)")
    print("  scraper.parse_writeup_to_dialog(text, title='...')")


if __name__ == "__main__":
    main()
