"""Unit tests for Phase 55 RSS 2.0 and Atom XML parser."""

from __future__ import annotations

import pytest

from truthlens.monitoring.exceptions import ValidationError
from truthlens.news.rss_parser import RSSAtomParser

RSS_SAMPLE = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>World Wire</title>
    <item>
      <title>Parliament approves transit budget</title>
      <link>https://reuters.com/world/budget-2026</link>
      <description>Lawmakers passed the transit package.</description>
      <pubDate>Mon, 15 Jun 2026 09:00:00 GMT</pubDate>
      <guid>item-1</guid>
    </item>
    <item>
      <title>Unsafe SSRF Entry</title>
      <link>http://127.0.0.1/internal</link>
      <description>Should be skipped.</description>
    </item>
  </channel>
</rss>"""

ATOM_SAMPLE = """<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Science Desk</title>
  <entry>
    <id>urn:uuid:1234</id>
    <title>Ocean buoys record temperature shift</title>
    <link href="https://nature.com/articles/buoy-2026"/>
    <updated>2026-06-14T10:00:00Z</updated>
    <summary>New ocean telemetry published.</summary>
    <author><name>Dr. Maya Lin</name></author>
  </entry>
</feed>"""


def test_rss_and_atom_parsing_with_ssrf_skip() -> None:
    parser = RSSAtomParser()

    rss_res = parser.parse(RSS_SAMPLE)
    assert rss_res.feed_format == "rss2"
    assert len(rss_res.items) == 1
    assert rss_res.items[0].domain == "reuters.com"
    assert len(rss_res.skipped_errors) == 1

    atom_res = parser.parse(ATOM_SAMPLE)
    assert atom_res.feed_format == "atom"
    assert len(atom_res.items) == 1
    assert atom_res.items[0].author == "Dr. Maya Lin"
    assert atom_res.to_dict()["item_count"] == 1

    with pytest.raises(ValidationError):
        parser.parse("")
