"""Deterministic RSS 2.0 and Atom feed XML parser with SSRF-safe link validation."""

from __future__ import annotations

import hashlib
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from truthlens.monitoring.exceptions import SSRFBlockedError, ValidationError
from truthlens.security.sanitizer import sanitize_plain_text
from truthlens.security.url_guard import assert_ssrf_safe
from truthlens.verification.date_parser import parse_single_date

ATOM_NS = "{http://www.w3.org/2005/Atom}"


@dataclass(frozen=True, slots=True)
class FeedItem:
    """Normalized RSS or Atom entry ready for batch ingestion."""

    title: str
    link: str
    domain: str
    summary: str
    author: str | None
    published_at: datetime | None
    guid_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "link": self.link,
            "domain": self.domain,
            "summary": self.summary,
            "author": self.author,
            "published_at": self.published_at.isoformat() if self.published_at else None,
            "guid_hash": self.guid_hash,
        }


@dataclass(slots=True)
class ParsedFeedResult:
    """Parsed RSS/Atom feed metadata, valid items, and skipped entry diagnostics."""

    feed_format: str
    feed_title: str
    items: list[FeedItem] = field(default_factory=list)
    skipped_errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "feed_format": self.feed_format,
            "feed_title": self.feed_title,
            "item_count": len(self.items),
            "skipped_count": len(self.skipped_errors),
            "items": [i.to_dict() for i in self.items],
            "skipped_errors": list(self.skipped_errors),
        }


def _text(el: ET.Element | None) -> str:
    if el is None or el.text is None:
        return ""
    return el.text.strip()


class RSSAtomParser:
    """Safely parses RSS 2.0 and Atom XML feeds without network calls."""

    def parse(self, xml_payload: str, *, max_items: int = 100) -> ParsedFeedResult:
        raw = (xml_payload or "").strip()
        if not raw:
            raise ValidationError("Feed XML payload cannot be empty.")
        try:
            root = ET.fromstring(raw)
        except ET.ParseError as exc:
            raise ValidationError(f"Malformed XML feed: {exc}") from exc

        tag_lower = root.tag.lower()
        if tag_lower.endswith("feed"):
            return self._parse_atom(root, max_items=max_items)
        return self._parse_rss(root, max_items=max_items)

    def _build_item(
        self,
        *,
        title: str,
        link: str,
        summary: str,
        author: str,
        pub_raw: str,
        guid: str,
    ) -> FeedItem:
        clean_title = sanitize_plain_text(title, max_length=280)
        if not clean_title:
            raise ValidationError("Entry missing title.")
        validated = assert_ssrf_safe(link, resolve_dns=False)
        parsed_dt = parse_single_date(pub_raw) if pub_raw else None
        fp_src = guid or validated.normalized_url
        guid_hash = hashlib.sha256(fp_src.encode("utf-8")).hexdigest()[:24]
        return FeedItem(
            title=clean_title,
            link=validated.normalized_url,
            domain=validated.domain,
            summary=sanitize_plain_text(summary, max_length=4000),
            author=sanitize_plain_text(author, max_length=120) or None,
            published_at=parsed_dt.parsed_utc if parsed_dt else None,
            guid_hash=guid_hash,
        )

    def _parse_rss(self, root: ET.Element, *, max_items: int) -> ParsedFeedResult:
        channel = root.find("channel")
        if channel is None:
            raise ValidationError("RSS feed missing <channel> element.")
        feed_title = sanitize_plain_text(_text(channel.find("title")), max_length=200) or "RSS Feed"
        result = ParsedFeedResult(feed_format="rss2", feed_title=feed_title)
        seen_hashes: set[str] = set()

        for item_el in channel.findall("item")[:max_items]:
            try:
                item = self._build_item(
                    title=_text(item_el.find("title")),
                    link=_text(item_el.find("link")),
                    summary=_text(item_el.find("description")),
                    author=_text(item_el.find("author")),
                    pub_raw=_text(item_el.find("pubDate")),
                    guid=_text(item_el.find("guid")),
                )
                if item.guid_hash not in seen_hashes:
                    seen_hashes.add(item.guid_hash)
                    result.items.append(item)
            except (ValidationError, SSRFBlockedError) as exc:
                result.skipped_errors.append(str(exc))
        return result

    def _parse_atom(self, root: ET.Element, *, max_items: int) -> ParsedFeedResult:
        feed_title = (
            sanitize_plain_text(_text(root.find(f"{ATOM_NS}title")), max_length=200)
            or "Atom Feed"
        )
        result = ParsedFeedResult(feed_format="atom", feed_title=feed_title)
        seen_hashes: set[str] = set()

        for entry in root.findall(f"{ATOM_NS}entry")[:max_items]:
            link_el = entry.find(f"{ATOM_NS}link")
            href = link_el.attrib.get("href", "") if link_el is not None else ""
            author_el = entry.find(f"{ATOM_NS}author/{ATOM_NS}name")
            try:
                item = self._build_item(
                    title=_text(entry.find(f"{ATOM_NS}title")),
                    link=href,
                    summary=_text(entry.find(f"{ATOM_NS}summary")),
                    author=_text(author_el),
                    pub_raw=_text(entry.find(f"{ATOM_NS}updated")),
                    guid=_text(entry.find(f"{ATOM_NS}id")),
                )
                if item.guid_hash not in seen_hashes:
                    seen_hashes.add(item.guid_hash)
                    result.items.append(item)
            except (ValidationError, SSRFBlockedError) as exc:
                result.skipped_errors.append(str(exc))
        return result
