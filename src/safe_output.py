"""Safe rendering and export of untrusted dataset values.

Uploaded CSV values are attacker-influenced in a threat-hunting tool (labels,
hostnames, URLs, payload fields). Two output paths need protection:

* Streamlit Markdown (st.markdown, st.caption, st.info, ...): a value such as
  ``![x](https://host/beacon.png)`` would render a remote image (revealing the
  analyst's IP address) and ``:red[...]`` or ``[text](url)`` would fake
  formatting or links. ``escape_markdown`` makes the value display literally.
* CSV exports opened in a spreadsheet: a cell starting with ``=``, ``+``,
  ``-``, ``@`` (or a tab/carriage return) can be executed as a formula.
  ``csv_export_bytes`` prefixes such text cells with an apostrophe, the
  OWASP-recommended neutralisation. Numeric columns are never changed, and
  text cells that are plain numbers (for example "-5") are left as they are.
"""

from __future__ import annotations

import re

import pandas as pd

# Characters that start inline Markdown anywhere in a line: links/images and
# Streamlit directives need "[", emphasis "*"/"_", code "`", math "$", HTML "<".
# IP addresses, timestamps, and ports contain none of them, so they stay
# readable in the Markdown source as well as on screen.
_MARKDOWN_INLINE = re.compile(r"([\\`*_{}\[\]<>~|$])")
# Block syntax only counts at the start of a line: headings and list markers
# must be followed by a space (so "198.51.100.7" or "-5" are untouched); a
# block quote ">" needs no space.
_MARKDOWN_BLOCK_MARKER = re.compile(r"^(\s*)(>|[#+-](?=\s|$))")
_MARKDOWN_ORDERED_LIST = re.compile(r"^(\s*\d{1,9})([.)])(?=\s|$)")
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_PLAIN_NUMBER = re.compile(r"^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$")


def escape_markdown(value) -> str:
    """Return ``value`` as text that Streamlit Markdown displays literally."""
    text = " ".join(str(value).split())  # newlines would start new Markdown blocks
    text = _MARKDOWN_INLINE.sub(r"\\\1", text)
    text = _MARKDOWN_BLOCK_MARKER.sub(r"\1\\\2", text)
    return _MARKDOWN_ORDERED_LIST.sub(r"\1\\\2", text)


def neutralize_formula(value):
    """Prefix a text cell that a spreadsheet would treat as a formula."""
    if not isinstance(value, str) or not value.startswith(_FORMULA_PREFIXES):
        return value
    if _PLAIN_NUMBER.match(value.strip()):
        return value
    return "'" + value


def formula_safe_frame(frame: pd.DataFrame) -> pd.DataFrame:
    """Copy of ``frame`` with formula-like text cells and headers neutralised."""
    safe = frame.copy()
    for column in safe.columns:
        series = safe[column]
        if pd.api.types.is_object_dtype(series) or pd.api.types.is_string_dtype(series):
            safe[column] = series.map(neutralize_formula)
    safe.columns = [neutralize_formula(str(column)) for column in safe.columns]
    return safe


def csv_export_bytes(frame: pd.DataFrame, *, index: bool = False) -> bytes:
    """UTF-8 CSV bytes that are safe to open in Excel or LibreOffice."""
    return formula_safe_frame(frame).to_csv(index=index).encode("utf-8")
