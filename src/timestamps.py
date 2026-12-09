"""Consistent parsing of dataset timestamps.

CIC-IDS2018 writes dates day-first ("14/02/2018 08:31:01"). pandas guesses the
format from the first value, so a file starting "02/03/2018" was read as
3 February instead of 2 March. Decide day-first once per column (when any
value's first field exceeds 12) and apply that decision to every subset
parsed from the same column, so filters and charts agree.
"""

from __future__ import annotations

import pandas as pd

_DATE_PREFIX = r"^\s*(\d{1,2})[/.-](\d{1,2})[/.-]\d{2,4}"
SAMPLE_SIZE = 5_000


def infer_dayfirst(series: pd.Series) -> bool:
    text = series.dropna().astype("string")
    if len(text) > SAMPLE_SIZE:
        text = text.sample(SAMPLE_SIZE, random_state=0)
    first_fields = pd.to_numeric(text.str.extract(_DATE_PREFIX)[0], errors="coerce").dropna()
    return bool((first_fields > 12).any())


def _guess_format(text: pd.Series, dayfirst: bool) -> str | None:
    from pandas.tseries.api import guess_datetime_format

    for value in text.dropna().head(20):
        guessed = guess_datetime_format(str(value).strip(), dayfirst=dayfirst)
        if guessed:
            return guessed
    return None


def parse_timestamps(series: pd.Series, *, dayfirst: bool | None = None) -> pd.Series:
    """Parse to UTC datetimes; unparseable values become NaT.

    Fast path: one format guessed from the column parses every value that
    matches it (vectorised). Only values that do not match go through the
    slow per-value ``format="mixed"`` parser, so mixed-format columns still
    parse exactly as before.
    """
    if dayfirst is None:
        dayfirst = infer_dayfirst(series)
    text = series.astype("string")
    guessed = _guess_format(text, dayfirst)
    if guessed is None:
        return pd.to_datetime(text, errors="coerce", utc=True, dayfirst=dayfirst, format="mixed")
    parsed = pd.to_datetime(text, errors="coerce", utc=True, format=guessed)
    leftover = parsed.isna() & text.notna() & text.str.strip().ne("")
    if leftover.any():
        parsed = parsed.copy()
        parsed.loc[leftover] = pd.to_datetime(
            text.loc[leftover], errors="coerce", utc=True, dayfirst=dayfirst, format="mixed"
        )
    return parsed
