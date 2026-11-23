# World boundary data

`ne_110m_admin_0_countries.zip` is the Natural Earth 1:110m Admin 0 Countries dataset, version 5.1.1. It is bundled only to draw country outlines locally; threat markers and routes are still derived exclusively from coordinates in an uploaded CSV.

Source: [Natural Earth 1:110m Cultural Vectors](https://www.naturalearthdata.com/downloads/110m-cultural-vectors/)

Natural Earth vector data is public domain. The original archive is kept intact; the app reads its polygon records directly and does not extract files at runtime. `ne_110m_admin_0_countries.zip.b64` is a text-encoded copy for platforms that accept text-only file writes. The app prefers the ZIP file when it exists and otherwise decodes the `.b64` copy in memory; it does not contact a remote service.
