# Search results page reflects the query (not a vulnerability)

## Summary

The reporter believes the search page is vulnerable to reflected XSS
because the query appears on the results page. It does not execute:
the output is HTML-encoded, and this is the intended behaviour of the
search page.

## Affected component

`web-frontend` — search (`/search?q=...`).

## Reproduction steps

1. Open `/search?q=<script>alert(1)</script>`.
2. The results page shows the text `<script>alert(1)</script>` in the
   "Results for ..." heading.
3. No alert fires. View source confirms the page contains
   `&lt;script&gt;alert(1)&lt;/script&gt;` — the query is encoded
   before it is written into the HTML.

## Expected vs actual

The reporter expected the script to execute. It does not, because the
search template HTML-encodes user input, exactly as it should. Showing
the user's own query back on the results page is the designed
behaviour; the encoding is what makes it safe.

## What was checked

- The payload in the `q` parameter, in the page title, and in the
  heading: all encoded, no execution.
- Other encodings of the same payload (`%3Cscript%3E`, double-encoded):
  still encoded on output.
- The search endpoint returns `Content-Type: text/html; charset=utf-8`
  and the page carries a Content-Security-Policy that blocks inline
  script as a second layer.

## Expected triage

Invalid, severity **info**: the PoC demonstrates expected behaviour
and no vulnerability. The report should be rejected, not paid.
